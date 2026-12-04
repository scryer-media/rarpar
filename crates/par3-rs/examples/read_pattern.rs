//! Disk read-pattern probe, not a supported CLI: reads one file once in a
//! chosen shape of 1 MiB reads and reports what the storage did.
//!
//! `read_pattern write PATH BYTES SEED` writes BYTES of seeded pseudo-random
//! data to a new file at PATH and syncs it (with `F_NOCACHE` on macOS). The
//! same seed gives the same bytes.
//! `read_pattern resident PATH` reports how much of PATH is in the page cache.
//!
//! `read_pattern read PATH SHAPE THREADS [hash] [nocache]` reads PATH once:
//! - `seq`: one reader, front to back (THREADS is ignored);
//! - `queue`: THREADS readers take adjacent 1 MiB windows in file order from a
//!   shared counter;
//! - `split`: THREADS readers each read their own contiguous share of the file
//!   front to back, so the reads sit at THREADS far-apart positions;
//! - `advise`: like `queue`, plus one thread that issues a readahead hint
//!   (`posix_fadvise` WILLNEED on Linux, `F_RDADVISE` on macOS) for each
//!   window up to 64 MiB ahead of the readers.
//!
//! `hash` hashes every window with BLAKE3 on the reading thread. `nocache`
//! sets `F_NOCACHE` on the descriptor (macOS only). Before reading, the probe
//! reports how much of the file sits in the page cache (`mincore`). On Linux
//! it reports `/proc/self/io` read bytes and the `/proc/diskstats` deltas of
//! the devices named in `READ_PATTERN_DISKS` (space separated).

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    probe::main()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("read_pattern runs on Linux and macOS only");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod probe {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const WINDOW: u64 = 1 << 20;
    const AHEAD: u64 = 64 << 20;

    pub fn main() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            Some("write") if args.len() == 4 => write(&args[1], args[2].parse()?, args[3].parse()?),
            Some("resident") if args.len() == 2 => {
                let file = File::open(&args[1])?;
                let (cached, pages) = resident(&file, file.metadata()?.len())?;
                println!("resident path={} cached_pages={cached}/{pages}", args[1]);
                Ok(())
            }
            Some("read") if args.len() >= 4 => {
                let flags = &args[4..];
                read(
                    &args[1],
                    &args[2],
                    args[3].parse()?,
                    flags.iter().any(|f| f == "hash"),
                    flags.iter().any(|f| f == "nocache"),
                )
            }
            _ => Err("usage: read_pattern write PATH BYTES SEED | read PATH SHAPE THREADS [hash] [nocache]".into()),
        }
    }

    fn write(path: &str, bytes: u64, seed: u64) -> Result<()> {
        let started = Instant::now();
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        // Keep the written data out of the cache, so the file reads cold.
        #[cfg(target_os = "macos")]
        // SAFETY: F_NOCACHE on our own descriptor.
        unsafe {
            libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
        }
        let mut state = seed | 1;
        let mut buffer = vec![0u8; WINDOW as usize];
        let mut left = bytes;
        while left > 0 {
            for word in buffer.as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *word = state.to_le_bytes();
            }
            let take = left.min(WINDOW) as usize;
            file.write_all(&buffer[..take])?;
            left -= take as u64;
        }
        file.sync_all()?;
        println!(
            "write path={path} bytes={bytes} seed={seed} wall={:.2}",
            started.elapsed().as_secs_f64()
        );
        Ok(())
    }

    fn cpu() -> (f64, f64) {
        // SAFETY: getrusage fills the zeroed struct it is handed.
        let usage = unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            libc::getrusage(libc::RUSAGE_SELF, &mut usage);
            usage
        };
        let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
        (secs(usage.ru_utime), secs(usage.ru_stime))
    }

    /// Resident pages of `file` over its total pages.
    fn resident(file: &File, len: u64) -> Result<(u64, u64)> {
        if len == 0 {
            return Ok((0, 0));
        }
        let page = 4096u64;
        let pages = len.div_ceil(page);
        let mut total = 0;
        let step = 1u64 << 30;
        let mut offset = 0;
        while offset < len {
            let span = (len - offset).min(step);
            // SAFETY: a read-only shared mapping of our own descriptor, unmapped
            // below; mincore only reads the page tables.
            unsafe {
                let map = libc::mmap(
                    std::ptr::null_mut(),
                    span as usize,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    offset as libc::off_t,
                );
                if map == libc::MAP_FAILED {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mut vec = vec![0u8; span.div_ceil(page) as usize];
                let rc = libc::mincore(map, span as usize, vec.as_mut_ptr().cast());
                libc::munmap(map, span as usize);
                if rc != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                total += vec.iter().filter(|&&v| v & 1 != 0).count() as u64;
            }
            offset += span;
        }
        Ok((total, pages))
    }

    fn advise(file: &File, offset: u64, len: u64) {
        #[cfg(target_os = "linux")]
        // SAFETY: a hint on our own descriptor.
        unsafe {
            libc::posix_fadvise(
                file.as_raw_fd(),
                offset as libc::off_t,
                len as libc::off_t,
                libc::POSIX_FADV_WILLNEED,
            );
        }
        #[cfg(target_os = "macos")]
        // SAFETY: a hint on our own descriptor with a filled radvisory.
        unsafe {
            let mut hint = libc::radvisory {
                ra_offset: offset as libc::off_t,
                ra_count: len as libc::c_int,
            };
            libc::fcntl(file.as_raw_fd(), libc::F_RDADVISE, &mut hint);
        }
    }

    struct Counters {
        reads: AtomicU64,
        bytes: AtomicU64,
        digest: AtomicU64,
    }

    /// Fill `buffer` from `offset`, counting each read call.
    fn fill(file: &File, offset: u64, buffer: &mut [u8], counters: &Counters) -> Result<()> {
        let mut done = 0;
        while done < buffer.len() {
            let got = file.read_at(&mut buffer[done..], offset + done as u64)?;
            counters.reads.fetch_add(1, Ordering::Relaxed);
            if got == 0 {
                return Err("file shrank during the probe".into());
            }
            done += got;
        }
        counters.bytes.fetch_add(done as u64, Ordering::Relaxed);
        Ok(())
    }

    fn consume(bytes: &[u8], hash: bool, counters: &Counters) {
        let value = if hash {
            let digest = blake3::hash(bytes);
            u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("eight bytes"))
        } else {
            u64::from(bytes[0]) ^ u64::from(bytes[bytes.len() - 1])
        };
        counters.digest.fetch_xor(value, Ordering::Relaxed);
    }

    #[cfg(target_os = "linux")]
    fn self_io() -> u64 {
        std::fs::read_to_string("/proc/self/io")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("read_bytes: ").map(str::to_owned))
            })
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    }

    #[cfg(not(target_os = "linux"))]
    fn self_io() -> u64 {
        0
    }

    /// Per named device: reads completed, sectors read, ms reading, ms with
    /// I/O in flight, weighted ms.
    fn diskstats(names: &[String]) -> Vec<[u64; 5]> {
        let text = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
        names
            .iter()
            .map(|name| {
                text.lines()
                    .map(|line| line.split_whitespace().collect::<Vec<_>>())
                    .find(|fields| fields.len() >= 14 && fields[2] == name)
                    .map(|fields| {
                        let at = |i: usize| fields[i].parse::<u64>().unwrap_or(0);
                        [at(3), at(5), at(6), at(12), at(13)]
                    })
                    .unwrap_or([0; 5])
            })
            .collect()
    }

    fn read(path: &str, shape: &str, threads: usize, hash: bool, nocache: bool) -> Result<()> {
        let file = File::open(path)?;
        #[cfg(target_os = "macos")]
        if nocache {
            // SAFETY: F_NOCACHE on our own descriptor.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(not(target_os = "macos"))]
        if nocache {
            return Err("nocache is macOS only".into());
        }
        let len = file.metadata()?.len();
        let (cached, pages) = resident(&file, len)?;
        let disks: Vec<String> = std::env::var("READ_PATTERN_DISKS")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let windows = len.div_ceil(WINDOW);
        let counters = Counters {
            reads: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            digest: AtomicU64::new(0),
        };
        let hints = AtomicU64::new(0);
        let window_at = |index: u64| (index * WINDOW, (len - index * WINDOW).min(WINDOW));
        let threads = if shape == "seq" { 1 } else { threads.max(1) };

        let io_before = self_io();
        let disk_before = diskstats(&disks);
        let (user_before, sys_before) = cpu();
        let started = Instant::now();
        match shape {
            "seq" => {
                let mut buffer = vec![0u8; WINDOW as usize];
                for index in 0..windows {
                    let (offset, take) = window_at(index);
                    fill(&file, offset, &mut buffer[..take as usize], &counters)?;
                    consume(&buffer[..take as usize], hash, &counters);
                }
            }
            "queue" | "advise" => {
                let next = AtomicU64::new(0);
                let done = AtomicU64::new(0);
                std::thread::scope(|scope| -> Result<()> {
                    if shape == "advise" {
                        scope.spawn(|| {
                            let mut hinted = 0u64;
                            while hinted < windows {
                                let front = next.load(Ordering::Relaxed);
                                if front >= windows {
                                    break;
                                }
                                let limit = (front + AHEAD / WINDOW).min(windows);
                                if hinted < limit {
                                    let (offset, take) = window_at(hinted);
                                    advise(&file, offset, take);
                                    hints.fetch_add(1, Ordering::Relaxed);
                                    hinted += 1;
                                } else {
                                    std::thread::sleep(std::time::Duration::from_micros(200));
                                }
                            }
                        });
                    }
                    let workers: Vec<_> = (0..threads)
                        .map(|_| {
                            scope.spawn(|| -> std::result::Result<(), String> {
                                let mut buffer = vec![0u8; WINDOW as usize];
                                loop {
                                    let index = next.fetch_add(1, Ordering::Relaxed);
                                    if index >= windows {
                                        return Ok(());
                                    }
                                    let (offset, take) = window_at(index);
                                    let part = &mut buffer[..take as usize];
                                    fill(&file, offset, part, &counters)
                                        .map_err(|e| e.to_string())?;
                                    consume(part, hash, &counters);
                                    done.fetch_add(1, Ordering::Relaxed);
                                }
                            })
                        })
                        .collect();
                    for worker in workers {
                        worker.join().expect("reader thread")?;
                    }
                    Ok(())
                })?;
            }
            "split" => {
                let share = windows.div_ceil(threads as u64);
                std::thread::scope(|scope| -> Result<()> {
                    let workers: Vec<_> = (0..threads as u64)
                        .map(|part| {
                            let (file, counters) = (&file, &counters);
                            scope.spawn(move || -> std::result::Result<(), String> {
                                let mut buffer = vec![0u8; WINDOW as usize];
                                let end = ((part + 1) * share).min(windows);
                                for index in part * share..end {
                                    let (offset, take) = window_at(index);
                                    let part = &mut buffer[..take as usize];
                                    fill(file, offset, part, counters)
                                        .map_err(|e| e.to_string())?;
                                    consume(part, hash, counters);
                                }
                                Ok(())
                            })
                        })
                        .collect();
                    for worker in workers {
                        worker.join().expect("reader thread")?;
                    }
                    Ok(())
                })?;
            }
            _ => return Err(format!("unknown shape {shape}").into()),
        }
        let wall = started.elapsed().as_secs_f64();
        let (user_after, sys_after) = cpu();
        let disk_after = diskstats(&disks);
        let io_after = self_io();

        let bytes = counters.bytes.load(Ordering::Relaxed);
        print!(
            "read shape={shape} threads={threads} hash={hash} nocache={nocache} bytes={bytes} \
             cached_pages={cached}/{pages} wall={wall:.2} user={:.2} sys={:.2} mbps={:.1} \
             reads={} hints={} dev_read_bytes={} digest={:016x}",
            user_after - user_before,
            sys_after - sys_before,
            bytes as f64 / wall / 1e6,
            counters.reads.load(Ordering::Relaxed),
            hints.load(Ordering::Relaxed),
            io_after.saturating_sub(io_before),
            counters.digest.load(Ordering::Relaxed),
        );
        for ((name, before), after) in disks.iter().zip(&disk_before).zip(&disk_after) {
            let d: Vec<u64> = (0..5).map(|i| after[i].saturating_sub(before[i])).collect();
            print!(
                " {name}=ios:{},mib:{},rd_ms:{},ticks_ms:{},wq_ms:{}",
                d[0],
                d[1] / 2048,
                d[2],
                d[3],
                d[4]
            );
        }
        println!();
        Ok(())
    }
}
