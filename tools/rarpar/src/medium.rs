//! `--read-strategy`: the read shape PAR2 and PAR3 are given, picked once
//! per run from the storage under the input when the flag is `auto`.
//!
//! On Linux the input's device is followed through sysfs: a partition to its
//! disk, and a device built on others (md, dm, bcache, flashcache and the
//! like, which list them under `slaves/`) to every member. Any rotating
//! member makes the input rotating, so a cache device in front of spinning
//! disks counts as spinning. A btrfs file system, whose device numbers name
//! no block device, is followed through the members its sysfs directory
//! lists. Anything else, an error, or a walk that outgrows its budget cannot
//! be told and takes the libraries' default, `positioned`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use rarpar::cli::{Cli, Command, Par3Command, Par3InsideCommand, ParCommand, ReadStrategyArg};

/// What the storage under the input is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Medium {
    NonRotational,
    Rotational,
    Unknown(Untold),
}

/// Why the storage could not be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untold {
    /// Nothing to follow: macOS, Windows, and network, memory, overlay and
    /// other file systems without a block device.
    Unsupported,
    /// The input or a sysfs node could not be read, or the layout was not
    /// one detection knows.
    Error,
    /// The walk outgrew its call, time or depth budget.
    Budget,
}

impl Untold {
    fn name(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Error => "error",
            Self::Budget => "budget",
        }
    }
}

/// The read shape both libraries are given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Sequential,
    Positioned,
    Prefetch,
}

impl Shape {
    fn name(self) -> &'static str {
        match self {
            Self::Sequential => "sequential",
            Self::Positioned => "positioned",
            Self::Prefetch => "prefetch",
        }
    }

    pub fn par2(self) -> par2_rs::ReadStrategy {
        match self {
            Self::Sequential => par2_rs::ReadStrategy::Sequential,
            Self::Positioned => par2_rs::ReadStrategy::positioned(),
            Self::Prefetch => par2_rs::ReadStrategy::prefetch(),
        }
    }

    pub fn par3(self) -> par3_rs::runtime::ReadStrategy {
        match self {
            Self::Sequential => par3_rs::runtime::ReadStrategy::Sequential,
            Self::Positioned => par3_rs::runtime::ReadStrategy::positioned(),
            Self::Prefetch => par3_rs::runtime::ReadStrategy::prefetch(),
        }
    }
}

/// The run's choice and what picking it cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub requested: ReadStrategyArg,
    /// `None` when the flag named a shape and nothing was detected.
    pub medium: Option<Medium>,
    pub shape: Shape,
    /// System calls the detection made.
    pub syscalls: u32,
    /// Time the detection took, in microseconds.
    pub micros: u32,
}

impl Resolution {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "requested": match self.requested {
                ReadStrategyArg::Auto => "auto",
                ReadStrategyArg::Sequential => "sequential",
                ReadStrategyArg::Positioned => "positioned",
                ReadStrategyArg::Prefetch => "prefetch",
            },
            "medium": self.medium.map(|medium| match medium {
                Medium::NonRotational => "non_rotational",
                Medium::Rotational => "rotational",
                Medium::Unknown(_) => "unknown",
            }),
            "unknown_reason": match self.medium {
                Some(Medium::Unknown(why)) => Some(why.name()),
                _ => None,
            },
            "shape": self.shape.name(),
            "detection_syscalls": self.syscalls,
            "detection_us": self.micros,
        })
    }
}

static RESOLVED: OnceLock<Resolution> = OnceLock::new();

/// Pick the run's shape once; later calls return the first choice.
pub fn resolve(requested: ReadStrategyArg, path: Option<&Path>) -> Resolution {
    *RESOLVED.get_or_init(|| {
        let resolution = resolve_on_host(requested, path);
        tracing::info!(
            requested = ?resolution.requested,
            medium = ?resolution.medium,
            shape = resolution.shape.name(),
            syscalls = resolution.syscalls,
            micros = resolution.micros,
            "read strategy"
        );
        resolution
    })
}

/// The run's choice, if one was made.
pub fn resolved() -> Option<Resolution> {
    RESOLVED.get().copied()
}

/// The run's shape: the choice made, or the libraries' default.
pub fn shape() -> Shape {
    resolved().map_or(Shape::Positioned, |resolution| resolution.shape)
}

/// The run's choice as a `read_strategy` JSON value, `null` when none was
/// made.
pub fn json() -> serde_json::Value {
    resolved().map_or(serde_json::Value::Null, |resolution| resolution.json())
}

/// Pick the run's shape from the command line: detect on the path the
/// command reads parity-governed files under, when it has one.
pub fn resolve_for(cli: &Cli) {
    match probe_path(cli) {
        Some(path) => {
            resolve(cli.read_strategy, Some(&path));
        }
        None if cli.read_strategy != ReadStrategyArg::Auto => {
            resolve(cli.read_strategy, None);
        }
        None => {}
    }
}

/// The path whose storage decides `auto` for a command, or `None` for a
/// command whose reads no shape governs (RAR, xz, PAR3 creation from
/// standard input, `par3 archive`, and PAR3-inside removal).
pub fn probe_path(cli: &Cli) -> Option<PathBuf> {
    fn under(base: Option<&PathBuf>, file: Option<&PathBuf>) -> Option<PathBuf> {
        let file = file?;
        Some(base.map_or_else(|| file.clone(), |base| base.join(file)))
    }
    match &cli.command {
        None => cli.paths.first().cloned(),
        Some(Command::Auto(args) | Command::Inspect(args) | Command::Cleanup(args)) => {
            args.paths.first().cloned()
        }
        Some(Command::Par { command }) => match command {
            ParCommand::Create(args) => under(args.base_path.as_ref(), args.files.first()),
            ParCommand::Verify(args) | ParCommand::Repair(args) => Some(args.input.clone()),
        },
        Some(Command::Par3 { command }) => match command {
            // Standard input is a stream, which no shape governs.
            Par3Command::Create(args) => under(args.base_path.as_ref(), args.files.first())
                .filter(|path| !crate::streams::is_stdio(path)),
            Par3Command::Inside(Par3InsideCommand::Insert(args)) => args.archives.first().cloned(),
            Par3Command::Verify(args) => Some(args.input.clone()),
            Par3Command::Repair(args) => Some(args.set.input.clone()),
            Par3Command::Inside(Par3InsideCommand::Verify(args)) => args.archives.first().cloned(),
            Par3Command::Inside(Par3InsideCommand::Repair(args)) => {
                args.inputs.archives.first().cloned()
            }
            _ => None,
        },
        Some(_) => None,
    }
}

fn resolve_on_host(requested: ReadStrategyArg, path: Option<&Path>) -> Resolution {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        resolve_with(requested, path, &mut HostSys::new())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        resolve_with(requested, path, &mut Untellable)
    }
}

/// The choice for `requested`, detecting through `sys` under `auto`.
pub(crate) fn resolve_with(
    requested: ReadStrategyArg,
    path: Option<&Path>,
    sys: &mut impl Sys,
) -> Resolution {
    let mut micros = 0;
    let (medium, shape) = match requested {
        ReadStrategyArg::Sequential => (None, Shape::Sequential),
        ReadStrategyArg::Positioned => (None, Shape::Positioned),
        ReadStrategyArg::Prefetch => (None, Shape::Prefetch),
        ReadStrategyArg::Auto => {
            let start = Instant::now();
            let medium = match path {
                Some(path) if sys.supported() => detect(sys, path),
                _ => Medium::Unknown(Untold::Unsupported),
            };
            micros = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
            let shape = match medium {
                Medium::Rotational => Shape::Prefetch,
                Medium::NonRotational | Medium::Unknown(_) => Shape::Positioned,
            };
            (Some(medium), shape)
        }
    };
    Resolution {
        requested,
        medium,
        shape,
        syscalls: sys.calls(),
        micros,
    }
}

/// The queries detection makes. Each reports the system calls it made in
/// [`Sys::calls`]; none makes more than [`QUERY_CALLS`].
pub(crate) trait Sys {
    /// Whether the platform has anything to follow.
    fn supported(&self) -> bool {
        true
    }
    /// The device number of the file system holding `path`.
    fn device(&mut self, path: &Path) -> Option<u64>;
    /// The magic number of the file system holding `path`.
    fn fs_type(&mut self, path: &Path) -> Option<u32>;
    /// The file system ID of the btrfs file system holding `path`.
    fn btrfs_fsid(&mut self, path: &Path) -> Option<[u8; 16]>;
    /// A sysfs attribute's contents, read in one call.
    fn read(&mut self, path: &Path) -> Option<String>;
    /// A sysfs directory's entry names, or `None` when it is absent.
    fn list(&mut self, dir: &Path) -> Option<Vec<String>>;
    /// System calls made so far.
    fn calls(&self) -> u32;
    /// Whether detection has used up its time.
    fn out_of_time(&self) -> bool;
}

/// Most system calls detection makes. The btrfs volume of an SSD-cached
/// md/dm stack takes 35 (about 185 µs on a low-power Atom); an ext4 file on
/// an md array 8 (about 45 µs).
const CALL_BUDGET: u32 = 40;
/// Longest detection runs before it stops, checked between calls.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TIME_BUDGET: std::time::Duration = std::time::Duration::from_millis(2);
/// Most layers below the input's device detection follows.
const MAX_DEPTH: u32 = 4;
/// Most calls one query makes, reserved before each so the budget holds.
const QUERY_CALLS: u32 = 3;
/// `statfs` magic of btrfs.
const BTRFS_MAGIC: u32 = 0x9123_683e;

pub(crate) fn detect(sys: &mut impl Sys, path: &Path) -> Medium {
    let Some(device) = sys.device(path) else {
        return Medium::Unknown(Untold::Error);
    };
    let mut walk = Walk::default();
    if major(device) != 0 {
        let node = PathBuf::from(format!(
            "/sys/dev/block/{}:{}",
            major(device),
            minor(device)
        ));
        return walk.node(sys, &node, 0);
    }
    // A device number with major 0 names no block device: btrfs lists its
    // members in sysfs; network, memory and overlay file systems have none.
    match sys.fs_type(path) {
        Some(BTRFS_MAGIC) => {}
        Some(_) => return Medium::Unknown(Untold::Unsupported),
        None => return Medium::Unknown(Untold::Error),
    }
    let Some(fsid) = sys.btrfs_fsid(path) else {
        return Medium::Unknown(Untold::Error);
    };
    if !budget_left(sys) {
        return Medium::Unknown(Untold::Budget);
    }
    let hex: String = fsid.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = format!(
        "/sys/fs/btrfs/{}-{}-{}-{}-{}/devices",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    match sys.list(Path::new(&dir)) {
        Some(members) if !members.is_empty() => walk.members(sys, members, 0),
        _ => Medium::Unknown(Untold::Error),
    }
}

fn budget_left(sys: &impl Sys) -> bool {
    sys.calls() + QUERY_CALLS <= CALL_BUDGET && !sys.out_of_time()
}

/// The devices met so far, each marked once judged.
#[derive(Default)]
struct Walk {
    seen: Vec<(String, bool)>,
}

impl Walk {
    fn node(&mut self, sys: &mut impl Sys, node: &Path, depth: u32) -> Medium {
        if depth > MAX_DEPTH || !budget_left(sys) {
            return Medium::Unknown(Untold::Budget);
        }
        let flag = match sys.list(&node.join("slaves")) {
            Some(members) if !members.is_empty() => {
                return self.members(sys, members, depth + 1);
            }
            Some(_) => node.join("queue/rotational"),
            // Only a partition has no `slaves/`; its disk's queue is one
            // level up.
            None => node.join("../queue/rotational"),
        };
        if !budget_left(sys) {
            return Medium::Unknown(Untold::Budget);
        }
        match sys.read(&flag).as_deref().map(str::trim) {
            Some("1") => Medium::Rotational,
            Some("0") => Medium::NonRotational,
            _ => Medium::Unknown(Untold::Error),
        }
    }

    /// The first rotating member decides; any member that cannot be told
    /// ends the walk untold.
    fn members(&mut self, sys: &mut impl Sys, members: Vec<String>, depth: u32) -> Medium {
        for member in members {
            match self.seen.iter().find(|(name, _)| *name == member) {
                // Judged flash already.
                Some((_, true)) => continue,
                // A device below itself.
                Some((_, false)) => return Medium::Unknown(Untold::Error),
                None => {}
            }
            self.seen.push((member.clone(), false));
            let node = Path::new("/sys/class/block").join(&member);
            match self.node(sys, &node, depth) {
                Medium::NonRotational => {}
                told => return told,
            }
            if let Some(entry) = self.seen.iter_mut().find(|(name, _)| *name == member) {
                entry.1 = true;
            }
        }
        Medium::NonRotational
    }
}

/// glibc's `major()` and `minor()` for a 64-bit device number.
fn major(device: u64) -> u64 {
    ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff)
}

fn minor(device: u64) -> u64 {
    (device & 0xff) | ((device >> 12) & !0xff)
}

/// Where the storage cannot be told: no queries, no calls.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
struct Untellable;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl Sys for Untellable {
    fn supported(&self) -> bool {
        false
    }
    fn device(&mut self, _: &Path) -> Option<u64> {
        None
    }
    fn fs_type(&mut self, _: &Path) -> Option<u32> {
        None
    }
    fn btrfs_fsid(&mut self, _: &Path) -> Option<[u8; 16]> {
        None
    }
    fn read(&mut self, _: &Path) -> Option<String> {
        None
    }
    fn list(&mut self, _: &Path) -> Option<Vec<String>> {
        None
    }
    fn calls(&self) -> u32 {
        0
    }
    fn out_of_time(&self) -> bool {
        false
    }
}

/// The host's file system, counting each call: one `statx` or `statfs` per
/// metadata query; `openat`, one `read` or `getdents64`, and `close` for a
/// sysfs file or directory (whose contents fit one buffer); `openat`,
/// `ioctl` and `close` for the btrfs ID; one `openat` for anything absent.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct HostSys {
    calls: u32,
    start: Instant,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl HostSys {
    fn new() -> Self {
        Self {
            calls: 0,
            start: Instant::now(),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Sys for HostSys {
    fn device(&mut self, path: &Path) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        self.calls += 1;
        std::fs::metadata(path).ok().map(|metadata| metadata.dev())
    }

    fn fs_type(&mut self, path: &Path) -> Option<u32> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        self.calls += 1;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `path` is NUL-terminated and `stat` is writable for one
        // `statfs`, which the call fills on success.
        if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: filled by the successful call. The magic is 32 bits wide
        // on every target, sign-extended where `f_type` is signed.
        Some(unsafe { stat.assume_init() }.f_type as u32)
    }

    fn btrfs_fsid(&mut self, path: &Path) -> Option<[u8; 16]> {
        use std::os::fd::AsRawFd;
        // _IOR(0x94, 31, struct btrfs_ioctl_fs_info_args), 1024 bytes.
        const BTRFS_IOC_FS_INFO: u32 = 0x8400_941f;
        self.calls += 1;
        let file = std::fs::File::open(path).ok()?;
        self.calls += 2;
        let mut args = [0u64; 128];
        // SAFETY: the descriptor is open for the call and `args` is the
        // 1024 bytes the request writes.
        let status =
            unsafe { libc::ioctl(file.as_raw_fd(), BTRFS_IOC_FS_INFO as _, args.as_mut_ptr()) };
        if status != 0 {
            return None;
        }
        // max_id, num_devices, then the 16-byte fsid.
        let mut fsid = [0u8; 16];
        fsid[..8].copy_from_slice(&args[2].to_ne_bytes());
        fsid[8..].copy_from_slice(&args[3].to_ne_bytes());
        Some(fsid)
    }

    fn read(&mut self, path: &Path) -> Option<String> {
        use std::io::Read;
        self.calls += 1;
        let mut file = std::fs::File::open(path).ok()?;
        self.calls += 2;
        let mut buffer = [0u8; 64];
        let read = file.read(&mut buffer).ok()?;
        std::str::from_utf8(&buffer[..read]).ok().map(str::to_owned)
    }

    fn list(&mut self, dir: &Path) -> Option<Vec<String>> {
        use std::os::fd::AsRawFd;
        self.calls += 1;
        let file = std::fs::File::open(dir).ok()?;
        self.calls += 2;
        let mut buffer = [0u64; 1024];
        let size = std::mem::size_of_val(&buffer);
        // SAFETY: the descriptor is open for the call and `buffer` is
        // `size` writable bytes, aligned for `dirent64`.
        let filled = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                file.as_raw_fd(),
                buffer.as_mut_ptr(),
                size,
            )
        };
        // A directory that may not have fit one buffer is not one detection
        // knows.
        let filled = usize::try_from(filled)
            .ok()
            .filter(|filled| *filled + 512 <= size)?;
        // SAFETY: the kernel wrote `filled` bytes of `dirent64` records.
        let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), filled) };
        let mut names = Vec::new();
        let mut at = 0;
        // d_ino (8), d_off (8), d_reclen (2), d_type (1), d_name.
        while at + 19 < filled {
            let length = usize::from(u16::from_ne_bytes([bytes[at + 16], bytes[at + 17]]));
            if length < 20 || at + length > filled {
                return None;
            }
            let name = &bytes[at + 19..at + length];
            let name = &name[..name.iter().position(|byte| *byte == 0)?];
            if name != b"." && name != b".." {
                names.push(String::from_utf8(name.to_vec()).ok()?);
            }
            at += length;
        }
        Some(names)
    }

    fn calls(&self) -> u32 {
        self.calls
    }

    fn out_of_time(&self) -> bool {
        self.start.elapsed() > TIME_BUDGET
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use clap::Parser;

    use super::*;

    /// A host described by its answers, charging the calls the host's
    /// queries make.
    #[derive(Default)]
    struct Fake {
        devices: HashMap<PathBuf, u64>,
        fs_types: HashMap<PathBuf, u32>,
        fsids: HashMap<PathBuf, [u8; 16]>,
        files: HashMap<PathBuf, String>,
        dirs: HashMap<PathBuf, Vec<String>>,
        calls: u32,
        /// Calls after which the time budget is spent.
        slow_after: Option<u32>,
    }

    impl Fake {
        fn device(mut self, path: &str, major: u64, minor: u64) -> Self {
            self.devices.insert(path.into(), make(major, minor));
            self
        }
        fn disk(mut self, node: &str, rotational: bool) -> Self {
            self.dirs.insert(Path::new(node).join("slaves"), Vec::new());
            self.files.insert(
                Path::new(node).join("queue/rotational"),
                if rotational { "1\n" } else { "0\n" }.into(),
            );
            self
        }
        fn partition_of(mut self, node: &str, disk: &str) -> Self {
            let flag = self.files[&Path::new(disk).join("queue/rotational")].clone();
            self.files
                .insert(Path::new(node).join("../queue/rotational"), flag);
            self
        }
        fn members(mut self, node: &str, members: &[&str]) -> Self {
            self.dirs.insert(
                Path::new(node).join("slaves"),
                members.iter().map(|member| (*member).into()).collect(),
            );
            self
        }
        fn charge<T>(&mut self, calls: u32, out: Option<T>) -> Option<T> {
            self.calls += if out.is_some() { calls } else { 1 };
            out
        }
    }

    impl Sys for Fake {
        fn device(&mut self, path: &Path) -> Option<u64> {
            let out = self.devices.get(path).copied();
            self.charge(1, out)
        }
        fn fs_type(&mut self, path: &Path) -> Option<u32> {
            let out = self.fs_types.get(path).copied();
            self.charge(1, out)
        }
        fn btrfs_fsid(&mut self, path: &Path) -> Option<[u8; 16]> {
            let out = self.fsids.get(path).copied();
            self.charge(3, out)
        }
        fn read(&mut self, path: &Path) -> Option<String> {
            let out = self.files.get(path).cloned();
            self.charge(3, out)
        }
        fn list(&mut self, dir: &Path) -> Option<Vec<String>> {
            let out = self.dirs.get(dir).cloned();
            self.charge(3, out)
        }
        fn calls(&self) -> u32 {
            self.calls
        }
        fn out_of_time(&self) -> bool {
            self.slow_after.is_some_and(|after| self.calls >= after)
        }
    }

    fn make(major: u64, minor: u64) -> u64 {
        ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
    }

    fn auto(fake: &mut Fake, path: &str) -> Resolution {
        resolve_with(ReadStrategyArg::Auto, Some(Path::new(path)), fake)
    }

    #[test]
    fn device_numbers_split_like_glibc() {
        for (major_, minor_) in [(8, 5), (259, 3), (9, 0), (4095, 1 << 19)] {
            let device = make(major_, minor_);
            assert_eq!((major(device), minor(device)), (major_, minor_));
        }
    }

    #[test]
    fn a_flash_disk_reads_positioned_and_a_spinning_one_prefetches() {
        let mut flash = Fake::default()
            .device("/data/set.par2", 259, 0)
            .disk("/sys/dev/block/259:0", false);
        let resolution = auto(&mut flash, "/data/set.par2");
        assert_eq!(resolution.medium, Some(Medium::NonRotational));
        assert_eq!(resolution.shape, Shape::Positioned);
        // stat, slaves, queue/rotational.
        assert_eq!(resolution.syscalls, 7);

        let mut spinning = Fake::default()
            .device("/data/set.par2", 8, 0)
            .disk("/sys/dev/block/8:0", true);
        let resolution = auto(&mut spinning, "/data/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Rotational));
        assert_eq!(resolution.shape, Shape::Prefetch);
    }

    #[test]
    fn a_partition_is_judged_by_its_disk() {
        let mut fake = Fake::default()
            .device("/data/set.par3", 8, 5)
            .disk("/sys/dev/block/8:0", true)
            .partition_of("/sys/dev/block/8:5", "/sys/dev/block/8:0");
        let resolution = auto(&mut fake, "/data/set.par3");
        assert_eq!(resolution.shape, Shape::Prefetch);
        // stat, slaves (absent), the disk's queue.
        assert_eq!(resolution.syscalls, 5);
    }

    /// A dm cache over an md mirror of flash partitions and an md array of
    /// disk partitions, as a NAS with an SSD cache builds it.
    fn nas(fake: Fake, top: &str) -> Fake {
        fake.members(top, &["dm-1", "dm-2"])
            .members("/sys/class/block/dm-1", &["md3"])
            .members("/sys/class/block/md3", &["nvme0n1p1", "nvme1n1p1"])
            .disk("/sys/class/block/nvme0n1", false)
            .partition_of("/sys/class/block/nvme0n1p1", "/sys/class/block/nvme0n1")
            .partition_of("/sys/class/block/nvme1n1p1", "/sys/class/block/nvme0n1")
            .members("/sys/class/block/dm-2", &["md2"])
            .members("/sys/class/block/md2", &["sda5", "sdb5"])
            .disk("/sys/class/block/sda", true)
            .partition_of("/sys/class/block/sda5", "/sys/class/block/sda")
            .partition_of("/sys/class/block/sdb5", "/sys/class/block/sda")
    }

    #[test]
    fn any_spinning_member_of_a_layer_makes_it_spinning() {
        let mut fake = nas(
            Fake::default().device("/volume/set.par2", 248, 3),
            "/sys/dev/block/248:3",
        );
        let resolution = auto(&mut fake, "/volume/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Rotational));
        assert_eq!(resolution.shape, Shape::Prefetch);
        // stat; slaves of dm-3, dm-1 and md3; slaves (absent) and the
        // disk's queue for each flash partition; slaves of dm-2 and md2;
        // the same for sda5, where the walk stops: sdb5 is never asked.
        assert_eq!(resolution.syscalls, 1 + 3 * 3 + 2 * 4 + 2 * 3 + 4);

        let mut all_flash = Fake::default()
            .device("/volume/set.par2", 9, 3)
            .members("/sys/dev/block/9:3", &["nvme0n1p1", "nvme1n1p1"])
            .disk("/sys/class/block/nvme0n1", false)
            .partition_of("/sys/class/block/nvme0n1p1", "/sys/class/block/nvme0n1")
            .partition_of("/sys/class/block/nvme1n1p1", "/sys/class/block/nvme0n1");
        assert_eq!(
            auto(&mut all_flash, "/volume/set.par2").medium,
            Some(Medium::NonRotational)
        );
    }

    #[test]
    fn a_device_met_twice_is_judged_once() {
        // Two dm targets on one flash md, then a spinning disk.
        let mut fake = Fake::default()
            .device("/v/set.par2", 248, 9)
            .members("/sys/dev/block/248:9", &["dm-1", "dm-2", "sda"])
            .members("/sys/class/block/dm-1", &["md3"])
            .members("/sys/class/block/dm-2", &["md3"])
            .disk("/sys/class/block/md3", false)
            .disk("/sys/class/block/sda", true);
        let resolution = auto(&mut fake, "/v/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Rotational));
        // stat, top, dm-1, md3 (slaves, queue), dm-2, sda (slaves, queue).
        assert_eq!(resolution.syscalls, 1 + 3 + 3 + 6 + 3 + 6);
    }

    #[test]
    fn a_member_that_cannot_be_told_ends_the_walk() {
        // The unreadable member comes first: the spinning one after it is
        // never asked.
        let mut fake = Fake::default()
            .device("/v/set.par2", 9, 0)
            .members("/sys/dev/block/9:0", &["mystery", "sda"])
            .disk("/sys/class/block/sda", true);
        let resolution = auto(&mut fake, "/v/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown(Untold::Error)));
        assert_eq!(resolution.shape, Shape::Positioned);
        // stat, top, mystery's slaves and queue, both absent.
        assert_eq!(resolution.syscalls, 1 + 3 + 1 + 1);
        assert_eq!(resolution.json()["unknown_reason"], "error");
    }

    #[test]
    fn btrfs_is_followed_through_its_listed_members() {
        let fsid = [
            0x62, 0x1a, 0x08, 0x1e, 0x4f, 0x68, 0x42, 0x83, 0xb4, 0x64, 0x64, 0xb4, 0x6e, 0xc8,
            0x6d, 0x7,
        ];
        let path = "/volume1/homes/me/bench/set.par3";
        let mut fake = nas(Fake::default().device(path, 0, 41), "/sys/class/block/dm-3");
        fake.fs_types.insert(path.into(), BTRFS_MAGIC);
        fake.fsids.insert(path.into(), fsid);
        fake.dirs.insert(
            "/sys/fs/btrfs/621a081e-4f68-4283-b464-64b46ec86d07/devices".into(),
            vec!["dm-3".into()],
        );
        let resolution = auto(&mut fake, path);
        assert_eq!(resolution.medium, Some(Medium::Rotational));
        assert_eq!(resolution.shape, Shape::Prefetch);
        // stat, statfs, fsid, devices, then the stack above.
        assert_eq!(
            resolution.syscalls,
            1 + 1 + 3 + 3 + 3 * 3 + 2 * 4 + 2 * 3 + 4
        );
        assert!(resolution.syscalls <= CALL_BUDGET);
    }

    #[test]
    fn storage_without_a_block_device_or_absent_cannot_be_told() {
        let mut nfs = Fake::default().device("/mnt/nas/set.par2", 0, 50);
        nfs.fs_types.insert("/mnt/nas/set.par2".into(), 0x6969);
        let resolution = auto(&mut nfs, "/mnt/nas/set.par2");
        assert_eq!(
            resolution.medium,
            Some(Medium::Unknown(Untold::Unsupported))
        );
        assert_eq!(resolution.shape, Shape::Positioned);
        // stat, statfs.
        assert_eq!(resolution.syscalls, 2);
        assert_eq!(resolution.json()["unknown_reason"], "unsupported");

        let mut missing = Fake::default();
        let resolution = auto(&mut missing, "/nowhere/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown(Untold::Error)));
        assert_eq!(resolution.syscalls, 1);
    }

    #[test]
    fn a_walk_past_its_budget_reads_positioned_within_it() {
        // Too deep: a chain of md devices.
        let mut deep = Fake::default().device("/x/set.par2", 9, 0);
        deep = deep.members("/sys/dev/block/9:0", &["md1"]);
        for layer in 1..20 {
            deep = deep.members(
                &format!("/sys/class/block/md{layer}"),
                &[&format!("md{}", layer + 1)],
            );
        }
        let resolution = auto(&mut deep, "/x/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown(Untold::Budget)));
        assert_eq!(resolution.shape, Shape::Positioned);
        assert!(resolution.syscalls <= CALL_BUDGET);

        // Too wide: flash partitions before the spinning one.
        let mut names: Vec<String> = (0..30).map(|index| format!("nvme{index}n1p1")).collect();
        names.push("sda5".into());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut wide = Fake::default()
            .device("/x/set.par2", 9, 0)
            .members("/sys/dev/block/9:0", &refs)
            .disk("/sys/class/block/nvme0n1", false)
            .disk("/sys/class/block/sda", true)
            .partition_of("/sys/class/block/sda5", "/sys/class/block/sda");
        for name in &names[..30] {
            wide = wide.partition_of(
                &format!("/sys/class/block/{name}"),
                "/sys/class/block/nvme0n1",
            );
        }
        let resolution = auto(&mut wide, "/x/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown(Untold::Budget)));
        assert_eq!(resolution.shape, Shape::Positioned);
        assert!(resolution.syscalls <= CALL_BUDGET);
        assert_eq!(resolution.json()["unknown_reason"], "budget");

        // Out of time: the clock stops the walk between calls.
        let mut slow = nas(
            Fake::default().device("/volume/set.par2", 248, 3),
            "/sys/dev/block/248:3",
        );
        slow.slow_after = Some(10);
        let resolution = auto(&mut slow, "/volume/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown(Untold::Budget)));
        assert!(resolution.syscalls <= 10 + QUERY_CALLS);
    }

    #[test]
    fn a_named_shape_detects_nothing() {
        for (arg, shape) in [
            (ReadStrategyArg::Sequential, Shape::Sequential),
            (ReadStrategyArg::Positioned, Shape::Positioned),
            (ReadStrategyArg::Prefetch, Shape::Prefetch),
        ] {
            let mut fake = Fake::default()
                .device("/data/set.par2", 8, 0)
                .disk("/sys/dev/block/8:0", true);
            let resolution = resolve_with(arg, Some(Path::new("/data/set.par2")), &mut fake);
            assert_eq!(resolution.shape, shape);
            assert_eq!(resolution.medium, None);
            assert_eq!(resolution.syscalls, 0);
        }
    }

    #[test]
    fn one_shape_maps_to_both_libraries_alike() {
        assert_eq!(Shape::Sequential.par2(), par2_rs::ReadStrategy::Sequential);
        assert_eq!(
            Shape::Sequential.par3(),
            par3_rs::runtime::ReadStrategy::Sequential
        );
        assert_eq!(Shape::Positioned.par2(), par2_rs::ReadStrategy::default());
        assert_eq!(
            Shape::Positioned.par3(),
            par3_rs::runtime::ReadStrategy::default()
        );
        assert_eq!(
            Shape::Prefetch.par2(),
            par2_rs::ReadStrategy::Prefetch {
                readers: usize::MAX,
                ahead: 64 << 20
            }
        );
        assert_eq!(
            Shape::Prefetch.par3(),
            par3_rs::runtime::ReadStrategy::Prefetch {
                readers: usize::MAX,
                ahead: 64 << 20
            }
        );
    }

    /// The host's queries, each recorded with the calls it made.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    struct Traced {
        host: HostSys,
        log: Vec<String>,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl Traced {
        fn note<T>(&mut self, what: &str, path: &Path, before: u32, out: Option<T>) -> Option<T> {
            let calls = self.host.calls() - before;
            let found = if out.is_some() { "" } else { " (absent)" };
            self.log
                .push(format!("{calls:>2} {what} {}{found}", path.display()));
            out
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl Sys for Traced {
        fn device(&mut self, path: &Path) -> Option<u64> {
            let before = self.host.calls();
            let out = self.host.device(path);
            self.note("stat", path, before, out)
        }
        fn fs_type(&mut self, path: &Path) -> Option<u32> {
            let before = self.host.calls();
            let out = self.host.fs_type(path);
            self.note("statfs", path, before, out)
        }
        fn btrfs_fsid(&mut self, path: &Path) -> Option<[u8; 16]> {
            let before = self.host.calls();
            let out = self.host.btrfs_fsid(path);
            self.note("btrfs fsid", path, before, out)
        }
        fn read(&mut self, path: &Path) -> Option<String> {
            let before = self.host.calls();
            let out = self.host.read(path);
            self.note("read", path, before, out)
        }
        fn list(&mut self, dir: &Path) -> Option<Vec<String>> {
            let before = self.host.calls();
            let out = self.host.list(dir);
            self.note("list", dir, before, out)
        }
        fn calls(&self) -> u32 {
            self.host.calls()
        }
        fn out_of_time(&self) -> bool {
            self.host.out_of_time()
        }
    }

    /// Detection's cost on this host: `RARPAR_PROBE_PATHS` (colon
    /// separated), each probed `RARPAR_PROBE_REPS` times after a first
    /// call timed on its own.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "measures the host; run by hand"]
    fn detection_timing() {
        use std::time::{Duration, Instant};
        let paths = std::env::var("RARPAR_PROBE_PATHS").unwrap_or_else(|_| ".".into());
        let reps: usize = std::env::var("RARPAR_PROBE_REPS")
            .ok()
            .and_then(|reps| reps.parse().ok())
            .unwrap_or(2000);
        let micros = |duration: Duration| duration.as_secs_f64() * 1e6;
        for path in paths.split(':') {
            let path = Path::new(path);
            let start = Instant::now();
            let first = resolve_with(ReadStrategyArg::Auto, Some(path), &mut HostSys::new());
            let first_time = start.elapsed();
            let mut differed = 0;
            let mut times: Vec<Duration> = (0..reps)
                .map(|_| {
                    let start = Instant::now();
                    let resolution =
                        resolve_with(ReadStrategyArg::Auto, Some(path), &mut HostSys::new());
                    let elapsed = start.elapsed();
                    if resolution.medium != first.medium {
                        differed += 1;
                    }
                    elapsed
                })
                .collect();
            times.sort();
            let percentile = |share: usize| micros(times[(reps - 1) * share / 1000]);
            println!(
                "{} medium={:?} calls={} first_us={:.1} min_us={:.1} median_us={:.1} p99_us={:.1} p999_us={:.1} max_us={:.1} reps={reps} differed={differed}",
                path.display(),
                first.medium,
                first.syscalls,
                micros(first_time),
                micros(times[0]),
                percentile(500),
                percentile(990),
                percentile(999),
                micros(times[reps - 1]),
            );
            let mut traced = Traced {
                host: HostSys::new(),
                log: Vec::new(),
            };
            resolve_with(ReadStrategyArg::Auto, Some(path), &mut traced);
            for line in traced.log {
                println!("  {line}");
            }
        }
    }

    #[test]
    fn commands_probe_the_path_they_read() {
        let probe = |args: &[&str]| {
            probe_path(&Cli::parse_from(
                std::iter::once("rarpar").chain(args.iter().copied()),
            ))
        };
        assert_eq!(probe(&["rel"]), Some("rel".into()));
        assert_eq!(probe(&["auto", "a", "b"]), Some("a".into()));
        assert_eq!(probe(&["par", "verify", "s.par2"]), Some("s.par2".into()));
        assert_eq!(probe(&["par", "repair", "s.par2"]), Some("s.par2".into()));
        assert_eq!(
            probe(&["par", "create", "--base-path", "src", "o.par2", "f1", "f2"]),
            Some(PathBuf::from("src").join("f1"))
        );
        assert_eq!(probe(&["par3", "verify", "s.par3"]), Some("s.par3".into()));
        assert_eq!(probe(&["par3", "repair", "s.par3"]), Some("s.par3".into()));
        assert_eq!(
            probe(&["par3", "create", "o.par3", "f1"]),
            Some("f1".into())
        );
        assert_eq!(
            probe(&["par3", "create", "--base-path", "src", "o.par3", "f1"]),
            Some(PathBuf::from("src").join("f1"))
        );
        assert_eq!(probe(&["par3", "create", "o.par3", "-"]), None);
        assert_eq!(probe(&["par3", "create", "o.par3"]), None);
        assert_eq!(
            probe(&["par3", "inside", "insert", "--in-place", "a.rar"]),
            Some("a.rar".into())
        );
        assert_eq!(
            probe(&["par3", "inside", "remove", "--in-place", "a.rar"]),
            None
        );
        assert_eq!(probe(&["xz", "test", "a.xz"]), None);

        let cli = Cli::parse_from([
            "rarpar",
            "--read-strategy",
            "sequential",
            "par3",
            "verify",
            "s",
        ]);
        assert_eq!(cli.read_strategy, ReadStrategyArg::Sequential);
        let cli = Cli::parse_from([
            "rarpar",
            "par",
            "verify",
            "--read-strategy",
            "prefetch",
            "s",
        ]);
        assert_eq!(cli.read_strategy, ReadStrategyArg::Prefetch);
        assert_eq!(
            Cli::parse_from(["rarpar", "s"]).read_strategy,
            ReadStrategyArg::Auto
        );
    }
}
