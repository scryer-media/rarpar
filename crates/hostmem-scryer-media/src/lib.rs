//! **Internal crate.** It is part of the scryer-media archive crates
//! (`par2-rs`, `par3-rs`) and is published only so they can depend on it. Its
//! API carries no stability promise and outside use is not supported.
//!
//! How much memory this host gives the process.
//!
//! [`host_memory`] is the machine's physical memory, narrowed by the memory
//! limit of the cgroup the process runs under on Linux (cgroup v1 or v2, the
//! tightest of the cgroup and its ancestors). Libraries size their default
//! budgets from it; it reads `/proc` and `/sys` on Linux and asks the
//! operating system elsewhere, and returns `None` where neither answers.

#![warn(missing_docs)]

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};

/// The memory this host gives the process, or `None` when it cannot be read.
pub fn host_memory() -> Option<u64> {
    host_memory_bytes(physical_memory_bytes(), cgroup_memory_limit_bytes())
}

/// The memory this process may use: physical memory, narrowed by the
/// cgroup limit when the process runs under one.
fn host_memory_bytes(physical: Option<u64>, cgroup: Option<u64>) -> Option<u64> {
    match (physical, cgroup) {
        (Some(physical), Some(cgroup)) => Some(physical.min(cgroup)),
        (physical, cgroup) => physical.or(cgroup),
    }
}

#[cfg(target_os = "linux")]
fn cgroup_memory_limit_bytes() -> Option<u64> {
    let membership = fs::read_to_string("/proc/self/cgroup").ok()?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok();
    cgroup_memory_limit_from(&membership, mountinfo.as_deref(), |path| {
        fs::read_to_string(path).ok()
    })
}

#[cfg(not(target_os = "linux"))]
fn cgroup_memory_limit_bytes() -> Option<u64> {
    None
}

/// Where a cgroup hierarchy is mounted: the directory, and the cgroup path
/// that directory shows (`/` unless only part of the hierarchy is mounted).
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct CgroupMount {
    point: PathBuf,
    root: String,
}

#[cfg(any(target_os = "linux", test))]
impl CgroupMount {
    fn fixed(point: &str) -> Self {
        Self {
            point: PathBuf::from(point),
            root: "/".to_owned(),
        }
    }

    /// `cgroup` (a path from `/proc/self/cgroup`) relative to this mount, or
    /// `None` when the mount does not show it.
    fn relative<'a>(&self, cgroup: &'a str) -> Option<&'a str> {
        let root = self.root.trim_end_matches('/');
        if root.is_empty() {
            return Some(cgroup);
        }
        let rest = cgroup.strip_prefix(root)?;
        (rest.is_empty() || rest.starts_with('/')).then_some(rest)
    }
}

/// The cgroup v2 mount and the cgroup v1 mount carrying the memory
/// controller, from the text of `/proc/self/mountinfo`. A v1 controller can
/// be co-mounted with others (`/sys/fs/cgroup/cpu,memory`), and a hybrid
/// host mounts v2 at `/sys/fs/cgroup/unified`, so neither sits at a fixed
/// path. Each line is `id parent dev root point options [tags] - fstype
/// source superoptions`.
#[cfg(any(target_os = "linux", test))]
fn cgroup_mounts(mountinfo: &str) -> (Vec<CgroupMount>, Vec<CgroupMount>) {
    let mut v2 = Vec::new();
    let mut v1_memory = Vec::new();
    for line in mountinfo.lines() {
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let mut head = head.split(' ');
        let (Some(root), Some(point)) = (head.nth(3), head.next()) else {
            continue;
        };
        let mut tail = tail.split(' ');
        let (Some(fstype), Some(_source), Some(options)) = (tail.next(), tail.next(), tail.next())
        else {
            continue;
        };
        let mount = CgroupMount {
            point: PathBuf::from(unescape_mount_field(point)),
            root: unescape_mount_field(root),
        };
        match fstype {
            "cgroup2" => v2.push(mount),
            "cgroup" if options.split(',').any(|option| option == "memory") => {
                v1_memory.push(mount);
            }
            _ => {}
        }
    }
    (v2, v1_memory)
}

/// mountinfo writes space, tab, newline and backslash as `\ooo` octal.
#[cfg(any(target_os = "linux", test))]
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let octal = bytes.get(at + 1..at + 4).filter(|digits| {
            bytes[at] == b'\\' && digits.iter().all(|digit| (b'0'..=b'7').contains(digit))
        });
        match octal {
            Some(digits) => {
                let value = digits
                    .iter()
                    .fold(0u32, |value, digit| value * 8 + u32::from(digit - b'0'));
                out.push(value as u8);
                at += 4;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The tightest memory limit on the cgroup named in `membership` (the text of
/// `/proc/self/cgroup`) or any of its ancestors. cgroup v2 limits come from
/// `memory.max` under the `cgroup2` mount, v1 limits from
/// `memory.limit_in_bytes` under the `cgroup` mount whose super options name
/// the memory controller, both found in `mountinfo` (the text of
/// `/proc/self/mountinfo`). Without mountinfo the conventional
/// `/sys/fs/cgroup` and `/sys/fs/cgroup/memory` are tried. When the named
/// directory is not visible (a container whose cgroup namespace shows the
/// host path), the mount's own file is used. `read` returns a file's text,
/// so tests supply values without touching the host's cgroups.
#[cfg(any(target_os = "linux", test))]
fn cgroup_memory_limit_from(
    membership: &str,
    mountinfo: Option<&str>,
    read: impl Fn(&Path) -> Option<String>,
) -> Option<u64> {
    let (v2, v1_memory) = match mountinfo {
        Some(text) => cgroup_mounts(text),
        None => (
            vec![CgroupMount::fixed("/sys/fs/cgroup")],
            vec![CgroupMount::fixed("/sys/fs/cgroup/memory")],
        ),
    };
    let mut tightest: Option<u64> = None;
    for line in membership.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (mounts, file) = if controllers.is_empty() {
            (&v2, "memory.max")
        } else if controllers.split(',').any(|name| name == "memory") {
            (&v1_memory, "memory.limit_in_bytes")
        } else {
            continue;
        };
        // Prefer a mount that shows this cgroup; otherwise the first one,
        // read at its own root.
        let Some((mount, relative)) = mounts
            .iter()
            .find_map(|mount| mount.relative(path).map(|relative| (mount, relative)))
            .or_else(|| mounts.first().map(|mount| (mount, path)))
        else {
            continue;
        };
        let limit = cgroup_limit_along(&mount.point, relative, file, &read);
        tightest = match (tightest, limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    tightest
}

#[cfg(any(target_os = "linux", test))]
fn cgroup_limit_along(
    root: &Path,
    cgroup: &str,
    file: &str,
    read: &impl Fn(&Path) -> Option<String>,
) -> Option<u64> {
    let mut tightest: Option<u64> = None;
    let mut found = false;
    let mut dir = PathBuf::from(cgroup.trim_start_matches('/'));
    loop {
        if let Some(text) = read(&root.join(&dir).join(file)) {
            found = true;
            // `max` (v2) is no limit; v1 reports "no limit" as a huge number,
            // which the physical-memory minimum absorbs.
            if let Ok(bytes) = text.trim().parse::<u64>() {
                tightest = Some(tightest.map_or(bytes, |current| current.min(bytes)));
            }
        }
        if !dir.pop() {
            break;
        }
    }
    if !found {
        return read(&root.join(file)).and_then(|text| text.trim().parse::<u64>().ok());
    }
    tightest
}

#[cfg(unix)]
fn physical_memory_bytes() -> Option<u64> {
    // SAFETY: `sysconf` takes no pointers and only reads configuration.
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if pages <= 0 || page_size <= 0 {
        return None;
    }
    (pages as u64).checked_mul(page_size as u64)
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WindowsMemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    available_phys: u64,
    total_page_file: u64,
    available_page_file: u64,
    total_virtual: u64,
    available_virtual: u64,
    available_extended_virtual: u64,
}

#[cfg(target_os = "windows")]
unsafe extern "system" {
    fn GlobalMemoryStatusEx(status: *mut WindowsMemoryStatusEx) -> i32;
}

#[cfg(target_os = "windows")]
fn physical_memory_bytes() -> Option<u64> {
    let mut status = WindowsMemoryStatusEx {
        length: std::mem::size_of::<WindowsMemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        available_phys: 0,
        total_page_file: 0,
        available_page_file: 0,
        total_virtual: 0,
        available_virtual: 0,
        available_extended_virtual: 0,
    };
    // SAFETY: the Windows API writes exactly the documented structure into a
    // valid, size-initialized mutable buffer, and does not retain the pointer.
    let success = unsafe { GlobalMemoryStatusEx(&mut status) } != 0;
    success.then_some(status.total_phys)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn physical_memory_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&Path) -> Option<String> + 'a {
        move |path| {
            entries
                .iter()
                .find(|(name, _)| Path::new(name) == path)
                .map(|(_, text)| (*text).to_owned())
        }
    }

    #[test]
    fn a_cgroup_v2_limit_narrows_the_memory_default() {
        let read = files(&[
            (
                "/sys/fs/cgroup/system.slice/app.service/memory.max",
                "2147483648\n",
            ),
            ("/sys/fs/cgroup/system.slice/memory.max", "max\n"),
        ]);
        let cgroup = cgroup_memory_limit_from("0::/system.slice/app.service\n", None, read);
        assert_eq!(cgroup, Some(2 << 30));
        let host = host_memory_bytes(Some(64 << 30), cgroup);
        assert_eq!(host, Some(2 << 30));
        let host = host_memory_bytes(Some(64 << 30), Some(16 << 30));
        assert_eq!(host, Some(16 << 30));
    }

    #[test]
    fn a_cgroup_v2_ancestor_limit_applies_to_its_descendants() {
        let read = files(&[
            ("/sys/fs/cgroup/a/b/memory.max", "max"),
            ("/sys/fs/cgroup/a/memory.max", "4294967296"),
        ]);
        assert_eq!(
            cgroup_memory_limit_from("0::/a/b", None, read),
            Some(4 << 30)
        );
    }

    #[test]
    fn an_unlimited_cgroup_leaves_physical_memory_in_charge() {
        let read = files(&[("/sys/fs/cgroup/memory.max", "max\n")]);
        assert_eq!(cgroup_memory_limit_from("0::/\n", None, read), None);
        assert_eq!(host_memory_bytes(Some(32 << 30), None), Some(32 << 30));
        assert_eq!(host_memory_bytes(None, None), None);
        assert_eq!(host_memory_bytes(None, Some(1 << 30)), Some(1 << 30));
    }

    #[test]
    fn a_cgroup_v1_memory_controller_limit_is_read() {
        let membership = "12:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n";
        let read = files(&[(
            "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes",
            "1073741824\n",
        )]);
        assert_eq!(
            cgroup_memory_limit_from(membership, None, read),
            Some(1 << 30)
        );
    }

    #[test]
    fn a_namespaced_cgroup_path_falls_back_to_the_mount_root() {
        let read = files(&[("/sys/fs/cgroup/memory/memory.limit_in_bytes", "536870912")]);
        assert_eq!(
            cgroup_memory_limit_from("4:memory:/docker/abc", None, &read),
            Some(512 << 20)
        );
        let read = files(&[("/sys/fs/cgroup/memory.max", "805306368")]);
        assert_eq!(
            cgroup_memory_limit_from("0::/kubepods/pod1/ctr", None, read),
            Some(768 << 20)
        );
    }

    #[test]
    fn a_v1_unlimited_sentinel_does_not_raise_the_default() {
        let read = files(&[(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "9223372036854771712",
        )]);
        let cgroup = cgroup_memory_limit_from("4:memory:/", None, read);
        let host = host_memory_bytes(Some(8 << 30), cgroup);
        assert_eq!(host, Some(8 << 30));
    }

    const V2_ONLY_MOUNTINFO: &str = "\
22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
30 24 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
";

    #[test]
    fn mountinfo_locates_a_cgroup_v2_only_hierarchy() {
        let (v2, v1_memory) = cgroup_mounts(V2_ONLY_MOUNTINFO);
        assert_eq!(v2, vec![CgroupMount::fixed("/sys/fs/cgroup")]);
        assert!(v1_memory.is_empty());
        let read = files(&[
            ("/sys/fs/cgroup/user.slice/app.scope/memory.max", "max\n"),
            ("/sys/fs/cgroup/user.slice/memory.max", "3221225472\n"),
        ]);
        assert_eq!(
            cgroup_memory_limit_from("0::/user.slice/app.scope\n", Some(V2_ONLY_MOUNTINFO), read),
            Some(3 << 30)
        );
    }

    #[test]
    fn mountinfo_locates_a_v1_memory_controller_co_mounted_with_cpu() {
        let mountinfo = "\
24 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
25 24 0:23 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:3 - tmpfs tmpfs ro,mode=755
31 25 0:27 / /sys/fs/cgroup/cpu,memory rw,nosuid,nodev,noexec,relatime shared:5 - cgroup cgroup rw,cpu,memory
32 25 0:28 / /sys/fs/cgroup/blkio rw,nosuid,nodev,noexec,relatime shared:6 - cgroup cgroup rw,blkio
";
        let (v2, v1_memory) = cgroup_mounts(mountinfo);
        assert!(v2.is_empty());
        assert_eq!(
            v1_memory,
            vec![CgroupMount::fixed("/sys/fs/cgroup/cpu,memory")]
        );
        let membership = "5:blkio:/docker/abc\n4:cpu,memory:/docker/abc\n";
        let read = files(&[
            (
                "/sys/fs/cgroup/cpu,memory/docker/abc/memory.limit_in_bytes",
                "1073741824\n",
            ),
            // The conventional path is not where this host mounts the controller.
            (
                "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes",
                "4096\n",
            ),
        ]);
        assert_eq!(
            cgroup_memory_limit_from(membership, Some(mountinfo), read),
            Some(1 << 30)
        );
    }

    #[test]
    fn mountinfo_locates_both_hierarchies_on_a_hybrid_host() {
        let mountinfo = "\
25 24 0:23 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:3 - tmpfs tmpfs ro,mode=755
26 25 0:24 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate
33 25 0:29 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:7 - cgroup cgroup rw,memory
";
        let (v2, v1_memory) = cgroup_mounts(mountinfo);
        assert_eq!(v2, vec![CgroupMount::fixed("/sys/fs/cgroup/unified")]);
        assert_eq!(v1_memory, vec![CgroupMount::fixed("/sys/fs/cgroup/memory")]);
        let membership = "0::/system.slice/app.service\n7:memory:/system.slice/app.service\n";
        let read = files(&[
            (
                "/sys/fs/cgroup/unified/system.slice/app.service/memory.max",
                "1073741824\n",
            ),
            (
                "/sys/fs/cgroup/memory/system.slice/app.service/memory.limit_in_bytes",
                "2147483648\n",
            ),
        ]);
        assert_eq!(
            cgroup_memory_limit_from(membership, Some(mountinfo), &read),
            Some(1 << 30)
        );
        // A v2 hierarchy without the memory controller leaves the v1 limit.
        let read = files(&[(
            "/sys/fs/cgroup/memory/system.slice/app.service/memory.limit_in_bytes",
            "2147483648\n",
        )]);
        assert_eq!(
            cgroup_memory_limit_from(membership, Some(mountinfo), read),
            Some(2 << 30)
        );
    }

    #[test]
    fn a_mount_of_part_of_the_hierarchy_is_read_relative_to_its_root() {
        let mountinfo = "\
40 39 0:26 /docker/abc /sys/fs/cgroup\\040x rw,nosuid shared:4 - cgroup2 cgroup2 rw
";
        let (v2, _) = cgroup_mounts(mountinfo);
        assert_eq!(
            v2,
            vec![CgroupMount {
                point: PathBuf::from("/sys/fs/cgroup x"),
                root: "/docker/abc".to_owned(),
            }]
        );
        let read = files(&[("/sys/fs/cgroup x/inner/memory.max", "536870912")]);
        assert_eq!(
            cgroup_memory_limit_from("0::/docker/abc/inner", Some(mountinfo), read),
            Some(512 << 20)
        );
        // No cgroup mount at all: nothing to read, even at the usual paths.
        let read = files(&[("/sys/fs/cgroup/memory.max", "4096")]);
        assert_eq!(
            cgroup_memory_limit_from(
                "0::/",
                Some("24 22 0:22 / /sys rw - sysfs sysfs rw\n"),
                read
            ),
            None
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_global_memory_status_reports_physical_memory() {
        assert!(physical_memory_bytes().is_some_and(|bytes| bytes > 0));
    }
}
