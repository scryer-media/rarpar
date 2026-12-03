//! `--read-strategy`: the read shape PAR2 and PAR3 are given, picked once
//! per run from the storage under the input when the flag is `auto`.
//!
//! On Linux the input's device is followed through sysfs: a partition to its
//! disk, and a device built on others (md, dm, bcache, flashcache and the
//! like, which list them under `slaves/`) to every member. Any rotating
//! member makes the input rotating, so a cache device in front of spinning
//! disks counts as spinning. A file system whose device number names no
//! block device (btrfs subvolumes and the like) is followed through the
//! mount's source in `/proc/self/mountinfo`. Network and other non-block
//! file systems, and macOS and Windows, cannot be told and take the
//! libraries' default.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rarpar::cli::{Cli, Command, Par3Command, Par3InsideCommand, ParCommand, ReadStrategyArg};

/// What the storage under the input is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Medium {
    NonRotational,
    Rotational,
    Unknown,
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
                Medium::Unknown => "unknown",
            }),
            "shape": self.shape.name(),
            "detection_syscalls": self.syscalls,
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
/// command whose reads no shape governs (RAR, xz, PAR3 creation and removal).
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
        resolve_with(requested, path, &mut HostSys::default())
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
    let (medium, shape) = match requested {
        ReadStrategyArg::Sequential => (None, Shape::Sequential),
        ReadStrategyArg::Positioned => (None, Shape::Positioned),
        ReadStrategyArg::Prefetch => (None, Shape::Prefetch),
        ReadStrategyArg::Auto => {
            let medium = path.map_or(Medium::Unknown, |path| detect(sys, path));
            let shape = match medium {
                Medium::Rotational => Shape::Prefetch,
                Medium::NonRotational | Medium::Unknown => Shape::Positioned,
            };
            (Some(medium), shape)
        }
    };
    Resolution {
        requested,
        medium,
        shape,
        syscalls: sys.calls(),
    }
}

/// The queries detection makes, each costing the system calls it reports in
/// [`Sys::calls`].
pub(crate) trait Sys {
    /// The device number of the file system holding `path`.
    fn device(&mut self, path: &Path) -> Option<u64>;
    /// The device number a block special file names.
    fn block_device(&mut self, path: &Path) -> Option<u64>;
    /// `path` with every symbolic link resolved.
    fn real_path(&mut self, path: &Path) -> Option<PathBuf>;
    /// A small text file's contents.
    fn read(&mut self, path: &Path) -> Option<String>;
    /// A directory's entry names.
    fn list(&mut self, dir: &Path) -> Option<Vec<String>>;
    /// System calls made so far.
    fn calls(&self) -> u32;
}

/// Most devices visited, and most layers deep, before detection gives up.
const MAX_DEVICES: u32 = 64;
const MAX_DEPTH: u32 = 8;

pub(crate) fn detect(sys: &mut impl Sys, path: &Path) -> Medium {
    // An output not written yet is judged by its directory.
    let (path, device) = match sys.device(path) {
        Some(device) => (path, device),
        None => match path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => match sys.device(parent) {
                Some(device) => (parent, device),
                None => return Medium::Unknown,
            },
            None => match sys.device(Path::new(".")) {
                Some(device) => (Path::new("."), device),
                None => return Medium::Unknown,
            },
        },
    };
    let device = if major(device) != 0 {
        device
    } else {
        let Some(real) = sys.real_path(path) else {
            return Medium::Unknown;
        };
        let Some(mounts) = sys.read(Path::new("/proc/self/mountinfo")) else {
            return Medium::Unknown;
        };
        let Some(source) = mount_source(&mounts, &real) else {
            return Medium::Unknown;
        };
        if !source.starts_with("/dev/") {
            return Medium::Unknown;
        }
        match sys.block_device(Path::new(&source)) {
            Some(device) if major(device) != 0 => device,
            _ => return Medium::Unknown,
        }
    };
    let node = PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        major(device),
        minor(device)
    ));
    let mut visits = 0;
    walk(sys, &node, 0, &mut visits)
}

fn walk(sys: &mut impl Sys, node: &Path, depth: u32, visits: &mut u32) -> Medium {
    *visits += 1;
    if depth > MAX_DEPTH || *visits > MAX_DEVICES {
        return Medium::Unknown;
    }
    if let Some(members) = sys.list(&node.join("slaves"))
        && !members.is_empty()
    {
        let mut all_flash = true;
        for member in members {
            let member = Path::new("/sys/class/block").join(member);
            match walk(sys, &member, depth + 1, visits) {
                Medium::Rotational => return Medium::Rotational,
                Medium::Unknown => all_flash = false,
                Medium::NonRotational => {}
            }
        }
        return if all_flash {
            Medium::NonRotational
        } else {
            Medium::Unknown
        };
    }
    // A partition has no queue of its own; its disk's is one level up.
    let flag = sys
        .read(&node.join("queue/rotational"))
        .or_else(|| sys.read(&node.join("../queue/rotational")));
    match flag.as_deref().map(str::trim) {
        Some("1") => Medium::Rotational,
        Some("0") => Medium::NonRotational,
        _ => Medium::Unknown,
    }
}

/// The source of the mount holding `real`: the entry with the longest mount
/// point containing it, the later of equals, as later mounts cover earlier
/// ones.
fn mount_source(mounts: &str, real: &Path) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(mount_point) = fields.get(4).map(|field| unescape(field)) else {
            continue;
        };
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        let Some(source) = fields.get(separator + 2).map(|field| unescape(field)) else {
            continue;
        };
        let mount_point = Path::new(&mount_point);
        if !real.starts_with(mount_point) {
            continue;
        }
        let length = mount_point.as_os_str().len();
        if best.as_ref().is_none_or(|(best, _)| length >= *best) {
            best = Some((length, source));
        }
    }
    best.map(|(_, source)| source)
}

/// mountinfo's octal escapes (`\040` for a space) undone.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && let Some(code) = bytes
                .get(index + 1..index + 4)
                .and_then(|digits| std::str::from_utf8(digits).ok())
                .and_then(|digits| u8::from_str_radix(digits, 8).ok())
        {
            out.push(code);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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
    fn device(&mut self, _: &Path) -> Option<u64> {
        None
    }
    fn block_device(&mut self, _: &Path) -> Option<u64> {
        None
    }
    fn real_path(&mut self, _: &Path) -> Option<PathBuf> {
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
}

/// The host's file system, counting each call: one `statx` per metadata
/// query; `openat`, each `read` and `close` for a file; `openat`, two
/// `getdents64` and `close` for a directory (sysfs directories fit one
/// buffer); one `openat` for a file or directory that is absent.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Default)]
struct HostSys {
    calls: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Sys for HostSys {
    fn device(&mut self, path: &Path) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        self.calls += 1;
        std::fs::metadata(path).ok().map(|metadata| metadata.dev())
    }

    fn block_device(&mut self, path: &Path) -> Option<u64> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        self.calls += 1;
        let metadata = std::fs::metadata(path).ok()?;
        metadata
            .file_type()
            .is_block_device()
            .then(|| metadata.rdev())
    }

    fn real_path(&mut self, path: &Path) -> Option<PathBuf> {
        use std::os::fd::AsRawFd;
        self.calls += 1;
        let file = std::fs::File::open(path).ok()?;
        self.calls += 2;
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
    }

    fn read(&mut self, path: &Path) -> Option<String> {
        use std::io::Read;
        self.calls += 1;
        let mut file = std::fs::File::open(path).ok()?;
        let mut text = Vec::new();
        let mut buffer = [0; 16 << 10];
        loop {
            self.calls += 1;
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => text.extend_from_slice(&buffer[..read]),
                Err(_) => {
                    self.calls += 1;
                    return None;
                }
            }
        }
        self.calls += 1;
        String::from_utf8(text).ok()
    }

    fn list(&mut self, dir: &Path) -> Option<Vec<String>> {
        self.calls += 1;
        let entries = std::fs::read_dir(dir).ok()?;
        self.calls += 3;
        Some(
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect(),
        )
    }

    fn calls(&self) -> u32 {
        self.calls
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use clap::Parser;

    use super::*;

    /// A host described by its answers, counting one call per query.
    #[derive(Default)]
    struct Fake {
        devices: HashMap<PathBuf, u64>,
        blocks: HashMap<PathBuf, u64>,
        real: HashMap<PathBuf, PathBuf>,
        files: HashMap<PathBuf, String>,
        dirs: HashMap<PathBuf, Vec<String>>,
        calls: u32,
    }

    impl Fake {
        fn device(mut self, path: &str, major: u64, minor: u64) -> Self {
            self.devices.insert(path.into(), make(major, minor));
            self
        }
        fn disk(mut self, node: &str, rotational: bool) -> Self {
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
    }

    impl Sys for Fake {
        fn device(&mut self, path: &Path) -> Option<u64> {
            self.calls += 1;
            self.devices.get(path).copied()
        }
        fn block_device(&mut self, path: &Path) -> Option<u64> {
            self.calls += 1;
            self.blocks.get(path).copied()
        }
        fn real_path(&mut self, path: &Path) -> Option<PathBuf> {
            self.calls += 1;
            self.real.get(path).cloned()
        }
        fn read(&mut self, path: &Path) -> Option<String> {
            self.calls += 1;
            self.files.get(path).cloned()
        }
        fn list(&mut self, dir: &Path) -> Option<Vec<String>> {
            self.calls += 1;
            self.dirs.get(dir).cloned()
        }
        fn calls(&self) -> u32 {
            self.calls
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
        assert_eq!(resolution.syscalls, 3);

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
        // stat, slaves, own queue (absent), the disk's queue.
        assert_eq!(resolution.syscalls, 4);
    }

    #[test]
    fn any_spinning_member_of_a_layer_makes_it_spinning() {
        // A dm cache over an md array of disk partitions and an md mirror of
        // flash partitions, as a NAS with an SSD cache builds it.
        let mut fake = Fake::default()
            .device("/volume/set.par2", 248, 3)
            .members("/sys/dev/block/248:3", &["dm-1", "dm-2"])
            .members("/sys/class/block/dm-1", &["md3"])
            .members("/sys/class/block/md3", &["nvme0n1p1", "nvme1n1p1"])
            .disk("/sys/class/block/nvme0n1", false)
            .partition_of("/sys/class/block/nvme0n1p1", "/sys/class/block/nvme0n1")
            .partition_of("/sys/class/block/nvme1n1p1", "/sys/class/block/nvme0n1")
            .members("/sys/class/block/dm-2", &["md2"])
            .members("/sys/class/block/md2", &["sda5", "sdb5"])
            .disk("/sys/class/block/sda", true)
            .partition_of("/sys/class/block/sda5", "/sys/class/block/sda")
            .partition_of("/sys/class/block/sdb5", "/sys/class/block/sda");
        let resolution = auto(&mut fake, "/volume/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Rotational));
        assert_eq!(resolution.shape, Shape::Prefetch);
        // stat; slaves of dm-3, dm-1 and md3; three queries for each flash
        // partition; slaves of dm-2 and md2; three for sda5, where the walk
        // stops: sdb5 is never asked.
        assert_eq!(resolution.syscalls, 15);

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
    fn a_member_that_cannot_be_told_leaves_a_flash_layer_untold() {
        let mut fake = Fake::default()
            .device("/v/set.par2", 9, 0)
            .members("/sys/dev/block/9:0", &["nvme0n1", "mystery"])
            .disk("/sys/class/block/nvme0n1", false);
        let resolution = auto(&mut fake, "/v/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown));
        assert_eq!(resolution.shape, Shape::Positioned);
    }

    #[test]
    fn a_subvolume_is_followed_through_its_mount_source() {
        let mounts = "\
18 0 9:0 / / rw - ext4 /dev/md0 rw
42 18 0:34 /@syno /volume1 rw - btrfs /dev/mapper/cachedev_0 rw
65 42 0:34 /@syno/homes /volume1/a\\040b rw - btrfs /dev/mapper/other rw
";
        let mut fake = Fake::default()
            .device("/volume1/homes/me/bench/set.par3", 0, 41)
            .disk("/sys/dev/block/248:3", true);
        fake.real.insert(
            "/volume1/homes/me/bench/set.par3".into(),
            "/volume1/homes/me/bench/set.par3".into(),
        );
        fake.files
            .insert("/proc/self/mountinfo".into(), mounts.into());
        fake.blocks
            .insert("/dev/mapper/cachedev_0".into(), make(248, 3));
        let resolution = auto(&mut fake, "/volume1/homes/me/bench/set.par3");
        assert_eq!(resolution.shape, Shape::Prefetch);
        // stat, real path, mountinfo, source stat, slaves, queue.
        assert_eq!(resolution.syscalls, 6);

        assert_eq!(
            mount_source(mounts, Path::new("/volume1/a b/x")).as_deref(),
            Some("/dev/mapper/other")
        );
        assert_eq!(
            mount_source(mounts, Path::new("/volume10/x")).as_deref(),
            Some("/dev/md0")
        );
    }

    #[test]
    fn network_and_absent_storage_cannot_be_told() {
        let mounts = "30 18 0:50 / /mnt/nas rw - nfs4 nas:/export rw\n";
        let mut nfs = Fake::default().device("/mnt/nas/set.par2", 0, 50);
        nfs.real
            .insert("/mnt/nas/set.par2".into(), "/mnt/nas/set.par2".into());
        nfs.files
            .insert("/proc/self/mountinfo".into(), mounts.into());
        let resolution = auto(&mut nfs, "/mnt/nas/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown));
        assert_eq!(resolution.shape, Shape::Positioned);

        // A path that does not exist yet is judged by its directory; with
        // neither present nothing is told.
        let mut missing = Fake::default();
        let resolution = auto(&mut missing, "/nowhere/out.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown));
        assert_eq!(resolution.syscalls, 2);
    }

    #[test]
    fn deep_or_cyclic_layers_end_untold() {
        let mut fake = Fake::default()
            .device("/x/set.par2", 9, 0)
            .members("/sys/dev/block/9:0", &["md9"])
            .members("/sys/class/block/md9", &["md9"]);
        let resolution = auto(&mut fake, "/x/set.par2");
        assert_eq!(resolution.medium, Some(Medium::Unknown));
        assert!(resolution.syscalls <= 2 + MAX_DEPTH + 1);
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
        assert_eq!(probe(&["par3", "create", "o.par3", "f1"]), None);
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
