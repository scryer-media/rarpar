//! The size of this host's last-level data cache.
//!
//! One number, read once: the largest data or unified cache the processor
//! reports. It sizes working sets that must stay cached between passes. It is
//! a size, not a topology: nothing here asks which cores share the cache or
//! what kind of core runs a thread.

/// Bytes in the last-level data cache, or `None` when the host does not say.
pub(crate) fn last_level_cache_bytes() -> Option<usize> {
    static BYTES: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| probe().filter(|&bytes| bytes != 0))
}

/// The deterministic cache leaves: Intel's leaf 4 and AMD's `0x8000_001D`
/// share one layout. The highest-level data or unified cache wins.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn probe() -> Option<usize> {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::{__cpuid, __cpuid_count};
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::{__cpuid, __cpuid_count};
    let deterministic = |leaf: u32| {
        (0..32)
            .map(|subleaf| __cpuid_count(leaf, subleaf))
            .take_while(|regs| regs.eax & 0x1f != 0)
            // Kind 1 is a data cache and 3 a unified one; 2 holds code only.
            .filter(|regs| matches!(regs.eax & 0x1f, 1 | 3))
            .map(|regs| {
                let level = (regs.eax >> 5) & 0x7;
                let line = (regs.ebx & 0xfff) as usize + 1;
                let partitions = ((regs.ebx >> 12) & 0x3ff) as usize + 1;
                let ways = (regs.ebx >> 22) as usize + 1;
                let sets = regs.ecx as usize + 1;
                (level, ways * partitions * line * sets)
            })
            .max()
            .map(|(_, bytes)| bytes)
    };
    let intel = (__cpuid(0).eax >= 4).then(|| deterministic(4)).flatten();
    intel.or_else(|| {
        const AMD_LEAF: u32 = 0x8000_001d;
        (__cpuid(0x8000_0000).eax >= AMD_LEAF && __cpuid(0x8000_0001).ecx & (1 << 22) != 0)
            .then(|| deterministic(AMD_LEAF))
            .flatten()
    })
}

#[cfg(all(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    target_vendor = "apple"
))]
fn probe() -> Option<usize> {
    // Apple silicon has no L3; its last level is the cluster L2, reported per
    // performance level. The plain key answers on Intel Macs' successors too.
    [
        c"hw.l3cachesize",
        c"hw.perflevel0.l2cachesize",
        c"hw.l2cachesize",
    ]
    .into_iter()
    .find_map(|name| {
        let mut value = 0u64;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: `name` is NUL-terminated, and `value`/`len` describe one
        // writable `u64` that outlives the call; nothing is retained.
        let status = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&raw mut value).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (status == 0 && value != 0)
            .then(|| usize::try_from(value).ok())
            .flatten()
    })
}

#[cfg(all(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    any(target_os = "linux", target_os = "android")
))]
fn probe() -> Option<usize> {
    let cache = std::path::Path::new("/sys/devices/system/cpu/cpu0/cache");
    (0..16)
        .map_while(|index| {
            let dir = cache.join(format!("index{index}"));
            let kind = std::fs::read_to_string(dir.join("type")).ok()?;
            let level = std::fs::read_to_string(dir.join("level")).ok();
            let size = std::fs::read_to_string(dir.join("size")).ok();
            Some((kind, level, size))
        })
        .filter(|(kind, ..)| matches!(kind.trim(), "Data" | "Unified"))
        .filter_map(|(_, level, size)| {
            Some((
                level?.trim().parse::<u32>().ok()?,
                parse_sysfs_size(&size?)?,
            ))
        })
        .max()
        .map(|(_, bytes)| bytes)
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
)))]
fn probe() -> Option<usize> {
    None
}

/// A sysfs cache size: a decimal count with an optional `K`, `M` or `G`.
#[cfg_attr(
    not(all(
        not(any(target_arch = "x86", target_arch = "x86_64")),
        any(target_os = "linux", target_os = "android")
    )),
    allow(dead_code)
)]
fn parse_sysfs_size(text: &str) -> Option<usize> {
    let text = text.trim();
    let (digits, shift) = match text.as_bytes().last()? {
        b'K' | b'k' => (&text[..text.len() - 1], 10),
        b'M' | b'm' => (&text[..text.len() - 1], 20),
        b'G' | b'g' => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    digits.parse::<usize>().ok()?.checked_mul(1 << shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysfs_sizes_parse_with_and_without_a_unit() {
        assert_eq!(parse_sysfs_size("32K\n"), Some(32 << 10));
        assert_eq!(parse_sysfs_size("12288K"), Some(12 << 20));
        assert_eq!(parse_sysfs_size("16M"), Some(16 << 20));
        assert_eq!(parse_sysfs_size("65536"), Some(65_536));
        assert_eq!(parse_sysfs_size(""), None);
        assert_eq!(parse_sysfs_size("K"), None);
    }

    #[test]
    fn a_reported_cache_is_at_least_a_first_level_one() {
        if let Some(bytes) = last_level_cache_bytes() {
            assert!(bytes >= 8 * 1024, "{bytes}");
        }
    }
}
