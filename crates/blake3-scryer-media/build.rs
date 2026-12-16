//! Names the targets the crate's own kernel covers, so the source says it
//! once.
//!
//! - `blake3_sm_kernel`: little-endian AArch64, and little-endian ARMv7 (ARM
//!   or Thumb-2), where NEON is checked at run time. Stable Rust reports no
//!   ARM target features to `cfg`, so the target name decides ARMv7.
//! - `blake3_sm_neon_target`: a 32-bit ARM target built with NEON as its
//!   baseline, so the kernel restores `.fpu neon` after itself rather than
//!   `.fpu vfpv3-d16`.

use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(blake3_sm_kernel)");
    println!("cargo::rustc-check-cfg=cfg(blake3_sm_neon_target)");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let little = env::var("CARGO_CFG_TARGET_ENDIAN").is_ok_and(|endian| endian == "little");
    let target = env::var("TARGET").unwrap_or_default();
    let armv7 = target.starts_with("armv7") || target.starts_with("thumbv7");
    if little && (arch == "aarch64" || (arch == "arm" && armv7)) {
        println!("cargo::rustc-cfg=blake3_sm_kernel");
    }
    if arch == "arm" && target.starts_with("thumbv7neon") {
        println!("cargo::rustc-cfg=blake3_sm_neon_target");
    }
}
