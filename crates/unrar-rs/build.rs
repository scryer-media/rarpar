//! Names the 32-bit ARM targets the crate's own NEON assembly covers, so the
//! source says it once.
//!
//! - `unrar_arm_kernel`: little-endian ARMv7 (ARM or Thumb-2). NEON is checked
//!   at run time. Stable Rust reports no ARM target features to `cfg`, so the
//!   target name decides ARMv7.
//! - `unrar_arm_neon_target`: a 32-bit ARM target built with NEON as its
//!   baseline, so the assembly restores `.fpu neon` after itself rather than
//!   `.fpu vfpv3-d16`.

use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(unrar_arm_kernel)");
    println!("cargo::rustc-check-cfg=cfg(unrar_arm_neon_target)");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let little = env::var("CARGO_CFG_TARGET_ENDIAN").is_ok_and(|endian| endian == "little");
    let target = env::var("TARGET").unwrap_or_default();
    let armv7 = target.starts_with("armv7") || target.starts_with("thumbv7");
    if arch == "arm" && little && armv7 {
        println!("cargo::rustc-cfg=unrar_arm_kernel");
        if target.starts_with("thumbv7neon") {
            println!("cargo::rustc-cfg=unrar_arm_neon_target");
        }
    }
}
