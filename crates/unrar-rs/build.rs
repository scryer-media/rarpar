//! Names the 32-bit ARM targets the crate's own NEON assembly covers, so the
//! source says it once.
//!
//! - `unrar_arm_kernel`: little-endian ARMv7 (ARM or Thumb-2). NEON is checked
//!   at run time. Stable Rust reports no ARM target features to `cfg`, so the
//!   target name decides ARMv7.
//! - `unrar_arm_neon_target`: a 32-bit ARM target built with NEON as its
//!   baseline, so the assembly restores `.fpu neon` after itself rather than
//!   `.fpu vfpv3-d16`.
//!
//! It also passes on the prefix AWS-LC puts on every symbol it exports, as
//! `UNRAR_AWS_LC_SYMBOL_PREFIX` (`aws_lc_0_48_0_` for aws-lc-sys 0.48.0,
//! empty for a build without one). `aws-lc-rs` re-exports aws-lc-sys's build
//! metadata, whose `libcrypto` is the prefixed library name, so the prefix
//! follows whatever aws-lc-sys the consumer's graph holds.

use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(unrar_arm_kernel)");
    println!("cargo::rustc-check-cfg=cfg(unrar_arm_neon_target)");
    println!(
        "cargo::rustc-env=UNRAR_AWS_LC_SYMBOL_PREFIX={}",
        aws_lc_symbol_prefix()
    );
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

// From `DEP_AWS_LC_RS_<version>_SYS_LIBCRYPTO`, set while `aws-lc-rs` is a
// dependency: `aws_lc_0_48_0_crypto` gives `aws_lc_0_48_0_`, `crypto` none.
fn aws_lc_symbol_prefix() -> String {
    env::vars()
        .find(|(name, _)| name.starts_with("DEP_AWS_LC_RS_") && name.ends_with("_SYS_LIBCRYPTO"))
        .and_then(|(_, library)| library.strip_suffix("crypto").map(str::to_owned))
        .unwrap_or_default()
}
