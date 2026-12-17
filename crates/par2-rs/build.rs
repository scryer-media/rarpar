//! Names the MD5 backends the crate compiles, so the source says it once.
//!
//! - `par2_md5_asm`: the in-crate assembly MD5 (`md5_asm`), on x86-64, 32-bit
//!   x86, little-endian AArch64 and ARMv7 with `crypto-native` on.
//! - `par2_md5_rustcrypto`: the RustCrypto `md-5` backend, with `crypto-rust`
//!   on or on any target the assembly does not cover.
//! - `par2_arm_neon_target`: a 32-bit ARM target built with NEON as its
//!   baseline, so NEON assembly restores `.fpu neon` after itself rather
//!   than `.fpu vfpv3-d16`.

use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(par2_bench_diagnostics)");
    println!("cargo::rustc-check-cfg=cfg(par2_md5_asm)");
    println!("cargo::rustc-check-cfg=cfg(par2_md5_rustcrypto)");
    println!("cargo::rustc-check-cfg=cfg(par2_arm_neon_target)");
    println!("cargo::rerun-if-env-changed=PAR2_BENCH_DIAGNOSTICS");
    if env::var_os("PAR2_BENCH_DIAGNOSTICS").is_some() {
        println!("cargo::rustc-cfg=par2_bench_diagnostics");
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    // 32-bit ARM: ARMv7 targets only (the routines use ARMv7 unaligned word
    // loads and assemble as ARM or Thumb-2). Stable Rust reports no ARM
    // target features to `cfg`, so the target name decides.
    let target = env::var("TARGET").unwrap_or_default();
    let armv7 = target.starts_with("armv7") || target.starts_with("thumbv7");
    let asm_target = arch == "x86_64"
        || arch == "x86"
        || (arch == "aarch64" && endian == "little")
        || (arch == "arm" && endian == "little" && armv7);
    if arch == "arm" && target.starts_with("thumbv7neon") {
        println!("cargo::rustc-cfg=par2_arm_neon_target");
    }
    let native = env::var_os("CARGO_FEATURE_CRYPTO_NATIVE").is_some();
    let rust = env::var_os("CARGO_FEATURE_CRYPTO_RUST").is_some();
    if asm_target && native {
        println!("cargo::rustc-cfg=par2_md5_asm");
    }
    if rust || !asm_target {
        println!("cargo::rustc-cfg=par2_md5_rustcrypto");
    }
}
