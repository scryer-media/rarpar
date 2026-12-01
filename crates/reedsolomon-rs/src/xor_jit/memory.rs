//! W^X executable memory + the non-standard-ABI call trampoline for the
//! XOR-JIT tier.
//!
//! Generated code is written to a fresh anonymous mapping, then flipped to
//! read+execute before it is ever run — never simultaneously writable and
//! executable. The codegen input is only a u16 factor (no untrusted data), and
//! `memmap2` handles the platform specifics (Linux `mmap`/`mprotect`, Windows
//! `VirtualAlloc`/`VirtualProtect`).
//!
//! Generated bodies use an internal register convention that matches no Rust
//! extern ABI, so they are invoked through an `asm!` trampoline.
#![allow(unsafe_op_in_unsafe_fn)]

use memmap2::{Mmap, MmapMut};
use std::sync::Arc;

const PREFLIGHT_JIT_BYTES: usize = 4096;

/// Probe the strict W^X transition sequence used by active batch arenas.
pub(crate) fn preflight_wx() -> std::io::Result<()> {
    let writable = MmapMut::map_anon(PREFLIGHT_JIT_BYTES)?;
    let executable = writable.make_exec()?;
    let _writable = executable.make_mut()?;
    Ok(())
}

/// A block of finalized (read+execute) JIT'd machine code.
pub struct JitCode {
    /// Keeps the R+X mapping alive; `entry` points into it.
    _exec: Arc<Mmap>,
    entry: *const u8,
}

// SAFETY: the code is immutable after construction and `entry` stays valid for
// the mapping's lifetime, so the handle is fine to share across threads.
unsafe impl Send for JitCode {}
unsafe impl Sync for JitCode {}

impl Clone for JitCode {
    fn clone(&self) -> Self {
        Self {
            _exec: Arc::clone(&self._exec),
            entry: self.entry,
        }
    }
}

impl JitCode {
    /// Copy `code` into a fresh anonymous mapping and flip it to read+execute.
    pub fn new(code: &[u8]) -> std::io::Result<Self> {
        assert!(!code.is_empty(), "empty JIT code");
        let mut w = memmap2::MmapMut::map_anon(code.len())?;
        w.copy_from_slice(code);
        let exec = Arc::new(w.make_exec()?);
        let entry = exec.as_ptr();
        Ok(JitCode { _exec: exec, entry })
    }

    /// Pack several generated bodies into one mapping and finalize the whole
    /// arena with a single W-to-X transition. Entries are cache-line aligned;
    /// the returned handles share ownership of the immutable executable map.
    pub fn new_batch(codes: &[Vec<u8>]) -> std::io::Result<Vec<Self>> {
        Ok(Self::new_batch_reusing(codes, None)?.0)
    }

    pub(crate) fn new_batch_reusing(
        codes: &[Vec<u8>],
        reusable: Option<MmapMut>,
    ) -> std::io::Result<(Vec<Self>, Option<Arc<Mmap>>)> {
        if codes.is_empty() {
            return Ok((Vec::new(), None));
        }
        assert!(codes.iter().all(|code| !code.is_empty()), "empty JIT code");

        const CODE_ALIGNMENT: usize = 64;
        let mut offsets = Vec::with_capacity(codes.len());
        let mut total = 0usize;
        for code in codes {
            total = total
                .checked_add(CODE_ALIGNMENT - 1)
                .map(|value| value & !(CODE_ALIGNMENT - 1))
                .and_then(|value| value.checked_add(code.len()))
                .ok_or_else(|| std::io::Error::other("JIT code arena size overflow"))?;
            offsets.push(total - code.len());
        }

        let mut bytes = vec![0u8; total];
        for (code, &offset) in codes.iter().zip(&offsets) {
            bytes[offset..offset + code.len()].copy_from_slice(code);
        }
        Self::new_arena_reusing(&bytes, &offsets, reusable)
    }

    pub(crate) fn new_arena_reusing(
        bytes: &[u8],
        offsets: &[usize],
        reusable: Option<MmapMut>,
    ) -> std::io::Result<(Vec<Self>, Option<Arc<Mmap>>)> {
        if offsets.is_empty() {
            return Ok((Vec::new(), None));
        }
        if bytes.is_empty() || offsets.iter().any(|&offset| offset >= bytes.len()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid JIT code arena entries",
            ));
        }

        let mut writable = match reusable {
            Some(mapping) if mapping.len() >= bytes.len() => mapping,
            _ => MmapMut::map_anon(bytes.len())?,
        };
        writable[..bytes.len()].copy_from_slice(bytes);
        let (entries, exec) = Self::finalize_writable_arena(writable, offsets, bytes.len())?;
        Ok((entries, Some(exec)))
    }

    pub(crate) fn finalize_writable_arena(
        writable: MmapMut,
        offsets: &[usize],
        used_len: usize,
    ) -> std::io::Result<(Vec<Self>, Arc<Mmap>)> {
        if used_len == 0
            || used_len > writable.len()
            || offsets.is_empty()
            || offsets.iter().any(|&offset| offset >= used_len)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid writable JIT arena entries",
            ));
        }
        let exec = Arc::new(writable.make_exec()?);
        let base = exec.as_ptr();
        let entries = offsets
            .iter()
            .copied()
            .map(|offset| Self {
                _exec: Arc::clone(&exec),
                // SAFETY: every offset was allocated within `exec`, and the
                // shared Arc keeps the mapping alive for every entry handle.
                entry: unsafe { base.add(offset) },
            })
            .collect();
        Ok((entries, exec))
    }

    pub(crate) fn recover_batch_mapping(exec: Arc<Mmap>) -> std::io::Result<MmapMut> {
        Arc::try_unwrap(exec)
            .map_err(|_| std::io::Error::other("JIT arena still has executable references"))?
            .make_mut()
    }

    /// Execute the muladd body over the `len`-byte planar `src`/`dst` regions
    /// (`len` a multiple of 512). Convention: `rax=src-384, rdx=dst-384,
    /// rcx=dst_end-384`, `rsi` is reserved for the optional dedicated
    /// prefetch stream; the body advances one 512-byte block per iteration
    /// and `ret`s. `vzeroupper` clears the AVX upper state on return.
    ///
    /// # Safety
    /// `self` must hold a normal AVX2 body, as returned by
    /// [`crate::xor_jit::build_muladd`], and AVX2 must be available. `src` must
    /// be readable and `dst` readable and writable for `len` bytes. The ranges
    /// must not overlap, and `len` must be a non-zero multiple of 512.
    pub unsafe fn run_muladd(&self, src: *const u8, dst: *mut u8, len: usize) {
        Self::run_muladd_entry(self.entry, src, dst, len);
    }

    pub(crate) unsafe fn run_muladd_entry(
        entry: *const u8,
        src: *const u8,
        dst: *mut u8,
        len: usize,
    ) {
        assert!(len != 0 && len.is_multiple_of(512));
        let rax = src.wrapping_sub(384);
        let rdx = dst.wrapping_sub(384);
        let rcx = (dst as *const u8).wrapping_add(len).wrapping_sub(384);
        core::arch::asm!(
            "call {entry}",
            "vzeroupper",
            entry = in(reg) entry,
            inout("rax") rax => _,
            inout("rdx") rdx => _,
            inout("rsi") 0usize => _,
            in("rcx") rcx,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
        );
    }

    /// Execute an SSE2 body over `len` planar bytes (`len` a non-zero multiple
    /// of 256), with an optional prefetch stream. Convention:
    /// `rax=src-128, rdx=dst-128, rcx=dst_end-128`, `rsi=prefetch-128` or
    /// zero; the body advances one 256-byte block per iteration, hints two
    /// cache lines of the stream per block, and `ret`s. It touches only
    /// `xmm0..xmm15`, so no `vzeroupper` follows.
    ///
    /// # Safety
    /// `self` must hold a body generated by the SSE2 tier. `src` must be
    /// readable and `dst` readable and writable for `len` non-overlapping
    /// bytes, both 16-byte aligned. `prefetch` must support every address
    /// hinted while processing those bytes (`len / 2` bytes from it).
    pub unsafe fn run_muladd_sse2(
        &self,
        src: *const u8,
        dst: *mut u8,
        len: usize,
        prefetch: Option<*const u8>,
    ) {
        Self::run_muladd_sse2_entry(self.entry, src, dst, len, prefetch);
    }

    pub(crate) unsafe fn run_muladd_sse2_entry(
        entry: *const u8,
        src: *const u8,
        dst: *mut u8,
        len: usize,
        prefetch: Option<*const u8>,
    ) {
        assert!(len != 0 && len.is_multiple_of(super::sse2::BLOCK_BYTES));
        assert!(
            (src as usize).is_multiple_of(16) && (dst as usize).is_multiple_of(16),
            "SSE2 XOR-JIT regions must be 16-byte aligned"
        );
        #[cfg(test)]
        super::record_sse2_execution();
        let rax = src.wrapping_sub(128);
        let rdx = dst.wrapping_sub(128);
        let rcx = (dst as *const u8).wrapping_add(len).wrapping_sub(128);
        let rsi = prefetch.map_or(0, |pointer| pointer.wrapping_sub(128) as usize);
        // SAFETY: the body reads `len` bytes from `src`, reads and writes
        // `len` bytes at `dst` (both aligned as `MOVAPS` requires), only hints
        // the prefetch stream, clobbers only the registers listed here and the
        // flags, and returns to the instruction after the call.
        core::arch::asm!(
            "call {entry}",
            entry = in(reg) entry,
            inout("rax") rax => _,
            inout("rdx") rdx => _,
            inout("rsi") rsi => _,
            in("rcx") rcx,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
        );
    }

    /// Execute an AVX2 body with a dedicated prefetch stream. The generated
    /// body advances that stream and emits four T1 hints per block.
    ///
    /// # Safety
    /// This handle must contain a prefetch-capable AVX2 body, as returned by
    /// [`crate::xor_jit::JitWidth::build_muladd_prefetch`], and AVX2 must be
    /// available. `src` must be readable and `dst` readable and writable for
    /// `len` non-overlapping bytes, with `len` a non-zero multiple of 512.
    /// `prefetch` must support every address hinted while processing those bytes.
    pub unsafe fn run_muladd_prefetch(
        &self,
        src: *const u8,
        dst: *mut u8,
        len: usize,
        prefetch: *const u8,
    ) {
        Self::run_muladd_prefetch_entry(self.entry, src, dst, len, prefetch);
    }

    pub(crate) unsafe fn run_muladd_prefetch_entry(
        entry: *const u8,
        src: *const u8,
        dst: *mut u8,
        len: usize,
        prefetch: *const u8,
    ) {
        assert!(len != 0 && len.is_multiple_of(512));
        let rax = src.wrapping_sub(384);
        let rdx = dst.wrapping_sub(384);
        let rcx = (dst as *const u8).wrapping_add(len).wrapping_sub(384);
        let rsi = prefetch.wrapping_sub(128);
        core::arch::asm!(
            "call {entry}",
            "vzeroupper",
            entry = in(reg) entry,
            inout("rax") rax => _,
            inout("rdx") rdx => _,
            inout("rsi") rsi => _,
            in("rcx") rcx,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
        );
    }

    /// Execute an AVX512 packed multi-source body. Source zero is in `rdx`,
    /// followed by `rsi`, `rdi`, `r8`, `r9`, and `r10`. The code itself is
    /// immutable RX.
    ///
    /// This is a legacy execution entrypoint. The current builders emit AVX2
    /// bodies, which are incompatible with this calling convention.
    ///
    /// # Safety
    /// This handle must contain an AVX512 prefix body using the register
    /// convention above for exactly `sources.len()` entries, and AVX512F/BW/VL
    /// must be available. There must be
    /// one to six sources; each must be readable for `len` bytes, `dst` must
    /// be readable and writable for `len` bytes, all ranges must be
    /// non-overlapping, and `len` must be a non-zero multiple of 1024.
    #[target_feature(enable = "avx512f")]
    pub unsafe fn run_muladd_multi_512(&self, sources: &[*const u8], dst: *mut u8, len: usize) {
        assert!(!sources.is_empty() && sources.len() <= 6);
        let rax = dst.wrapping_sub(1024);
        let rcx = (dst as *const u8).wrapping_add(len).wrapping_sub(1024);
        let rdx = sources[0].wrapping_sub(1024);
        let rsi = sources
            .get(1)
            .copied()
            .unwrap_or(std::ptr::null())
            .wrapping_sub(1024);
        let rdi = sources
            .get(2)
            .copied()
            .unwrap_or(std::ptr::null())
            .wrapping_sub(1024);
        let r8 = sources
            .get(3)
            .copied()
            .unwrap_or(std::ptr::null())
            .wrapping_sub(1024);
        let r9 = sources
            .get(4)
            .copied()
            .unwrap_or(std::ptr::null())
            .wrapping_sub(1024);
        let r10 = sources
            .get(5)
            .copied()
            .unwrap_or(std::ptr::null())
            .wrapping_sub(1024);
        core::arch::asm!(
            "call {entry}",
            "vzeroupper",
            entry = in(reg) self.entry,
            inout("rax") rax => _,
            in("rcx") rcx,
            inout("rdx") rdx => _,
            inout("rsi") rsi => _,
            inout("rdi") rdi => _,
            inout("r8") r8 => _,
            inout("r9") r9 => _,
            inout("r10") r10 => _,
            out("zmm0") _, out("zmm1") _, out("zmm2") _, out("zmm3") _,
            out("zmm4") _, out("zmm5") _, out("zmm6") _, out("zmm7") _,
            out("zmm8") _, out("zmm9") _, out("zmm10") _, out("zmm11") _,
            out("zmm12") _, out("zmm13") _, out("zmm14") _, out("zmm15") _,
            out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _,
            out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _,
            out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _,
            out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_entries_share_one_finalized_aligned_mapping() {
        let entries = JitCode::new_batch(&[vec![0xc3], vec![0x90, 0xc3]]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(Arc::ptr_eq(&entries[0]._exec, &entries[1]._exec));
        assert_eq!((entries[0].entry as usize) % 64, 0);
        assert_eq!((entries[1].entry as usize) % 64, 0);
        assert!(entries[1].entry as usize >= entries[0].entry as usize + 64);
    }

    #[test]
    fn empty_batch_needs_no_executable_mapping() {
        assert!(JitCode::new_batch(&[]).unwrap().is_empty());
    }
}
