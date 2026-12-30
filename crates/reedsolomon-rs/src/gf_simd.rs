//! SIMD-accelerated GF(2^16) region operations.
//!
//! Provides a bulk multiply-accumulate operation over byte regions interpreted
//! as little-endian u16 words in GF(2^16):
//!
//! ```text
//! dst[i] ^= gf_mul(src[i], factor)    for each u16 word i
//! ```
//!
//! Three kernel families, selected at runtime by CPU capability:
//!
//! ## GFNI affine (Ice Lake+ / Zen 4+)
//!
//! GF(2^16) multiplication is linear over GF(2), so it's a 16×16 binary matrix.
//! Split into four 8×8 sub-matrices and apply with `gf2p8affineqb`, which does
//! 8×8 binary matrix × byte in a single instruction. 4 affine transforms + 2 XORs
//! replace 8 PSHUFB + 4 nibble extractions + 6 XORs — roughly half the instructions.
//!
//! ## Split-nibble shuffle (SSSE3 / AVX2 / NEON)
//!
//! 1. Precompute 8 tables of 16 bytes each. Each table maps a 4-bit nibble of
//!    the input to its contribution to one byte of the 16-bit product.
//! 2. Deinterleave input bytes (separate lo/hi bytes of each u16 word).
//! 3. For each nibble, do a PSHUFB/VTBL lookup. XOR the 4 contributions for
//!    the result low byte and the 4 for the result high byte.
//! 4. Reinterleave and XOR-accumulate into the destination.
//!
//! ## Scalar
//!
//! One word at a time via log/antilog tables.

use crate::gf;

/// CPU selection for representation-independent binary linear maps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinearBackend {
    /// Detect an available shuffle kernel, with a portable fallback.
    #[default]
    Auto,
    /// Disable explicit SIMD for arithmetic comparisons.
    Scalar,
}

/// Kernel selected for a binary linear map. No field polynomial is implied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinearKernel {
    /// Portable nibble lookups.
    Scalar,
    /// ARM NEON byte-table lookups.
    Neon,
    /// x86 SSSE3 byte shuffles.
    Ssse3,
    /// x86 AVX2 byte shuffles, or GFNI affine transforms where
    /// [`linear_uses_gfni`] holds; the 8-bit shuffle maps run on 512-bit
    /// vectors where [`linear_uses_avx512`] holds.
    Avx2,
}

/// Whether the AVX2 kernels of [`LinearMap8`] and [`LinearMap16`] take their
/// GFNI form: one `gf2p8affineqb` per 8×8 bit block of the map replaces the
/// nibble split, the byte shuffles and the XORs that merge them. Setting
/// `RARPAR_LINEAR_GFNI=0` pins the shuffle form so a GFNI host can A/B the two
/// without a rebuild. The variable is read once and cached; it never enables
/// a kernel whose features are absent.
pub fn linear_uses_gfni() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *ENABLED.get_or_init(|| {
            !std::env::var_os("RARPAR_LINEAR_GFNI").is_some_and(|v| v == "0")
                && is_x86_feature_detected!("gfni")
                && is_x86_feature_detected!("avx2")
        });
    }
    #[allow(unreachable_code)]
    false
}

/// Whether the executing CPU reports the `AuthenticAMD` vendor string. Read
/// once and cached; always false off x86-64.
pub fn cpu_is_amd() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        static AMD: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *AMD.get_or_init(|| {
            #[allow(unused_unsafe)]
            // SAFETY: CPUID leaf 0 exists on every x86-64 CPU.
            let leaf = unsafe { crate::x86_arch::__cpuid(0) };
            let mut vendor = [0u8; 12];
            vendor[..4].copy_from_slice(&leaf.ebx.to_le_bytes());
            vendor[4..8].copy_from_slice(&leaf.edx.to_le_bytes());
            vendor[8..].copy_from_slice(&leaf.ecx.to_le_bytes());
            &vendor == b"AuthenticAMD"
        });
    }
    #[allow(unreachable_code)]
    false
}

/// Whether [`LinearBackend::Auto`] maps run the wasm simd128 kernels: true
/// exactly in a `wasm32` build with `-C target-feature=+simd128` (a
/// `+relaxed-simd` build takes the relaxed swizzle in the same kernels).
/// wasm has no runtime detection, so this is a property of the artifact.
/// [`LinearBackend::kernel`] keeps reporting [`LinearKernel::Scalar`] there,
/// as its variant set predates the wasm tier; this says which one runs.
pub fn linear_uses_wasm_simd128() -> bool {
    cfg!(all(target_arch = "wasm32", target_feature = "simd128"))
}

/// Whether the aarch64 kernels take their SVE2 form: the GF(2^8) and
/// GF(2^16) region and grouped-input kernels and the [`LinearMap8`] and
/// [`LinearMap16`] maps run as vector-length-agnostic SVE2 loops instead of
/// NEON. Setting `RARPAR_SVE2=0` pins NEON so an SVE2 host can A/B the two
/// without a rebuild. The variable is read once and cached; it never enables
/// a kernel whose features are absent. Always false off aarch64.
pub fn uses_sve2() -> bool {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    return crate::sve2::enabled();
    #[allow(unreachable_code)]
    false
}

/// Whether the nibble-shuffle AVX2 kernels of [`LinearMap8`] run on 512-bit
/// vectors; the remainder below 64 bytes stays on the 256-bit kernels. Only
/// hosts without the GFNI form ([`linear_uses_gfni`]) take them: AVX512BW
/// without GFNI, such as Skylake-SP. The affine form stays at 256 bits,
/// where 512 measured a wash on Zen 4 and 2-4% slower end to end on
/// Sapphire Rapids. Setting `RARPAR_LINEAR_AVX512=0` pins the 256-bit
/// kernels so an AVX-512 host can A/B the two without a rebuild. The
/// variable is read once and cached; it never enables a kernel whose
/// features are absent.
pub fn linear_uses_avx512() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *ENABLED.get_or_init(|| {
            !std::env::var_os("RARPAR_LINEAR_AVX512").is_some_and(|v| v == "0")
                && !linear_uses_gfni()
                && is_x86_feature_detected!("avx2")
                && is_x86_feature_detected!("avx512bw")
                && is_x86_feature_detected!("avx512vl")
        });
    }
    #[allow(unreachable_code)]
    false
}

/// Shortest row, in bytes, a [`LinearMap8`] operation hands to its SVE2 form.
/// Each SVE2 call loads its tables afresh, and on Neoverse V2 that set-up left
/// 64-symbol transform rows about 1% behind NEON, while 4096-symbol rows
/// gained. Shorter rows keep the NEON kernels. `map_in_place` always stays on
/// NEON, which was 1-4% faster there at every measured size. [`LinearMap16`]
/// has no SVE2 form: its fused butterfly and radix-4 measured 1-2% behind NEON
/// on one thread and 1-5% ahead on four to eight, which is a wash.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const SVE2_MIN_ROW_BYTES: usize = 1024;

impl LinearBackend {
    /// Resolve this selection on the executing CPU.
    pub fn kernel(self) -> LinearKernel {
        if self == Self::Auto {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            if std::arch::is_aarch64_feature_detected!("neon") {
                return LinearKernel::Neon;
            }
            #[cfg(all(target_arch = "arm", target_endian = "little"))]
            if crate::arm::neon() {
                return LinearKernel::Neon;
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("ssse3") {
                    return LinearKernel::Avx2;
                }
                if is_x86_feature_detected!("ssse3") {
                    return LinearKernel::Ssse3;
                }
            }
        }
        LinearKernel::Scalar
    }
}

/// A 16-bit binary linear map, constructed from the images of its sixteen
/// input bits. This reuses byte-shuffle kernels without their Cauchy field or
/// polynomial scalar tails. Cantor arithmetic supplies its own basis images.
pub struct LinearMap16 {
    tables: MulTables,
    kernel: LinearKernel,
    /// `[m_ll, m_lh, m_hl, m_hh]` as in [`AffineMulMatrices`], present when
    /// the AVX2 kernel takes its GFNI form.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    affine: Option<[u64; 4]>,
    /// The wasm simd128 kernels run this map; see [`linear_uses_wasm_simd128`].
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    simd: bool,
}

impl LinearMap16 {
    /// Prepare fixed-size tables without heap allocation.
    pub fn new(basis: [u16; 16], backend: LinearBackend) -> Self {
        let mut tables = [[0; 16]; 8];
        for (nibble, pair) in tables.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let (low, high) = pair.split_at_mut(1);
            for (value, (low, high)) in low[0].iter_mut().zip(&mut high[0]).enumerate() {
                let product = (0..4)
                    .filter(|bit| value & (1 << bit) != 0)
                    .fold(0, |sum, bit| sum ^ basis[nibble * 4 + bit]);
                *low = product as u8;
                *high = (product >> 8) as u8;
            }
        }
        let kernel = backend.kernel();
        Self {
            tables: MulTables { tables, factor: 0 },
            kernel,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            affine: (kernel == LinearKernel::Avx2 && linear_uses_gfni())
                .then(|| affine_matrices_from_images(&basis)),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            simd: backend == LinearBackend::Auto,
        }
    }

    /// XOR four mapped sources into a destination. All slices have the same length.
    pub fn accumulate_four(maps: &[Self; 4], src: [&[u16]; 4], dst: &mut [u16]) {
        assert!(src.iter().all(|s| s.len() == dst.len()));
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let [Some(a), Some(b), Some(c), Some(d)] = maps.each_ref().map(|m| m.affine.as_ref()) {
            // SAFETY: affine maps are constructed only on GFNI+AVX2 hosts.
            let end = unsafe { fused16_x86::accumulate_four([a, b, c, d], src, dst) };
            for (m, s) in maps.iter().zip(src) {
                m.accumulate(&s[end..], &mut dst[end..]);
            }
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if maps.iter().all(|m| m.kernel == LinearKernel::Neon) {
            for i in [0, 2] {
                // SAFETY: the maps selected NEON and the lengths were checked.
                let end = unsafe {
                    fused16_neon::accumulate_pair(
                        [&maps[i].tables, &maps[i + 1].tables],
                        [src[i], src[i + 1]],
                        dst,
                    )
                };
                for j in i..i + 2 {
                    maps[j].accumulate(&src[j][end..], &mut dst[end..]);
                }
            }
            return;
        }
        #[cfg(all(target_arch = "arm", target_endian = "little"))]
        if maps.iter().all(|m| m.kernel == LinearKernel::Neon) {
            let blocks = dst.len() / 16;
            for i in [0, 2] {
                let args = crate::arm::PairArgs {
                    tables: [
                        maps[i].tables.tables.as_ptr().cast(),
                        maps[i + 1].tables.tables.as_ptr().cast(),
                    ],
                    src: [src[i].as_ptr().cast(), src[i + 1].as_ptr().cast()],
                    dst: dst.as_mut_ptr().cast(),
                    blocks,
                };
                // SAFETY: the maps selected NEON, the lengths were checked and
                // the sources are shared borrows distinct from `dst`.
                unsafe { crate::arm::gf16_accumulate_pair(&args) };
                let end = blocks * 16;
                for j in i..i + 2 {
                    maps[j].accumulate(&src[j][end..], &mut dst[end..]);
                }
            }
            return;
        }
        for (m, s) in maps.iter().zip(src) {
            m.accumulate(s, dst);
        }
    }

    /// XOR mapped symbols into an equally sized destination. The mapping is
    /// independent of host endianness; SIMD operates only on little-endian hosts.
    pub fn accumulate(&self, source: &[u16], destination: &mut [u16]) {
        assert_eq!(source.len(), destination.len());
        let done = self.vector_prefix(source, destination);
        for (to, from) in destination[done..].iter_mut().zip(&source[done..]) {
            let mut product = 0;
            for nibble in 0..4 {
                let index = ((*from >> (4 * nibble)) & 15) as usize;
                product ^= u16::from_le_bytes([
                    self.tables.tables[nibble * 2][index],
                    self.tables.tables[nibble * 2 + 1][index],
                ]);
            }
            *to ^= product;
        }
    }

    fn vector_prefix(&self, source: &[u16], destination: &mut [u16]) -> usize {
        // Full 32-byte blocks keep all calls out of polynomial-field tails.
        // AVX2 may hand its final 32-byte block to SSSE3, also without a tail.
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "arm", target_endian = "little")
        ))]
        if self.kernel != LinearKernel::Scalar {
            let symbols = source.len() / 16 * 16;
            let bytes = symbols * 2;
            // SAFETY: u16 slices are initialized and non-overlapping; u8 has
            // alignment one and accepts every bit pattern. Prefix byte lengths
            // are within both slices. Only detected ISAs are invoked below.
            unsafe {
                let source = std::slice::from_raw_parts(source.as_ptr().cast::<u8>(), bytes);
                let destination =
                    std::slice::from_raw_parts_mut(destination.as_mut_ptr().cast::<u8>(), bytes);
                match self.kernel {
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Avx2 => match &self.affine {
                        Some(affine) => {
                            fused16_x86::accumulate_gfni(affine, &self.tables, source, destination)
                        }
                        None => mul_acc_region_avx2(&self.tables, source, destination),
                    },
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Ssse3 => mul_acc_region_ssse3(&self.tables, source, destination),
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    LinearKernel::Neon => mul_acc_region_neon(&self.tables, source, destination),
                    #[cfg(all(target_arch = "arm", target_endian = "little"))]
                    LinearKernel::Neon => crate::arm::gf16_mul_acc(
                        self.tables.tables.as_ptr().cast(),
                        source.as_ptr(),
                        destination.as_mut_ptr(),
                        symbols / 16,
                    ),
                    _ => return 0,
                }
            }
            return symbols;
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if self.simd {
            let bytes = source.len() / 16 * 32;
            // SAFETY: as above; the prefix is whole 32-byte blocks.
            let (source, destination) = unsafe {
                (
                    std::slice::from_raw_parts(source.as_ptr().cast::<u8>(), bytes),
                    std::slice::from_raw_parts_mut(destination.as_mut_ptr().cast::<u8>(), bytes),
                )
            };
            return fused16_wasm::accumulate(&self.tables, source, destination) / 2;
        }
        let _ = (source, destination, self.kernel);
        0
    }
}

/// An 8-bit binary linear map, constructed from the images of its eight input
/// bits. Any such map is two 16-entry nibble tables, so this runs the GF(2^8)
/// region kernels of [`crate::gf8`] with tables built from the caller's basis
/// images instead of the 0x11d product. The kernel set matches
/// [`LinearMap16`], selected by the same [`LinearBackend`]; on a GFNI host the
/// AVX2 kernels apply the map as one 8×8 bit matrix instead of two tables.
pub struct LinearMap8 {
    plan: crate::gf8::MulPlan,
    kernel: LinearKernel,
    /// The plan's `gf2p8affineqb` matrix, present when the AVX2 kernel takes
    /// its GFNI form.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    affine: Option<u64>,
    /// The wasm simd128 kernels run this map; see [`linear_uses_wasm_simd128`].
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    simd: bool,
    /// Whether the NEON kernel takes its SVE2 form ([`uses_sve2`]).
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    sve2: bool,
    /// Whether the AVX2 kernel runs on 512-bit vectors
    /// ([`linear_uses_avx512`]).
    #[cfg(target_arch = "x86_64")]
    wide: bool,
}

impl LinearMap8 {
    /// Prepare the two nibble tables without heap allocation.
    pub fn new(basis: [u8; 8], backend: LinearBackend) -> Self {
        let table = |nibble: usize| {
            std::array::from_fn(|value| {
                (0..4)
                    .filter(|bit| value & (1 << bit) != 0)
                    .fold(0, |sum, bit| sum ^ basis[nibble * 4 + bit])
            })
        };
        let plan = crate::gf8::MulPlan::from_tables(table(0), table(1));
        let kernel = backend.kernel();
        Self {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            affine: (kernel == LinearKernel::Avx2 && linear_uses_gfni()).then(|| plan.affine()),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            simd: backend == LinearBackend::Auto,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            sve2: kernel == LinearKernel::Neon && uses_sve2(),
            #[cfg(target_arch = "x86_64")]
            wide: kernel == LinearKernel::Avx2 && linear_uses_avx512(),
            plan,
            kernel,
        }
    }

    /// XOR mapped bytes into an equally sized destination. Vector kernels
    /// finish their tails with the same tables, so no length is excluded.
    pub fn accumulate(&self, source: &[u8], destination: &mut [u8]) {
        assert_eq!(source.len(), destination.len());
        match self.kernel {
            // SAFETY (all three): `LinearBackend::kernel` reports a vector
            // kernel only after detecting its ISA, an affine matrix is present
            // only after detecting GFNI, and each kernel bounds every load and
            // store by the equal slice lengths asserted above.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon if self.sve2 && source.len() >= SVE2_MIN_ROW_BYTES => unsafe {
                self.plan.sve2(source, destination)
            },
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.neon(source, destination) },
            #[cfg(all(target_arch = "arm", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.arm_neon(source, destination) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Avx2 => match self.affine {
                Some(affine) => unsafe { self.plan.accumulate_gfni(affine, source, destination) },
                // SAFETY: `wide` is set only after detecting AVX512BW/VL.
                #[cfg(target_arch = "x86_64")]
                None if self.wide => unsafe { self.plan.avx512(source, destination) },
                None => unsafe { self.plan.avx2(source, destination) },
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Ssse3 => unsafe { self.plan.ssse3(source, destination) },
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            _ if self.simd => self.plan.wasm_simd128(source, destination),
            _ => self.plan.scalar(source, destination),
        }
    }

    /// [`LinearMap16::butterfly`] on byte rows, through the fused variants of
    /// the [`crate::gf8`] nibble kernels.
    pub(crate) fn butterfly(&self, left: &mut [u8], right: &mut [u8], inverse: bool) {
        assert_eq!(left.len(), right.len());
        if inverse {
            self.butterfly_in::<true>(left, right);
        } else {
            self.butterfly_in::<false>(left, right);
        }
    }

    fn butterfly_in<const INVERSE: bool>(&self, left: &mut [u8], right: &mut [u8]) {
        let done = match self.kernel {
            // SAFETY (all three): the kernel's ISA was detected when the map
            // was built, and both rows have the length asserted by the caller.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon if self.sve2 && left.len() >= SVE2_MIN_ROW_BYTES => unsafe {
                self.plan.butterfly_sve2::<INVERSE>(left, right)
            },
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.butterfly_neon::<INVERSE>(left, right) },
            #[cfg(all(target_arch = "arm", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.butterfly_arm::<INVERSE>(left, right) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Avx2 => match self.affine {
                Some(affine) => unsafe { self.plan.butterfly_gfni::<INVERSE>(affine, left, right) },
                #[cfg(target_arch = "x86_64")]
                None if self.wide => unsafe { self.plan.butterfly_avx512::<INVERSE>(left, right) },
                None => unsafe { self.plan.butterfly_avx2::<INVERSE>(left, right) },
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Ssse3 => unsafe { self.plan.butterfly_ssse3::<INVERSE>(left, right) },
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            _ if self.simd => self.plan.butterfly_wasm::<INVERSE>(left, right),
            _ => 0,
        };
        self.plan
            .butterfly_scalar::<INVERSE>(&mut left[done..], &mut right[done..]);
    }

    /// [`LinearMap16::radix4`] on byte rows.
    pub(crate) fn radix4(outer: &Self, inner: [&Self; 2], rows: [&mut [u8]; 4], inverse: bool) {
        let width = rows[0].len();
        assert!(rows.iter().all(|row| row.len() == width));
        if inverse {
            Self::radix4_in::<true>(outer, inner, rows);
        } else {
            Self::radix4_in::<false>(outer, inner, rows);
        }
    }

    fn radix4_in<const INVERSE: bool>(outer: &Self, inner: [&Self; 2], rows: [&mut [u8]; 4]) {
        let plans = [&outer.plan, &inner[0].plan, &inner[1].plan];
        let [a, b, c, d] = rows;
        let done = match outer.kernel {
            // SAFETY (all three): as in `butterfly_in`; all four rows have
            // the length asserted by the caller.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon if outer.sve2 && a.len() >= SVE2_MIN_ROW_BYTES => unsafe {
                crate::gf8::MulPlan::radix4_sve2::<INVERSE>(
                    plans,
                    [&mut *a, &mut *b, &mut *c, &mut *d],
                )
            },
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon => unsafe {
                crate::gf8::MulPlan::radix4_neon::<INVERSE>(
                    plans,
                    [&mut *a, &mut *b, &mut *c, &mut *d],
                )
            },
            #[cfg(all(target_arch = "arm", target_endian = "little"))]
            LinearKernel::Neon => unsafe {
                crate::gf8::MulPlan::radix4_arm::<INVERSE>(
                    plans,
                    [&mut *a, &mut *b, &mut *c, &mut *d],
                )
            },
            // The three maps share one backend, so one map's width and form
            // hold for all of them.
            #[cfg(target_arch = "x86_64")]
            LinearKernel::Avx2 => {
                match ([outer.affine, inner[0].affine, inner[1].affine], outer.wide) {
                    ([Some(o), Some(x), Some(y)], _) => unsafe {
                        crate::gf8::MulPlan::radix4_gfni::<INVERSE>(
                            plans,
                            [o, x, y],
                            [&mut *a, &mut *b, &mut *c, &mut *d],
                        )
                    },
                    (_, true) => unsafe {
                        crate::gf8::MulPlan::radix4_avx512::<INVERSE>(
                            plans,
                            [&mut *a, &mut *b, &mut *c, &mut *d],
                        )
                    },
                    (_, false) => unsafe {
                        crate::gf8::MulPlan::radix4_avx2::<INVERSE>(
                            plans,
                            [&mut *a, &mut *b, &mut *c, &mut *d],
                        )
                    },
                }
            }
            #[cfg(target_arch = "x86")]
            LinearKernel::Avx2 => match [outer.affine, inner[0].affine, inner[1].affine] {
                [Some(o), Some(x), Some(y)] => unsafe {
                    crate::gf8::MulPlan::radix4_gfni::<INVERSE>(
                        plans,
                        [o, x, y],
                        [&mut *a, &mut *b, &mut *c, &mut *d],
                    )
                },
                _ => unsafe {
                    crate::gf8::MulPlan::radix4_avx2::<INVERSE>(
                        plans,
                        [&mut *a, &mut *b, &mut *c, &mut *d],
                    )
                },
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Ssse3 => unsafe {
                crate::gf8::MulPlan::radix4_ssse3::<INVERSE>(
                    plans,
                    [&mut *a, &mut *b, &mut *c, &mut *d],
                )
            },
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            _ if outer.simd => crate::gf8::MulPlan::radix4_wasm::<INVERSE>(
                plans,
                [&mut *a, &mut *b, &mut *c, &mut *d],
            ),
            _ => 0,
        };
        crate::gf8::MulPlan::radix4_scalar::<INVERSE>(
            plans,
            [
                &mut a[done..],
                &mut b[done..],
                &mut c[done..],
                &mut d[done..],
            ],
        );
    }

    /// [`LinearMap16::map_in_place`] on byte rows.
    pub(crate) fn map_in_place(&self, row: &mut [u8]) {
        let done = match self.kernel {
            // SAFETY (all three): the kernel's ISA was detected when the map
            // was built, and each kernel bounds its loads and stores by the row.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.map_neon(row) },
            #[cfg(all(target_arch = "arm", target_endian = "little"))]
            LinearKernel::Neon => unsafe { self.plan.map_arm(row) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Avx2 => match self.affine {
                Some(affine) => unsafe { self.plan.map_gfni(affine, row) },
                #[cfg(target_arch = "x86_64")]
                None if self.wide => unsafe { self.plan.map_avx512(row) },
                None => unsafe { self.plan.map_avx2(row) },
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            LinearKernel::Ssse3 => unsafe { self.plan.map_ssse3(row) },
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            _ if self.simd => self.plan.map_wasm(row),
            _ => 0,
        };
        self.plan.map_scalar(&mut row[done..]);
    }
}

/// One additive-FFT butterfly on the values `$l` and `$r` with the prepared
/// map `$m`: forward `l ^= m(r); r ^= l`, inverse `r ^= l; l ^= m(r)`. `$xor`
/// and `$map` are the calling tier's value operations, so every tier runs the
/// same arithmetic in the same order.
macro_rules! fused_butterfly {
    ($inverse:expr, $l:ident, $r:ident, $m:expr, $xor:expr, $map:expr) => {
        if $inverse {
            $r = $xor($r, $l);
            $l = $xor($l, $map($m, $r));
        } else {
            $l = $xor($l, $map($m, $r));
            $r = $xor($r, $l);
        }
    };
}
pub(crate) use fused_butterfly;

/// Two consecutive butterfly stages on the values `[a, b, c, d]` of four rows
/// spaced `h` apart: the outer stage (stride `2h`) joins (a, c) and (b, d)
/// with `$outer`, the inner stage (stride `h`) joins (a, b) with `$inner_a`
/// and (c, d) with `$inner_b`. Forward runs the outer stage first, inverse
/// the inner one, exactly as two radix-2 sweeps would.
macro_rules! fused_radix4 {
    (
        $inverse:expr, [$a:ident, $b:ident, $c:ident, $d:ident],
        $outer:expr, $inner_a:expr, $inner_b:expr, $xor:expr, $map:expr
    ) => {
        if $inverse {
            $crate::gf_simd::fused_butterfly!(true, $a, $b, $inner_a, $xor, $map);
            $crate::gf_simd::fused_butterfly!(true, $c, $d, $inner_b, $xor, $map);
            $crate::gf_simd::fused_butterfly!(true, $a, $c, $outer, $xor, $map);
            $crate::gf_simd::fused_butterfly!(true, $b, $d, $outer, $xor, $map);
        } else {
            $crate::gf_simd::fused_butterfly!(false, $a, $c, $outer, $xor, $map);
            $crate::gf_simd::fused_butterfly!(false, $b, $d, $outer, $xor, $map);
            $crate::gf_simd::fused_butterfly!(false, $a, $b, $inner_a, $xor, $map);
            $crate::gf_simd::fused_butterfly!(false, $c, $d, $inner_b, $xor, $map);
        }
    };
}
pub(crate) use fused_radix4;

impl LinearMap16 {
    /// The image of one symbol, from the same nibble tables as the kernels.
    fn apply(&self, value: u16) -> u16 {
        (0..4).fold(0, |product, nibble| {
            let index = ((value >> (4 * nibble)) & 15) as usize;
            product
                ^ u16::from_le_bytes([
                    self.tables.tables[nibble * 2][index],
                    self.tables.tables[nibble * 2 + 1][index],
                ])
        })
    }

    /// One additive-FFT butterfly over two equally long rows, each row loaded
    /// and stored once: forward `left ^= map(right); right ^= left`, inverse
    /// `right ^= left; left ^= map(right)`. The symbols are exactly those of
    /// [`Self::accumulate`] followed (or preceded) by a separate XOR pass.
    pub(crate) fn butterfly(&self, left: &mut [u16], right: &mut [u16], inverse: bool) {
        assert_eq!(left.len(), right.len());
        if inverse {
            self.butterfly_in::<true>(left, right);
        } else {
            self.butterfly_in::<false>(left, right);
        }
    }

    fn butterfly_in<const INVERSE: bool>(&self, left: &mut [u16], right: &mut [u16]) {
        #[cfg_attr(
            not(any(
                target_arch = "x86",
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little"),
                all(target_arch = "arm", target_endian = "little"),
                all(target_arch = "wasm32", target_feature = "simd128")
            )),
            allow(unused_mut)
        )]
        let mut done = 0;
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "arm", target_endian = "little")
        ))]
        if self.kernel != LinearKernel::Scalar {
            let bytes = left.len() * 2;
            // SAFETY: as in `vector_prefix`; both rows have the asserted
            // length, and only the detected ISA is invoked.
            done = unsafe {
                let l = std::slice::from_raw_parts_mut(left.as_mut_ptr().cast::<u8>(), bytes);
                let r = std::slice::from_raw_parts_mut(right.as_mut_ptr().cast::<u8>(), bytes);
                match self.kernel {
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Avx2 => match &self.affine {
                        Some(affine) => {
                            fused16_x86::butterfly_gfni::<INVERSE>(affine, &self.tables, l, r)
                        }
                        None => fused16_x86::butterfly_avx2::<INVERSE>(&self.tables, l, r),
                    },
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Ssse3 => {
                        fused16_x86::butterfly_ssse3::<INVERSE>(&self.tables, l, r)
                    }
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    LinearKernel::Neon => fused16_neon::butterfly::<INVERSE>(&self.tables, l, r),
                    #[cfg(all(target_arch = "arm", target_endian = "little"))]
                    LinearKernel::Neon => {
                        let blocks = bytes / 32;
                        let tables = self.tables.tables.as_ptr().cast();
                        if INVERSE {
                            crate::arm::gf16_butterfly_inv(
                                tables,
                                l.as_mut_ptr(),
                                r.as_mut_ptr(),
                                blocks,
                            );
                        } else {
                            crate::arm::gf16_butterfly_fwd(
                                tables,
                                l.as_mut_ptr(),
                                r.as_mut_ptr(),
                                blocks,
                            );
                        }
                        blocks * 32
                    }
                    _ => 0,
                }
            } / 2;
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if self.simd {
            let bytes = left.len() * 2;
            // SAFETY: as above.
            let (l, r) = unsafe {
                (
                    std::slice::from_raw_parts_mut(left.as_mut_ptr().cast::<u8>(), bytes),
                    std::slice::from_raw_parts_mut(right.as_mut_ptr().cast::<u8>(), bytes),
                )
            };
            done = fused16_wasm::butterfly::<INVERSE>(&self.tables, l, r) / 2;
        }
        for (l, r) in left[done..].iter_mut().zip(&mut right[done..]) {
            let (mut x, mut y) = (*l, *r);
            fused_butterfly!(INVERSE, x, y, self, std::ops::BitXor::bitxor, Self::apply);
            (*l, *r) = (x, y);
        }
    }

    /// Two consecutive butterfly stages over four equally long rows
    /// `[a, b, c, d]`, each row loaded and stored once: `outer` joins (a, c)
    /// and (b, d), `inner[0]` joins (a, b) and `inner[1]` joins (c, d).
    /// Forward runs the outer stage first and inverse the inner stage first,
    /// each butterfly as in [`Self::butterfly`], so the symbols are exactly
    /// those of the two radix-2 stages. All maps share one backend.
    pub(crate) fn radix4(outer: &Self, inner: [&Self; 2], rows: [&mut [u16]; 4], inverse: bool) {
        let width = rows[0].len();
        assert!(rows.iter().all(|row| row.len() == width));
        if inverse {
            Self::radix4_in::<true>(outer, inner, rows);
        } else {
            Self::radix4_in::<false>(outer, inner, rows);
        }
    }

    fn radix4_in<const INVERSE: bool>(outer: &Self, inner: [&Self; 2], rows: [&mut [u16]; 4]) {
        let [inner_a, inner_b] = inner;
        let [a, b, c, d] = rows;
        #[cfg_attr(
            not(any(
                target_arch = "x86",
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little"),
                all(target_arch = "arm", target_endian = "little"),
                all(target_arch = "wasm32", target_feature = "simd128")
            )),
            allow(unused_mut)
        )]
        let mut done = 0;
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "arm", target_endian = "little")
        ))]
        if outer.kernel != LinearKernel::Scalar {
            let bytes = a.len() * 2;
            let tables = [&outer.tables, &inner_a.tables, &inner_b.tables];
            // SAFETY: as in `butterfly_in`, for four rows of the asserted
            // length.
            done = unsafe {
                let view = |row: &mut [u16]| {
                    std::slice::from_raw_parts_mut(row.as_mut_ptr().cast::<u8>(), bytes)
                };
                let rows = [view(a), view(b), view(c), view(d)];
                match outer.kernel {
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Avx2 => match [&outer.affine, &inner_a.affine, &inner_b.affine] {
                        [Some(o), Some(a), Some(b)] => {
                            fused16_x86::radix4_gfni::<INVERSE>([o, a, b], tables, rows)
                        }
                        _ => fused16_x86::radix4_avx2::<INVERSE>(tables, rows),
                    },
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Ssse3 => fused16_x86::radix4_ssse3::<INVERSE>(tables, rows),
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    LinearKernel::Neon => fused16_neon::radix4::<INVERSE>(tables, rows),
                    #[cfg(all(target_arch = "arm", target_endian = "little"))]
                    LinearKernel::Neon => {
                        let [ra, rb, rc, rd] = rows;
                        let args = crate::arm::Radix4Args {
                            tables: tables.map(|t| t.tables.as_ptr().cast()),
                            rows: [ra, rb, rc, rd].map(<[u8]>::as_mut_ptr),
                            blocks: bytes / 32,
                        };
                        if INVERSE {
                            crate::arm::gf16_radix4_inv(&args);
                        } else {
                            crate::arm::gf16_radix4_fwd(&args);
                        }
                        args.blocks * 32
                    }
                    _ => 0,
                }
            } / 2;
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if outer.simd {
            let bytes = a.len() * 2;
            let tables = [&outer.tables, &inner_a.tables, &inner_b.tables];
            // SAFETY: as above.
            let view = |row: &mut [u16]| unsafe {
                std::slice::from_raw_parts_mut(row.as_mut_ptr().cast::<u8>(), bytes)
            };
            let rows = [view(a), view(b), view(c), view(d)];
            done = fused16_wasm::radix4::<INVERSE>(tables, rows) / 2;
        }
        for at in done..a.len() {
            let (mut w, mut x, mut y, mut z) = (a[at], b[at], c[at], d[at]);
            fused_radix4!(
                INVERSE,
                [w, x, y, z],
                outer,
                inner_a,
                inner_b,
                std::ops::BitXor::bitxor,
                Self::apply
            );
            (a[at], b[at], c[at], d[at]) = (w, x, y, z);
        }
    }

    /// Replace every symbol of `row` by its image, each loaded and stored
    /// once: the symbols [`Self::accumulate`] leaves in a zeroed destination,
    /// without a second buffer.
    pub(crate) fn map_in_place(&self, row: &mut [u16]) {
        let pointer = row.as_mut_ptr().cast::<u8>();
        // SAFETY: the row's own storage, read and rewritten in place.
        let done = unsafe { self.map_prefix(pointer, pointer, row.len()) };
        for value in &mut row[done..] {
            *value = self.apply(*value);
        }
    }

    /// Store the image of each symbol held as a little-endian pair in
    /// `source` into `destination`, each loaded and stored once: unpacking
    /// and mapping in one pass. `source` holds two bytes per symbol.
    pub(crate) fn map_le_bytes(&self, source: &[u8], destination: &mut [u16]) {
        assert_eq!(source.len(), destination.len() * 2);
        // SAFETY: distinct slices of the asserted lengths. The vector prefix
        // exists only on little-endian targets, where a symbol's pair is its
        // in-memory representation.
        let done = unsafe {
            self.map_prefix(
                source.as_ptr(),
                destination.as_mut_ptr().cast(),
                destination.len(),
            )
        };
        for (to, from) in destination[done..]
            .iter_mut()
            .zip(source[done * 2..].as_chunks::<2>().0.iter())
        {
            *to = self.apply(u16::from_le_bytes([from[0], from[1]]));
        }
    }

    /// Map the vector-sized prefix of `symbols` symbols from `source` to
    /// `destination`; returns the symbols done. Scalar kernels do none.
    ///
    /// # Safety
    /// Both pointers must address `2 * symbols` bytes, readable and writable
    /// respectively, and be either equal or non-overlapping.
    unsafe fn map_prefix(&self, source: *const u8, destination: *mut u8, symbols: usize) -> usize {
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "arm", target_endian = "little")
        ))]
        if self.kernel != LinearKernel::Scalar {
            let bytes = symbols * 2;
            // SAFETY: the caller's bounds; only the detected ISA is invoked.
            return unsafe {
                match self.kernel {
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Avx2 => match &self.affine {
                        Some(affine) => fused16_x86::map_region_gfni(
                            affine,
                            &self.tables,
                            source,
                            destination,
                            bytes,
                        ),
                        None => {
                            fused16_x86::map_region_avx2(&self.tables, source, destination, bytes)
                        }
                    },
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    LinearKernel::Ssse3 => {
                        fused16_x86::map_region_ssse3(&self.tables, source, destination, bytes)
                    }
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    LinearKernel::Neon => {
                        fused16_neon::map_region(&self.tables, source, destination, bytes)
                    }
                    #[cfg(all(target_arch = "arm", target_endian = "little"))]
                    LinearKernel::Neon => {
                        let blocks = bytes / 32;
                        crate::arm::gf16_map(
                            self.tables.tables.as_ptr().cast(),
                            source,
                            destination,
                            blocks,
                        );
                        blocks * 32
                    }
                    _ => 0,
                }
            } / 2;
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if self.simd {
            // SAFETY: the caller's bounds.
            return unsafe {
                fused16_wasm::map_region(&self.tables, source, destination, symbols * 2)
            } / 2;
        }
        let _ = (source, destination, symbols);
        0
    }
}

/// Fused transform kernels for 16-bit symbols on NEON: `vld2q_u8` splits a
/// 32-byte block into its low and high byte planes, the butterflies run on
/// the planes, and `vst2q_u8` reinterleaves them.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod fused16_neon {
    use super::MulTables;
    use std::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    #[inline]
    fn tables(tables: &MulTables) -> [uint8x16_t; 8] {
        // SAFETY: each load reads exactly one 16-byte table.
        std::array::from_fn(|at| unsafe { vld1q_u8(tables.tables[at].as_ptr()) })
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn xor(a: uint8x16x2_t, b: uint8x16x2_t) -> uint8x16x2_t {
        uint8x16x2_t(veorq_u8(a.0, b.0), veorq_u8(a.1, b.1))
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn map(t: &[uint8x16_t; 8], value: uint8x16x2_t) -> uint8x16x2_t {
        let mask = vdupq_n_u8(0x0f);
        let lo0 = vandq_u8(value.0, mask);
        let lo1 = vshrq_n_u8::<4>(value.0);
        let hi0 = vandq_u8(value.1, mask);
        let hi1 = vshrq_n_u8::<4>(value.1);
        uint8x16x2_t(
            veorq_u8(
                veorq_u8(vqtbl1q_u8(t[0], lo0), vqtbl1q_u8(t[2], lo1)),
                veorq_u8(vqtbl1q_u8(t[4], hi0), vqtbl1q_u8(t[6], hi1)),
            ),
            veorq_u8(
                veorq_u8(vqtbl1q_u8(t[1], lo0), vqtbl1q_u8(t[3], lo1)),
                veorq_u8(vqtbl1q_u8(t[5], hi0), vqtbl1q_u8(t[7], hi1)),
            ),
        )
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn accumulate_pair(
        coefficients: [&MulTables; 2],
        src: [&[u16]; 2],
        dst: &mut [u16],
    ) -> usize {
        let [a, b] = coefficients.map(|m| tables(m));
        let end = dst.len() / 16 * 16;
        for i in (0..end).step_by(16) {
            // SAFETY: each access spans 16 initialized symbols and all
            // three slices have the same length.
            unsafe {
                let to = dst.as_mut_ptr().add(i).cast::<u8>();
                let left = vld2q_u8(src[0].as_ptr().add(i).cast());
                let right = vld2q_u8(src[1].as_ptr().add(i).cast());
                vst2q_u8(to, xor(vld2q_u8(to), xor(map(&a, left), map(&b, right))));
            }
        }
        end
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// `left` and `right` must have equal lengths.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn butterfly<const INVERSE: bool>(
        tables: &MulTables,
        left: &mut [u8],
        right: &mut [u8],
    ) -> usize {
        let t = self::tables(tables);
        let mut at = 0;
        while left.len() - at >= 32 {
            // SAFETY: both rows hold 32 bytes from `at`.
            unsafe {
                let mut l = vld2q_u8(left.as_ptr().add(at));
                let mut r = vld2q_u8(right.as_ptr().add(at));
                crate::gf_simd::fused_butterfly!(INVERSE, l, r, &t, xor, map);
                vst2q_u8(left.as_mut_ptr().add(at), l);
                vst2q_u8(right.as_mut_ptr().add(at), r);
            }
            at += 32;
        }
        at
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// All four rows must have equal lengths.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn radix4<const INVERSE: bool>(
        tables: [&MulTables; 3],
        rows: [&mut [u8]; 4],
    ) -> usize {
        let [outer, inner_a, inner_b] = [
            self::tables(tables[0]),
            self::tables(tables[1]),
            self::tables(tables[2]),
        ];
        let [ra, rb, rc, rd] = rows;
        let mut at = 0;
        while ra.len() - at >= 32 {
            // SAFETY: all four rows hold 32 bytes from `at`.
            unsafe {
                let mut a = vld2q_u8(ra.as_ptr().add(at));
                let mut b = vld2q_u8(rb.as_ptr().add(at));
                let mut c = vld2q_u8(rc.as_ptr().add(at));
                let mut d = vld2q_u8(rd.as_ptr().add(at));
                crate::gf_simd::fused_radix4!(
                    INVERSE,
                    [a, b, c, d],
                    &outer,
                    &inner_a,
                    &inner_b,
                    xor,
                    map
                );
                vst2q_u8(ra.as_mut_ptr().add(at), a);
                vst2q_u8(rb.as_mut_ptr().add(at), b);
                vst2q_u8(rc.as_mut_ptr().add(at), c);
                vst2q_u8(rd.as_mut_ptr().add(at), d);
            }
            at += 32;
        }
        at
    }

    /// Stores the image of each symbol of `source` at the same position of
    /// `destination`; returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// `source` must address `bytes` readable bytes and `destination` as many
    /// writable ones. The two are either the same pointer or do not overlap.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn map_region(
        tables: &MulTables,
        source: *const u8,
        destination: *mut u8,
        bytes: usize,
    ) -> usize {
        let t = self::tables(tables);
        let mut at = 0;
        while bytes - at >= 32 {
            // SAFETY: both hold 32 bytes from `at`; each block is loaded
            // before it is stored, so a shared pointer is rewritten in place.
            unsafe {
                let value = vld2q_u8(source.add(at));
                vst2q_u8(destination.add(at), map(&t, value));
            }
            at += 32;
        }
        at
    }
}

/// Fused transform kernels for 16-bit symbols on wasm simd128, the NEON
/// shape without `vld2q_u8`: two shuffles split a 32-byte block into its
/// sixteen low and sixteen high bytes, so every swizzle works on all sixteen
/// lanes, and two shuffles weave the planes back on store. Also the body of
/// the GF(2^16) multiply-accumulate kernel, `mul_acc_region_wasm_simd128`.
/// Compile-time selected: the module exists only in a `+simd128` build.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod fused16_wasm {
    use super::MulTables;
    use crate::gf8::fused_wasm::{drive, swizzle};
    use core::arch::wasm32::*;

    /// A block as its low-byte and high-byte planes.
    type Planes = (v128, v128);

    #[inline(always)]
    fn tables(tables: &MulTables) -> [v128; 8] {
        // SAFETY: each load reads exactly one 16-byte table.
        std::array::from_fn(|at| unsafe { v128_load(tables.tables[at].as_ptr().cast()) })
    }

    #[inline(always)]
    fn xor(a: Planes, b: Planes) -> Planes {
        (v128_xor(a.0, b.0), v128_xor(a.1, b.1))
    }

    /// Product planes of sixteen symbols: `t[2n]` and `t[2n + 1]` map nibble
    /// `n` of the symbol to its low and high product bytes.
    #[inline(always)]
    fn map(t: &[v128; 8], value: Planes) -> Planes {
        let mask = u8x16_splat(0x0f);
        let lo0 = v128_and(value.0, mask);
        let lo1 = u8x16_shr(value.0, 4);
        let hi0 = v128_and(value.1, mask);
        let hi1 = u8x16_shr(value.1, 4);
        (
            v128_xor(
                v128_xor(swizzle(t[0], lo0), swizzle(t[2], lo1)),
                v128_xor(swizzle(t[4], hi0), swizzle(t[6], hi1)),
            ),
            v128_xor(
                v128_xor(swizzle(t[1], lo0), swizzle(t[3], lo1)),
                v128_xor(swizzle(t[5], hi0), swizzle(t[7], hi1)),
            ),
        )
    }

    /// Load `U` blocks of sixteen little-endian symbols, each split into
    /// byte planes.
    ///
    /// # Safety
    /// `at` must address `32 * U` readable bytes.
    #[inline(always)]
    unsafe fn load<const U: usize>(at: *const u8) -> [Planes; U] {
        std::array::from_fn(|k| {
            // SAFETY: the caller's bound; wasm loads have no alignment
            // requirement.
            let (a, b) = unsafe {
                (
                    v128_load(at.add(32 * k).cast()),
                    v128_load(at.add(32 * k + 16).cast()),
                )
            };
            (
                i8x16_shuffle::<0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30>(a, b),
                i8x16_shuffle::<1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31>(a, b),
            )
        })
    }

    /// Weave byte planes back into little-endian symbols; the exact inverse
    /// of [`load`].
    ///
    /// # Safety
    /// `at` must address `32 * U` writable bytes.
    #[inline(always)]
    unsafe fn store<const U: usize>(at: *mut u8, value: [Planes; U]) {
        for (k, (lo, hi)) in value.into_iter().enumerate() {
            let a = i8x16_shuffle::<0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23>(lo, hi);
            let b = i8x16_shuffle::<8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31>(
                lo, hi,
            );
            // SAFETY: the caller's bound.
            unsafe {
                v128_store(at.add(32 * k).cast(), a);
                v128_store(at.add(32 * k + 16).cast(), b);
            }
        }
    }

    /// XOR the image of every symbol of `source` into `destination`; returns
    /// the bytes processed, a multiple of 32. Slices must have equal lengths.
    pub(super) fn accumulate(tables: &MulTables, source: &[u8], destination: &mut [u8]) -> usize {
        assert_eq!(source.len(), destination.len());
        let t = self::tables(tables);
        let (from, to) = (source.as_ptr(), destination.as_mut_ptr());
        // SAFETY: `drive!` hands each block an offset with `U` whole 32-byte
        // blocks of both equally long, distinct slices from it.
        drive!(source.len(), 32, |at, U| unsafe {
            let value = load::<U>(from.add(at));
            let mut sum = load::<U>(to.add(at));
            for k in 0..U {
                sum[k] = xor(sum[k], map(&t, value[k]));
            }
            store(to.add(at), sum);
        })
    }

    /// Returns the bytes processed, a multiple of 32. Rows must have equal
    /// lengths.
    pub(super) fn butterfly<const INVERSE: bool>(
        tables: &MulTables,
        left: &mut [u8],
        right: &mut [u8],
    ) -> usize {
        assert_eq!(left.len(), right.len());
        let t = self::tables(tables);
        let (lp, rp) = (left.as_mut_ptr(), right.as_mut_ptr());
        // SAFETY: as in `accumulate`, for two distinct rows.
        drive!(left.len(), 32, |at, U| unsafe {
            let (mut l, mut r) = (load::<U>(lp.add(at)), load::<U>(rp.add(at)));
            for k in 0..U {
                let (mut x, mut y) = (l[k], r[k]);
                crate::gf_simd::fused_butterfly!(INVERSE, x, y, &t, xor, map);
                (l[k], r[k]) = (x, y);
            }
            store(lp.add(at), l);
            store(rp.add(at), r);
        })
    }

    /// Returns the bytes processed, a multiple of 32. All four rows must have
    /// equal lengths.
    pub(super) fn radix4<const INVERSE: bool>(
        tables: [&MulTables; 3],
        rows: [&mut [u8]; 4],
    ) -> usize {
        let [outer, inner_a, inner_b] = tables.map(self::tables);
        let width = rows[0].len();
        assert!(rows.iter().all(|row| row.len() == width));
        let rows = rows.map(<[u8]>::as_mut_ptr);
        // SAFETY: as in `accumulate`, for four distinct rows. One block at a
        // time: see `UNROLL`.
        drive!(width, 32, 1, |at, U| unsafe {
            let mut values = rows.map(|row| load::<U>(row.add(at)));
            for k in 0..U {
                let [mut a, mut b, mut c, mut d] = values.map(|row| row[k]);
                crate::gf_simd::fused_radix4!(
                    INVERSE,
                    [a, b, c, d],
                    &outer,
                    &inner_a,
                    &inner_b,
                    xor,
                    map
                );
                for (row, value) in values.iter_mut().zip([a, b, c, d]) {
                    row[k] = value;
                }
            }
            for (row, value) in rows.into_iter().zip(values) {
                store(row.add(at), value);
            }
        })
    }

    /// Stores the image of each symbol of `source` at the same position of
    /// `destination`; returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// `source` must address `bytes` readable bytes and `destination` as many
    /// writable ones. The two are either the same pointer or do not overlap.
    pub(super) unsafe fn map_region(
        tables: &MulTables,
        source: *const u8,
        destination: *mut u8,
        bytes: usize,
    ) -> usize {
        let t = self::tables(tables);
        // SAFETY: both hold whole blocks from `at`; each block is loaded
        // before it is stored, so a shared pointer is rewritten in place.
        drive!(bytes, 32, |at, U| unsafe {
            store(
                destination.add(at),
                load::<U>(source.add(at)).map(|value| map(&t, value)),
            )
        })
    }
}

/// Fused transform kernels for 16-bit symbols on x86: the same byte-plane
/// split as `mul_acc_region_avx2`/`_ssse3` on load, its exact inverse on
/// store, and the butterflies on the planes in between.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod fused16_x86 {
    use super::MulTables;
    use crate::x86_arch::*;

    type Planes256 = (__m256i, __m256i);
    type Planes128 = (__m128i, __m128i);

    #[target_feature(enable = "avx2")]
    #[inline]
    fn tables256(tables: &MulTables) -> [__m256i; 8] {
        // SAFETY: each load reads exactly one 16-byte table.
        std::array::from_fn(|at| unsafe {
            _mm256_broadcastsi128_si256(_mm_loadu_si128(tables.tables[at].as_ptr().cast()))
        })
    }

    /// # Safety
    /// `at` must address 64 readable bytes.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn load256(at: *const u8) -> Planes256 {
        let pairs = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));
        // SAFETY: the caller guarantees 64 readable bytes.
        let (s0, s1) = unsafe {
            (
                _mm256_loadu_si256(at.cast()),
                _mm256_loadu_si256(at.add(32).cast()),
            )
        };
        let a = _mm256_shuffle_epi8(s0, pairs);
        let b = _mm256_shuffle_epi8(s1, pairs);
        (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
    }

    /// # Safety
    /// `at` must address 64 writable bytes.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn store256(at: *mut u8, (lo, hi): Planes256) {
        // SAFETY: the caller guarantees 64 writable bytes.
        unsafe {
            _mm256_storeu_si256(at.cast(), _mm256_unpacklo_epi8(lo, hi));
            _mm256_storeu_si256(at.add(32).cast(), _mm256_unpackhi_epi8(lo, hi));
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn xor256(a: Planes256, b: Planes256) -> Planes256 {
        (_mm256_xor_si256(a.0, b.0), _mm256_xor_si256(a.1, b.1))
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn map256(t: &[__m256i; 8], (lo, hi): Planes256) -> Planes256 {
        let mask = _mm256_set1_epi8(0x0f);
        let lo0 = _mm256_and_si256(lo, mask);
        let lo1 = _mm256_and_si256(_mm256_srli_epi16::<4>(lo), mask);
        let hi0 = _mm256_and_si256(hi, mask);
        let hi1 = _mm256_and_si256(_mm256_srli_epi16::<4>(hi), mask);
        (
            _mm256_xor_si256(
                _mm256_xor_si256(
                    _mm256_shuffle_epi8(t[0], lo0),
                    _mm256_shuffle_epi8(t[2], lo1),
                ),
                _mm256_xor_si256(
                    _mm256_shuffle_epi8(t[4], hi0),
                    _mm256_shuffle_epi8(t[6], hi1),
                ),
            ),
            _mm256_xor_si256(
                _mm256_xor_si256(
                    _mm256_shuffle_epi8(t[1], lo0),
                    _mm256_shuffle_epi8(t[3], lo1),
                ),
                _mm256_xor_si256(
                    _mm256_shuffle_epi8(t[5], hi0),
                    _mm256_shuffle_epi8(t[7], hi1),
                ),
            ),
        )
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    fn tables128(tables: &MulTables) -> [__m128i; 8] {
        // SAFETY: each load reads exactly one 16-byte table.
        std::array::from_fn(|at| unsafe { _mm_loadu_si128(tables.tables[at].as_ptr().cast()) })
    }

    /// # Safety
    /// `at` must address 32 readable bytes.
    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn load128(at: *const u8) -> Planes128 {
        let pairs = _mm_set_epi8(15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0);
        // SAFETY: the caller guarantees 32 readable bytes.
        let (s0, s1) = unsafe {
            (
                _mm_loadu_si128(at.cast()),
                _mm_loadu_si128(at.add(16).cast()),
            )
        };
        let a = _mm_shuffle_epi8(s0, pairs);
        let b = _mm_shuffle_epi8(s1, pairs);
        (_mm_unpacklo_epi64(a, b), _mm_unpackhi_epi64(a, b))
    }

    /// # Safety
    /// `at` must address 32 writable bytes.
    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn store128(at: *mut u8, (lo, hi): Planes128) {
        // SAFETY: the caller guarantees 32 writable bytes.
        unsafe {
            _mm_storeu_si128(at.cast(), _mm_unpacklo_epi8(lo, hi));
            _mm_storeu_si128(at.add(16).cast(), _mm_unpackhi_epi8(lo, hi));
        }
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    fn xor128(a: Planes128, b: Planes128) -> Planes128 {
        (_mm_xor_si128(a.0, b.0), _mm_xor_si128(a.1, b.1))
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    fn map128(t: &[__m128i; 8], (lo, hi): Planes128) -> Planes128 {
        let mask = _mm_set1_epi8(0x0f);
        let lo0 = _mm_and_si128(lo, mask);
        let lo1 = _mm_and_si128(_mm_srli_epi16::<4>(lo), mask);
        let hi0 = _mm_and_si128(hi, mask);
        let hi1 = _mm_and_si128(_mm_srli_epi16::<4>(hi), mask);
        (
            _mm_xor_si128(
                _mm_xor_si128(_mm_shuffle_epi8(t[0], lo0), _mm_shuffle_epi8(t[2], lo1)),
                _mm_xor_si128(_mm_shuffle_epi8(t[4], hi0), _mm_shuffle_epi8(t[6], hi1)),
            ),
            _mm_xor_si128(
                _mm_xor_si128(_mm_shuffle_epi8(t[1], lo0), _mm_shuffle_epi8(t[3], lo1)),
                _mm_xor_si128(_mm_shuffle_epi8(t[5], hi0), _mm_shuffle_epi8(t[7], hi1)),
            ),
        )
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// AVX2 must be available and both rows must have equal lengths.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn butterfly_avx2<const INVERSE: bool>(
        tables: &MulTables,
        left: &mut [u8],
        right: &mut [u8],
    ) -> usize {
        let t = tables256(tables);
        let mut at = 0;
        while left.len() - at >= 64 {
            // SAFETY: both rows hold 64 bytes from `at`.
            unsafe {
                let mut l = load256(left.as_ptr().add(at));
                let mut r = load256(right.as_ptr().add(at));
                crate::gf_simd::fused_butterfly!(INVERSE, l, r, &t, xor256, map256);
                store256(left.as_mut_ptr().add(at), l);
                store256(right.as_mut_ptr().add(at), r);
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders have equal lengths.
        at + unsafe { butterfly_ssse3::<INVERSE>(tables, &mut left[at..], &mut right[at..]) }
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// SSSE3 must be available and both rows must have equal lengths.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn butterfly_ssse3<const INVERSE: bool>(
        tables: &MulTables,
        left: &mut [u8],
        right: &mut [u8],
    ) -> usize {
        let t = tables128(tables);
        let mut at = 0;
        while left.len() - at >= 32 {
            // SAFETY: both rows hold 32 bytes from `at`.
            unsafe {
                let mut l = load128(left.as_ptr().add(at));
                let mut r = load128(right.as_ptr().add(at));
                crate::gf_simd::fused_butterfly!(INVERSE, l, r, &t, xor128, map128);
                store128(left.as_mut_ptr().add(at), l);
                store128(right.as_mut_ptr().add(at), r);
            }
            at += 32;
        }
        at
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// AVX2 must be available and all four rows must have equal lengths.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn radix4_avx2<const INVERSE: bool>(
        tables: [&MulTables; 3],
        rows: [&mut [u8]; 4],
    ) -> usize {
        let [outer, inner_a, inner_b] = [
            tables256(tables[0]),
            tables256(tables[1]),
            tables256(tables[2]),
        ];
        let [ra, rb, rc, rd] = rows;
        let mut at = 0;
        while ra.len() - at >= 64 {
            // SAFETY: all four rows hold 64 bytes from `at`.
            unsafe {
                let mut a = load256(ra.as_ptr().add(at));
                let mut b = load256(rb.as_ptr().add(at));
                let mut c = load256(rc.as_ptr().add(at));
                let mut d = load256(rd.as_ptr().add(at));
                crate::gf_simd::fused_radix4!(
                    INVERSE,
                    [a, b, c, d],
                    &outer,
                    &inner_a,
                    &inner_b,
                    xor256,
                    map256
                );
                store256(ra.as_mut_ptr().add(at), a);
                store256(rb.as_mut_ptr().add(at), b);
                store256(rc.as_mut_ptr().add(at), c);
                store256(rd.as_mut_ptr().add(at), d);
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders have equal lengths.
        at + unsafe {
            radix4_ssse3::<INVERSE>(
                tables,
                [&mut ra[at..], &mut rb[at..], &mut rc[at..], &mut rd[at..]],
            )
        }
    }

    /// Returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// SSSE3 must be available and all four rows must have equal lengths.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn radix4_ssse3<const INVERSE: bool>(
        tables: [&MulTables; 3],
        rows: [&mut [u8]; 4],
    ) -> usize {
        let [outer, inner_a, inner_b] = [
            tables128(tables[0]),
            tables128(tables[1]),
            tables128(tables[2]),
        ];
        let [ra, rb, rc, rd] = rows;
        let mut at = 0;
        while ra.len() - at >= 32 {
            // SAFETY: all four rows hold 32 bytes from `at`.
            unsafe {
                let mut a = load128(ra.as_ptr().add(at));
                let mut b = load128(rb.as_ptr().add(at));
                let mut c = load128(rc.as_ptr().add(at));
                let mut d = load128(rd.as_ptr().add(at));
                crate::gf_simd::fused_radix4!(
                    INVERSE,
                    [a, b, c, d],
                    &outer,
                    &inner_a,
                    &inner_b,
                    xor128,
                    map128
                );
                store128(ra.as_mut_ptr().add(at), a);
                store128(rb.as_mut_ptr().add(at), b);
                store128(rc.as_mut_ptr().add(at), c);
                store128(rd.as_mut_ptr().add(at), d);
            }
            at += 32;
        }
        at
    }

    /// Stores the image of each symbol of `source` at the same position of
    /// `destination`; returns the bytes processed, a multiple of 32.
    ///
    /// # Safety
    /// AVX2 must be available. `source` must address `bytes` readable bytes
    /// and `destination` as many writable ones; the two are either the same
    /// pointer or do not overlap.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn map_region_avx2(
        tables: &MulTables,
        source: *const u8,
        destination: *mut u8,
        bytes: usize,
    ) -> usize {
        let t = tables256(tables);
        let mut at = 0;
        while bytes - at >= 64 {
            // SAFETY: both hold 64 bytes from `at`; each block is loaded
            // before it is stored, so a shared pointer is rewritten in place.
            unsafe {
                let value = load256(source.add(at));
                store256(destination.add(at), map256(&t, value));
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders keep the caller's bounds.
        at + unsafe { map_region_ssse3(tables, source.add(at), destination.add(at), bytes - at) }
    }

    /// As [`map_region_avx2`], 32 bytes at a time.
    ///
    /// # Safety
    /// SSSE3 must be available; pointers as for [`map_region_avx2`].
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn map_region_ssse3(
        tables: &MulTables,
        source: *const u8,
        destination: *mut u8,
        bytes: usize,
    ) -> usize {
        let t = tables128(tables);
        let mut at = 0;
        while bytes - at >= 32 {
            // SAFETY: as in `map_region_avx2`, for 32 bytes from `at`.
            unsafe {
                let value = load128(source.add(at));
                store128(destination.add(at), map128(&t, value));
            }
            at += 32;
        }
        at
    }

    /// `[m_ll, m_lh, m_hl, m_hh]`, each in every qword lane.
    #[target_feature(enable = "gfni,avx2")]
    #[inline]
    fn matrices256(affine: &[u64; 4]) -> [__m256i; 4] {
        affine.map(|matrix| _mm256_set1_epi64x(matrix as i64))
    }

    /// The map on byte planes with four affine transforms: low = ll·lo ⊕
    /// lh·hi, high = hl·lo ⊕ hh·hi, in place of eight shuffles.
    #[target_feature(enable = "gfni,avx2")]
    #[inline]
    fn affine256(m: &[__m256i; 4], (lo, hi): Planes256) -> Planes256 {
        (
            _mm256_xor_si256(
                _mm256_gf2p8affine_epi64_epi8::<0>(lo, m[0]),
                _mm256_gf2p8affine_epi64_epi8::<0>(hi, m[1]),
            ),
            _mm256_xor_si256(
                _mm256_gf2p8affine_epi64_epi8::<0>(lo, m[2]),
                _mm256_gf2p8affine_epi64_epi8::<0>(hi, m[3]),
            ),
        )
    }

    /// [`butterfly_avx2`] with the map's affine matrices; `tables` finish
    /// the remainder on SSSE3.
    ///
    /// # Safety
    /// GFNI and AVX2 must be available and both rows must have equal lengths.
    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn butterfly_gfni<const INVERSE: bool>(
        affine: &[u64; 4],
        tables: &MulTables,
        left: &mut [u8],
        right: &mut [u8],
    ) -> usize {
        let m = matrices256(affine);
        let mut at = 0;
        while left.len() - at >= 64 {
            // SAFETY: both rows hold 64 bytes from `at`.
            unsafe {
                let mut l = load256(left.as_ptr().add(at));
                let mut r = load256(right.as_ptr().add(at));
                crate::gf_simd::fused_butterfly!(INVERSE, l, r, &m, xor256, affine256);
                store256(left.as_mut_ptr().add(at), l);
                store256(right.as_mut_ptr().add(at), r);
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders have equal lengths.
        at + unsafe { butterfly_ssse3::<INVERSE>(tables, &mut left[at..], &mut right[at..]) }
    }

    /// [`radix4_avx2`] with the three maps' affine matrices, in the order
    /// of `tables`.
    ///
    /// # Safety
    /// GFNI and AVX2 must be available and all four rows must have equal
    /// lengths.
    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn radix4_gfni<const INVERSE: bool>(
        affine: [&[u64; 4]; 3],
        tables: [&MulTables; 3],
        rows: [&mut [u8]; 4],
    ) -> usize {
        let [outer, inner_a, inner_b] = [
            matrices256(affine[0]),
            matrices256(affine[1]),
            matrices256(affine[2]),
        ];
        let [ra, rb, rc, rd] = rows;
        let mut at = 0;
        while ra.len() - at >= 64 {
            // SAFETY: all four rows hold 64 bytes from `at`.
            unsafe {
                let mut a = load256(ra.as_ptr().add(at));
                let mut b = load256(rb.as_ptr().add(at));
                let mut c = load256(rc.as_ptr().add(at));
                let mut d = load256(rd.as_ptr().add(at));
                crate::gf_simd::fused_radix4!(
                    INVERSE,
                    [a, b, c, d],
                    &outer,
                    &inner_a,
                    &inner_b,
                    xor256,
                    affine256
                );
                store256(ra.as_mut_ptr().add(at), a);
                store256(rb.as_mut_ptr().add(at), b);
                store256(rc.as_mut_ptr().add(at), c);
                store256(rd.as_mut_ptr().add(at), d);
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders have equal lengths.
        at + unsafe {
            radix4_ssse3::<INVERSE>(
                tables,
                [&mut ra[at..], &mut rb[at..], &mut rc[at..], &mut rd[at..]],
            )
        }
    }

    /// [`map_region_avx2`] with the map's affine matrices.
    ///
    /// # Safety
    /// GFNI and AVX2 must be available; pointers as for [`map_region_avx2`].
    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn map_region_gfni(
        affine: &[u64; 4],
        tables: &MulTables,
        source: *const u8,
        destination: *mut u8,
        bytes: usize,
    ) -> usize {
        let m = matrices256(affine);
        let mut at = 0;
        while bytes - at >= 64 {
            // SAFETY: as in `map_region_avx2`, for 64 bytes from `at`.
            unsafe {
                let value = load256(source.add(at));
                store256(destination.add(at), affine256(&m, value));
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainders keep the caller's bounds.
        at + unsafe { map_region_ssse3(tables, source.add(at), destination.add(at), bytes - at) }
    }

    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn accumulate_four(
        affine: [&[u64; 4]; 4],
        src: [&[u16]; 4],
        dst: &mut [u16],
    ) -> usize {
        let m = affine.map(|a| matrices256(a));
        let end = dst.len() / 32 * 32;
        for i in (0..end).step_by(32) {
            // SAFETY: the caller checked all four lengths against dst, and
            // each load/store spans exactly 32 symbols in the complete prefix.
            unsafe {
                let to = dst.as_mut_ptr().add(i).cast();
                let mut acc = load256(to);
                for j in 0..4 {
                    let value = load256(src[j].as_ptr().add(i).cast());
                    acc = xor256(acc, affine256(&m[j], value));
                }
                store256(to, acc);
            }
        }
        end
    }

    /// XOR the image of each symbol of `source` into `destination`, 64 bytes
    /// per affine pass and the 32-byte remainder on the SSSE3 tables.
    ///
    /// # Safety
    /// GFNI and AVX2 must be available, the slices must have equal lengths,
    /// and those must be a multiple of 32.
    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn accumulate_gfni(
        affine: &[u64; 4],
        tables: &MulTables,
        source: &[u8],
        destination: &mut [u8],
    ) {
        let m = matrices256(affine);
        let mut at = 0;
        while source.len() - at >= 64 {
            // SAFETY: both slices hold 64 bytes from `at`.
            unsafe {
                let to = destination.as_mut_ptr().add(at);
                let (lo, hi) = affine256(&m, load256(source.as_ptr().add(at)));
                // The interleave of `store256`, XORed into the symbols there.
                _mm256_storeu_si256(
                    to.cast(),
                    _mm256_xor_si256(_mm256_loadu_si256(to.cast()), _mm256_unpacklo_epi8(lo, hi)),
                );
                _mm256_storeu_si256(
                    to.add(32).cast(),
                    _mm256_xor_si256(
                        _mm256_loadu_si256(to.add(32).cast()),
                        _mm256_unpackhi_epi8(lo, hi),
                    ),
                );
            }
            at += 64;
        }
        // SAFETY: AVX2 implies SSSE3; the remainder is a whole 32-byte block.
        unsafe { super::mul_acc_region_ssse3(tables, &source[at..], &mut destination[at..]) };
    }
}

#[cfg(test)]
mod fused_tests {
    use super::*;

    #[test]
    fn four_independent_maps_match_scalar_with_unaligned_rows_and_tails() {
        let bases: [[u16; 16]; 4] = std::array::from_fn(|j| {
            std::array::from_fn(|bit| {
                (0x5a19u16.wrapping_mul(1 + j as u16)).rotate_left(bit as u32)
            })
        });
        let maps = bases.map(|b| LinearMap16::new(b, LinearBackend::Auto));
        let reference = bases.map(|b| LinearMap16::new(b, LinearBackend::Scalar));
        let rows: [Vec<u16>; 4] = std::array::from_fn(|j| {
            bytes(264, j as u64 + 11)
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect()
        });
        for n in [0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 129] {
            let src = rows.each_ref().map(|r| &r[1..1 + n]);
            let mut want = vec![0xa55a; n + 2];
            let mut got = want.clone();
            for (m, s) in reference.iter().zip(src) {
                m.accumulate(s, &mut want[1..1 + n]);
            }
            LinearMap16::accumulate_four(&maps, src, &mut got[1..1 + n]);
            assert_eq!(got, want, "{n} symbols");
        }
    }

    fn bytes(count: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..count)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    /// Every kernel this host can run, scalar included, each with whether it
    /// takes its alternate form and whether its 8-bit maps run on 512-bit
    /// vectors: GFNI for the x86 AVX2 kernel, the simd128 kernels for
    /// `Scalar` in a `+simd128` wasm build (which has no `LinearKernel` of
    /// its own), the 512-bit nibble shuffles for AVX2 on an AVX512BW host.
    /// The vector tiers are forced one at a time, so SSSE3 is covered on an
    /// AVX2 host and the AVX2 shuffles on a GFNI host.
    fn kernels() -> Vec<(LinearKernel, bool, bool)> {
        #[cfg_attr(
            not(any(
                target_arch = "x86",
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little"),
                all(target_arch = "arm", target_endian = "little"),
                all(target_arch = "wasm32", target_feature = "simd128")
            )),
            allow(unused_mut)
        )]
        let mut kernels = vec![(LinearKernel::Scalar, false, false)];
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        kernels.push((LinearKernel::Scalar, true, false));
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("neon") {
            kernels.push((LinearKernel::Neon, false, false));
        }
        #[cfg(all(target_arch = "arm", target_endian = "little"))]
        if crate::arm::detected() {
            kernels.push((LinearKernel::Neon, false, false));
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if is_x86_feature_detected!("ssse3") {
                kernels.push((LinearKernel::Ssse3, false, false));
            }
            if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("ssse3") {
                kernels.push((LinearKernel::Avx2, false, false));
                let gfni = is_x86_feature_detected!("gfni");
                if gfni {
                    kernels.push((LinearKernel::Avx2, true, false));
                }
                #[cfg(target_arch = "x86_64")]
                if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl") {
                    kernels.push((LinearKernel::Avx2, false, true));
                } else {
                    eprintln!("SKIP fused_tests 512-bit 8-bit tiers: host lacks avx512bw+vl");
                }
            }
            if !kernels.contains(&(LinearKernel::Avx2, true, false)) {
                eprintln!("SKIP fused_tests GFNI affine tier: host lacks gfni+avx2+ssse3");
            }
        }
        kernels
    }

    /// A 16-bit map forced onto one entry of [`kernels`]; the 16-bit maps
    /// have no 512-bit form, so the width flag is ignored.
    fn map16(basis: [u16; 16], (kernel, gfni, _): (LinearKernel, bool, bool)) -> LinearMap16 {
        let _ = gfni;
        LinearMap16 {
            kernel,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            affine: gfni.then(|| affine_matrices_from_images(&basis)),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            simd: gfni,
            ..LinearMap16::new(basis, LinearBackend::Scalar)
        }
    }

    /// An 8-bit map forced onto one entry of [`kernels`].
    fn map8(basis: [u8; 8], (kernel, gfni, wide): (LinearKernel, bool, bool)) -> LinearMap8 {
        let _ = (gfni, wide);
        let map = LinearMap8::new(basis, LinearBackend::Scalar);
        LinearMap8 {
            kernel,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            affine: gfni.then(|| map.plan.affine()),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            simd: gfni,
            #[cfg(target_arch = "x86_64")]
            wide,
            ..map
        }
    }

    /// `gf2p8affineqb` on one byte, as Intel defines it: output bit `row` is
    /// the parity of the input masked by byte `7 - row` of the matrix.
    fn affine_scalar(matrix: u64, value: u8) -> u8 {
        (0..8).fold(0, |out, row| {
            let mask = (matrix >> ((7 - row) * 8)) as u8;
            out | ((((mask & value).count_ones() & 1) as u8) << row)
        })
    }

    /// The affine matrices built from basis images reproduce the table maps
    /// of the Cantor fields: every factor on every byte for the 8-bit field,
    /// and every symbol under a spread of factors for the 16-bit one.
    #[test]
    fn affine_matrices_reproduce_the_cantor_maps() {
        let field = crate::fft::TransformField::new(8).unwrap();
        for factor in 0..=255u16 {
            let basis = std::array::from_fn(|bit| field.mul(1 << bit, factor) as u8);
            let map = LinearMap8::new(basis, LinearBackend::Scalar);
            let matrix = map.plan.affine();
            for value in 0..=255u8 {
                assert_eq!(
                    affine_scalar(matrix, value),
                    field.mul(value.into(), factor) as u8,
                    "8-bit factor {factor}, value {value}"
                );
            }
        }
        let field = crate::fft::TransformField::new(16).unwrap();
        for factor in [0u16, 1, 2, 0x53, 0x1234, 0x8000, 0xabcd, 0xffff] {
            let basis = std::array::from_fn(|bit| field.mul(1 << bit, factor));
            let map = LinearMap16::new(basis, LinearBackend::Scalar);
            let [ll, lh, hl, hh] = affine_matrices_from_images(&basis);
            for value in 0..=u16::MAX {
                let [lo, hi] = value.to_le_bytes();
                let product = u16::from_le_bytes([
                    affine_scalar(ll, lo) ^ affine_scalar(lh, hi),
                    affine_scalar(hl, lo) ^ affine_scalar(hh, hi),
                ]);
                assert_eq!(product, map.apply(value), "16-bit factor {factor:#x}");
                assert_eq!(
                    product,
                    field.mul(value, factor),
                    "16-bit factor {factor:#x}"
                );
            }
        }
    }

    /// The 16-bit block placement, one bit at a time: a map whose only
    /// nonzero image bit sends input bit `i` to output bit `j` sets exactly
    /// one bit, in the block of `[ll, lh, hl, hh]` that pairs the input byte
    /// of `i` with the output byte of `j`, at byte `7 - j % 8`, bit `i % 8`.
    /// Field-multiplication matrices alone cannot prove the layout: their
    /// diagonals are constant before reduction, so a swap along one passes.
    #[test]
    fn affine16_places_every_unit_bit_in_its_block() {
        for i in 0..16 {
            for j in 0..16 {
                let mut cols = [0u16; 16];
                cols[i] = 1 << j;
                let matrices = affine_matrices_from_images(&cols);
                // low = ll(lo) ^ lh(hi); high = hl(lo) ^ hh(hi).
                let block = match (i >= 8, j >= 8) {
                    (false, false) => 0,
                    (true, false) => 1,
                    (false, true) => 2,
                    (true, true) => 3,
                };
                for (at, &matrix) in matrices.iter().enumerate() {
                    let expected = if at == block {
                        1u64 << ((7 - j % 8) * 8 + i % 8)
                    } else {
                        0
                    };
                    assert_eq!(matrix, expected, "input {i} output {j} block {at}");
                }
            }
        }
    }

    /// A radix-4 quad in which one map lacks its affine matrix takes the
    /// shuffle kernel for the whole quad and still matches the scalar tier:
    /// the 16-bit quad without `inner_b`'s matrix, the 8-bit one without
    /// `inner_a`'s. Production builds every map of a process with or without
    /// its matrix, so only a test reaches this state.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn a_radix4_quad_missing_one_affine_matrix_matches_the_scalar_tier() {
        let (gfni, shuffle) = (
            (LinearKernel::Avx2, true, false),
            (LinearKernel::Avx2, false, false),
        );
        if !kernels().contains(&gfni) {
            eprintln!(
                "SKIP a_radix4_quad_missing_one_affine_matrix_matches_the_scalar_tier: host \
                 lacks gfni+avx2+ssse3"
            );
            return;
        }
        let scalar = (LinearKernel::Scalar, false, false);
        // The 512-bit quad, where the host has it: the outer map decides the
        // width for all three, and an affine inner map still takes the
        // shuffle form there (only a quad of three affine maps runs GFNI).
        let wide = [
            (LinearKernel::Avx2, false, true),
            (LinearKernel::Avx2, true, false),
        ];
        let wide = kernels().contains(&wide[0]).then_some(wide);
        let lengths = [
            0usize, 1, 7, 15, 16, 17, 31, 32, 33, 47, 63, 64, 65, 95, 96, 97, 127, 129, 1031,
        ];
        let basis16: [[u16; 16]; 3] = std::array::from_fn(|map| {
            let seed = bytes(32, map as u64 + 101);
            std::array::from_fn(|bit| u16::from_le_bytes([seed[bit * 2], seed[bit * 2 + 1]]))
        });
        let basis8: [[u8; 8]; 3] =
            std::array::from_fn(|map| bytes(8, map as u64 + 201).try_into().unwrap());
        let m16 = [
            map16(basis16[0], gfni),
            map16(basis16[1], gfni),
            map16(basis16[2], shuffle),
        ];
        let m8 = [
            map8(basis8[0], gfni),
            map8(basis8[1], shuffle),
            map8(basis8[2], gfni),
        ];
        let m8_wide = wide.map(|[gfni, shuffle]| {
            [
                map8(basis8[0], gfni),
                map8(basis8[1], shuffle),
                map8(basis8[2], gfni),
            ]
        });
        let o16 = basis16.map(|basis| map16(basis, scalar));
        let o8 = basis8.map(|basis| map8(basis, scalar));
        for &length in &lengths {
            for offset in [0usize, 1, 3] {
                for inverse in [false, true] {
                    let what = format!("length {length} offset {offset} inverse {inverse}");
                    let stride = length + offset;
                    let source = bytes(stride * 8, length as u64 * 37 + offset as u64 + 13);
                    let words: Vec<u16> = source
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .copied()
                        .map(u16::from_le_bytes)
                        .collect();
                    let rows16: [Vec<u16>; 4] = std::array::from_fn(|row| {
                        words[row * stride + offset..(row + 1) * stride].to_vec()
                    });
                    let rows8: [Vec<u8>; 4] = std::array::from_fn(|row| {
                        source[row * stride + offset..(row + 1) * stride].to_vec()
                    });

                    let mut actual = rows16.clone();
                    let mut expected = rows16;
                    let [a, b, c, d] = actual.each_mut().map(Vec::as_mut_slice);
                    LinearMap16::radix4(&m16[0], [&m16[1], &m16[2]], [a, b, c, d], inverse);
                    let [a, b, c, d] = expected.each_mut().map(Vec::as_mut_slice);
                    LinearMap16::radix4(&o16[0], [&o16[1], &o16[2]], [a, b, c, d], inverse);
                    assert_eq!(actual, expected, "16-bit radix-4, {what}");

                    let mut actual = rows8.clone();
                    let mut expected = rows8.clone();
                    let [a, b, c, d] = actual.each_mut().map(Vec::as_mut_slice);
                    LinearMap8::radix4(&m8[0], [&m8[1], &m8[2]], [a, b, c, d], inverse);
                    let [a, b, c, d] = expected.each_mut().map(Vec::as_mut_slice);
                    LinearMap8::radix4(&o8[0], [&o8[1], &o8[2]], [a, b, c, d], inverse);
                    assert_eq!(actual, expected, "8-bit radix-4, {what}");
                    if let Some(m8) = &m8_wide {
                        let mut actual = rows8;
                        let [a, b, c, d] = actual.each_mut().map(Vec::as_mut_slice);
                        LinearMap8::radix4(&m8[0], [&m8[1], &m8[2]], [a, b, c, d], inverse);
                        assert_eq!(actual, expected, "8-bit 512-bit radix-4, {what}");
                    }
                }
            }
        }
    }

    /// Accumulate, in-place and unpacking maps on every tier against the
    /// scalar tier, for every 8-bit Cantor factor and a spread of 16-bit
    /// ones, at lengths either side of each vector width and an unaligned
    /// start. The fused test below compares tiers only with themselves.
    #[test]
    fn map_kernels_match_the_scalar_tier_on_every_tier() {
        let lengths = [
            0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 96, 127, 129, 600,
        ];
        let source = bytes(1400, 77);
        let seed = bytes(1400, 78);
        let field8 = crate::fft::TransformField::new(8).unwrap();
        let field16 = crate::fft::TransformField::new(16).unwrap();
        for tier in kernels() {
            for factor in 0..=255u16 {
                let basis = std::array::from_fn(|bit| field8.mul(1 << bit, factor) as u8);
                let (map, oracle) = (
                    map8(basis, tier),
                    LinearMap8::new(basis, LinearBackend::Scalar),
                );
                for &length in &lengths {
                    for offset in [0usize, 1] {
                        let what =
                            format!("{tier:?} factor {factor} length {length} offset {offset}");
                        let input = &source[offset..offset + length];
                        let (mut actual, mut expected) =
                            (seed[..length].to_vec(), seed[..length].to_vec());
                        map.accumulate(input, &mut actual);
                        oracle.accumulate(input, &mut expected);
                        assert_eq!(actual, expected, "8-bit accumulate, {what}");
                        let (mut actual, mut expected) = (input.to_vec(), input.to_vec());
                        map.map_in_place(&mut actual);
                        oracle.map_in_place(&mut expected);
                        assert_eq!(actual, expected, "8-bit map, {what}");
                    }
                }
            }
            for factor in [2u16, 0x53, 0x1234, 0x8001, 0xabcd, 0xffff] {
                let basis = std::array::from_fn(|bit| field16.mul(1 << bit, factor));
                let (map, oracle) = (
                    map16(basis, tier),
                    LinearMap16::new(basis, LinearBackend::Scalar),
                );
                for &length in &lengths {
                    for offset in [0usize, 1] {
                        let what =
                            format!("{tier:?} factor {factor:#x} length {length} offset {offset}");
                        let pairs = &source[offset * 2..(offset + length) * 2];
                        let words: Vec<u16> = pairs
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect();
                        let start: Vec<u16> = seed[..length * 2]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect();
                        let (mut actual, mut expected) = (start.clone(), start.clone());
                        map.accumulate(&words, &mut actual);
                        oracle.accumulate(&words, &mut expected);
                        assert_eq!(actual, expected, "16-bit accumulate, {what}");
                        let (mut actual, mut expected) = (words.clone(), words.clone());
                        map.map_in_place(&mut actual);
                        oracle.map_in_place(&mut expected);
                        assert_eq!(actual, expected, "16-bit map, {what}");
                        let (mut actual, mut expected) = (start.clone(), start);
                        map.map_le_bytes(pairs, &mut actual);
                        oracle.map_le_bytes(pairs, &mut expected);
                        assert_eq!(actual, expected, "16-bit unpacking map, {what}");
                    }
                }
            }
        }
    }

    /// The unfused butterfly: one multiply-accumulate pass and one XOR pass.
    fn unfused<M, T: Copy + std::ops::BitXorAssign>(
        map: &M,
        accumulate: fn(&M, &[T], &mut [T]),
        left: &mut [T],
        right: &mut [T],
        inverse: bool,
    ) {
        if inverse {
            right.iter_mut().zip(&*left).for_each(|(r, l)| *r ^= *l);
            accumulate(map, right, left);
        } else {
            accumulate(map, right, left);
            right.iter_mut().zip(&*left).for_each(|(r, l)| *r ^= *l);
        }
    }

    /// Fused radix-2 and radix-4 kernels on every tier, against separate
    /// accumulate and XOR passes, at lengths either side of each vector width
    /// and at an unaligned start.
    #[test]
    fn fused_butterflies_match_the_unfused_passes_on_every_tier() {
        let lengths = [
            0usize, 1, 7, 15, 16, 17, 31, 32, 33, 47, 63, 64, 65, 127, 129, 1000,
        ];
        let basis16: [[u16; 16]; 3] = std::array::from_fn(|map| {
            let seed = bytes(32, map as u64 + 1);
            std::array::from_fn(|bit| u16::from_le_bytes([seed[bit * 2], seed[bit * 2 + 1]]))
        });
        let basis8: [[u8; 8]; 3] =
            std::array::from_fn(|map| bytes(8, map as u64 + 9).try_into().unwrap());
        for kernel in kernels() {
            let maps16 = basis16.map(|basis| map16(basis, kernel));
            let maps8 = basis8.map(|basis| map8(basis, kernel));
            for &length in &lengths {
                for offset in [0usize, 1] {
                    for inverse in [false, true] {
                        let what =
                            format!("{kernel:?} length {length} offset {offset} inverse {inverse}");
                        let source =
                            bytes((length + offset) * 8, length as u64 * 31 + offset as u64);
                        let words: Vec<u16> = source
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect();
                        let stride = length + offset;
                        let rows16: [Vec<u16>; 4] = std::array::from_fn(|row| {
                            words[row * stride + offset..(row + 1) * stride].to_vec()
                        });
                        let rows8: [Vec<u8>; 4] = std::array::from_fn(|row| {
                            source[row * stride + offset..(row + 1) * stride].to_vec()
                        });

                        // Radix-2.
                        let (mut l, mut r) = (rows16[0].clone(), rows16[1].clone());
                        let (mut el, mut er) = (l.clone(), r.clone());
                        maps16[0].butterfly(&mut l, &mut r, inverse);
                        unfused(
                            &maps16[0],
                            LinearMap16::accumulate,
                            &mut el,
                            &mut er,
                            inverse,
                        );
                        assert_eq!((l, r), (el, er), "16-bit butterfly, {what}");
                        let (mut l, mut r) = (rows8[0].clone(), rows8[1].clone());
                        let (mut el, mut er) = (l.clone(), r.clone());
                        maps8[0].butterfly(&mut l, &mut r, inverse);
                        unfused(&maps8[0], LinearMap8::accumulate, &mut el, &mut er, inverse);
                        assert_eq!((l, r), (el, er), "8-bit butterfly, {what}");

                        // Radix-4: outer pairs (a, c), (b, d); inner (a, b), (c, d).
                        let order: [(usize, usize, usize); 4] = if inverse {
                            [(0, 1, 1), (2, 3, 2), (0, 2, 0), (1, 3, 0)]
                        } else {
                            [(0, 2, 0), (1, 3, 0), (0, 1, 1), (2, 3, 2)]
                        };
                        let mut actual = rows16.clone();
                        let mut expected = rows16.clone();
                        let [a, b, c, d] = actual.each_mut().map(Vec::as_mut_slice);
                        LinearMap16::radix4(
                            &maps16[0],
                            [&maps16[1], &maps16[2]],
                            [a, b, c, d],
                            inverse,
                        );
                        for (left, right, map) in order {
                            let (front, back) = expected.split_at_mut(right);
                            unfused(
                                &maps16[map],
                                LinearMap16::accumulate,
                                &mut front[left],
                                &mut back[0],
                                inverse,
                            );
                        }
                        assert_eq!(actual, expected, "16-bit radix-4, {what}");
                        let mut actual = rows8.clone();
                        let mut expected = rows8.clone();
                        let [a, b, c, d] = actual.each_mut().map(Vec::as_mut_slice);
                        LinearMap8::radix4(
                            &maps8[0],
                            [&maps8[1], &maps8[2]],
                            [a, b, c, d],
                            inverse,
                        );
                        for (left, right, map) in order {
                            let (front, back) = expected.split_at_mut(right);
                            unfused(
                                &maps8[map],
                                LinearMap8::accumulate,
                                &mut front[left],
                                &mut back[0],
                                inverse,
                            );
                        }
                        assert_eq!(actual, expected, "8-bit radix-4, {what}");
                    }
                }
            }
        }
    }
}

/// Concurrent source read streams per destination pass in the grouped-input
/// kernels. Bounded by the line-fill buffers of the smallest supported cores;
/// larger groups stall on L1 misses instead of computing.
///
/// This is a memory-stream bound over flat, separate source slices. Modern
/// large-core hardware prefetchers cover that access pattern, so the kernels
/// do not issue per-cacheline software prefetches by default.
/// The aarch64 kernels have a separate source-stream prefetch experiment,
/// disabled by default pending measurement.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const SRC_STREAM_GROUP: usize = 8;

/// A short list a multiply kernel builds once per call.
///
/// The transform arms call these kernels on stripes of a few hundred bytes,
/// millions of times and from every pool thread at once. A heap `Vec` per
/// call there costs more than the arithmetic and serializes the workers on
/// the allocator, so up to `N` entries live on the stack; a longer batch
/// spills to the heap as before.
struct InlineBatch<T, const N: usize> {
    inline: [std::mem::MaybeUninit<T>; N],
    len: usize,
    spill: Vec<T>,
}

type KernelBatch<T> = InlineBatch<T, 32>;

impl<T, const N: usize> InlineBatch<T, N> {
    #[inline(always)]
    fn new() -> Self {
        Self {
            inline: [const { std::mem::MaybeUninit::uninit() }; N],
            len: 0,
            spill: Vec::new(),
        }
    }

    /// Appends every item of `iter`, writing each straight into this
    /// list's storage. Kernels declare the list and fill it in place: a list
    /// returned by value from a collecting call is copied whole, capacity
    /// included, which costs more than the allocation the list replaces.
    #[inline(always)]
    fn fill<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.push(item);
        }
    }

    #[inline(always)]
    fn push(&mut self, item: T) {
        if !self.spill.is_empty() {
            self.spill.push(item);
        } else if self.len < N {
            self.inline[self.len].write(item);
            self.len += 1;
        } else {
            self.spill.reserve(N * 2);
            for slot in &mut self.inline[..self.len] {
                // SAFETY: the first `len` slots are initialized, and `len` is
                // zeroed below so none is read or dropped twice.
                self.spill.push(unsafe { slot.assume_init_read() });
            }
            self.len = 0;
            self.spill.push(item);
        }
    }
}

impl<T, const N: usize> std::ops::Deref for InlineBatch<T, N> {
    type Target = [T];

    #[inline(always)]
    fn deref(&self) -> &[T] {
        if self.spill.is_empty() {
            // SAFETY: the first `len` inline slots are initialized.
            unsafe { std::slice::from_raw_parts(self.inline.as_ptr().cast::<T>(), self.len) }
        } else {
            &self.spill
        }
    }
}

impl<T, const N: usize> std::ops::DerefMut for InlineBatch<T, N> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [T] {
        if self.spill.is_empty() {
            // SAFETY: the first `len` inline slots are initialized.
            unsafe {
                std::slice::from_raw_parts_mut(self.inline.as_mut_ptr().cast::<T>(), self.len)
            }
        } else {
            &mut self.spill
        }
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a InlineBatch<T, N> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    #[inline(always)]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T, const N: usize> Drop for InlineBatch<T, N> {
    fn drop(&mut self) {
        for slot in &mut self.inline[..self.len] {
            // SAFETY: the first `len` inline slots are initialized and are
            // dropped exactly once, here.
            unsafe { slot.assume_init_drop() };
        }
    }
}

/// Software-prefetch experiment for the aarch64 streaming kernels — PRFM
/// PLDL1KEEP two 32-byte blocks ahead of each source stream in the NEON
/// region kernel and the CLMUL input-batch body.
///
/// UNMEASURED: off by default so behavior is unchanged until a dedicated
/// benchmark pass decides keep/revert. To A/B, flip to `true` and compare
/// `gf_kernel/mul_acc_region_64kb` and
/// `gf_kernel/mul_acc_input_batch_64kb_x8src`; keep only on a reproducible
/// ≥2% win (the SRC_STREAM_GROUP note above records why software prefetch
/// was originally dropped).
#[cfg(target_arch = "aarch64")]
const NEON_SRC_PREFETCH: bool = false;

/// PRFM PLDL1KEEP hint: pull the line holding `ptr` toward L1 ahead of the
/// streaming loads. A pure hint — never faults, any address is fine (callers
/// pass `wrapping_add` pointers that may run past the buffer end).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn prefetch_src_l1(ptr: *const u8) {
    unsafe {
        std::arch::asm!(
            "prfm pldl1keep, [{p}]",
            p = in(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }
}

/// Precomputed shuffle tables for a single GF(2^16) multiplication factor.
///
/// For a given `factor`, multiplying an arbitrary 16-bit input `x` by `factor`
/// can be decomposed as:
///
/// ```text
/// factor * x = factor*n0 ^ factor*(n1*16) ^ factor*(n2*256) ^ factor*(n3*4096)
/// ```
///
/// where n0..n3 are the 4 nibbles of x. Each partial product is a 16-bit value
/// with only 16 possible values (one per nibble value 0..15).
///
/// We store these as 8 byte-tables: for each nibble position (4), we store the
/// low byte and high byte of the partial product separately. This maps directly
/// to PSHUFB / VTBL which operate on bytes.
#[derive(Clone)]
pub struct MulTables {
    /// `tables[0]`: low byte of result contribution from nibble 0 (bits 0-3 of input low byte)
    /// `tables[1]`: high byte of result contribution from nibble 0
    /// `tables[2]`: low byte of result contribution from nibble 1 (bits 4-7 of input low byte)
    /// `tables[3]`: high byte of result contribution from nibble 1
    /// `tables[4]`: low byte of result contribution from nibble 2 (bits 0-3 of input high byte)
    /// `tables[5]`: high byte of result contribution from nibble 2
    /// `tables[6]`: low byte of result contribution from nibble 3 (bits 4-7 of input high byte)
    /// `tables[7]`: high byte of result contribution from nibble 3
    pub tables: [[u8; 16]; 8],
    /// The original factor, stored for scalar tail processing.
    pub factor: u16,
}

/// Precompute the 8 shuffle tables for a given GF(2^16) multiplication factor.
///
/// The entries are XOR-linear in `factor`. A shared nibble cache supplies the
/// tables without repeating scalar field multiplication for each coefficient.
/// Retain the returned tables when applying the same factor to several regions.
#[inline]
pub fn precompute_mul_tables(factor: u16) -> MulTables {
    let scratch = nibble_scratch();
    let f = factor as usize;
    let a = &scratch.mul_tables[0][f & 0xf];
    let b = &scratch.mul_tables[1][(f >> 4) & 0xf];
    let c = &scratch.mul_tables[2][(f >> 8) & 0xf];
    let d = &scratch.mul_tables[3][(f >> 12) & 0xf];

    let mut tables = [[0u8; 16]; 8];
    for (table, ((a, b), (c, d))) in tables
        .iter_mut()
        .zip(a.iter().zip(b.iter()).zip(c.iter().zip(d.iter())))
    {
        for (out, ((a, b), (c, d))) in table
            .iter_mut()
            .zip(a.iter().zip(b.iter()).zip(c.iter().zip(d.iter())))
        {
            *out = a ^ b ^ c ^ d;
        }
    }

    MulTables { tables, factor }
}

/// Build the 8 nibble byte-tables straight from field arithmetic.
///
/// This is the definition [`precompute_mul_tables`] reproduces; it stays as the
/// scratch builder and as the byte-identity reference the tests compare
/// against.
fn mul_tables_from_field(factor: u16) -> [[u8; 16]; 8] {
    let mut tables = [[0u8; 16]; 8];

    for nibble_val in 0u16..16 {
        // Nibble 0: bits 0-3 of low byte → value is nibble_val
        let prod0 = gf::mul(factor, nibble_val);
        tables[0][nibble_val as usize] = prod0 as u8;
        tables[1][nibble_val as usize] = (prod0 >> 8) as u8;

        // Nibble 1: bits 4-7 of low byte → value is nibble_val << 4
        let prod1 = gf::mul(factor, nibble_val << 4);
        tables[2][nibble_val as usize] = prod1 as u8;
        tables[3][nibble_val as usize] = (prod1 >> 8) as u8;

        // Nibble 2: bits 0-3 of high byte → value is nibble_val << 8
        let prod2 = gf::mul(factor, nibble_val << 8);
        tables[4][nibble_val as usize] = prod2 as u8;
        tables[5][nibble_val as usize] = (prod2 >> 8) as u8;

        // Nibble 3: bits 4-7 of high byte → value is nibble_val << 12
        let prod3 = gf::mul(factor, nibble_val << 12);
        tables[6][nibble_val as usize] = prod3 as u8;
        tables[7][nibble_val as usize] = (prod3 >> 8) as u8;
    }

    tables
}

/// Coefficient tables for the sixteen values of each factor nibble.
///
/// Multiplication in GF(2^16) is GF(2)-bilinear, so for a fixed input value the
/// product is XOR-linear in the factor: `mul(f0 ^ f1, x) == mul(f0, x) ^
/// mul(f1, x)`. Every entry of [`MulTables`] and every bit of
/// [`AffineMulMatrices`] is a fixed bit selection out of such products, so both
/// structures are XOR-linear in the factor too. Splitting the factor into its
/// four nibbles therefore lets any factor's tables be assembled from four
/// precomputed nibble contributions.
///
/// This is the shape the reference encoder uses (`parpar/gf16/
/// gf16_affine_avx512.c:16` assembles its affine matrix from four nibble-indexed
/// scratch loads). The whole scratch is 10 KiB and is built once per process,
/// against 256 KiB of `gf::mul` log/antilog tables that the from-field builders
/// stream through on every coefficient pair.
struct NibbleScratch {
    /// `mul_tables[n][v]` is `mul_tables_from_field(v << (4 * n))`.
    mul_tables: [[[[u8; 16]; 8]; 16]; 4],
    /// `affine[n][v]` is `affine_matrices_from_field(v << (4 * n))`, packed as
    /// `[m_ll, m_lh, m_hl, m_hh]`.
    affine: [[[u64; 4]; 16]; 4],
}

fn nibble_scratch() -> &'static NibbleScratch {
    static SCRATCH: std::sync::OnceLock<Box<NibbleScratch>> = std::sync::OnceLock::new();
    SCRATCH.get_or_init(|| {
        let mut scratch = Box::new(NibbleScratch {
            mul_tables: [[[[0u8; 16]; 8]; 16]; 4],
            affine: [[[0u64; 4]; 16]; 4],
        });
        for nibble in 0..4usize {
            for value in 0..16usize {
                let factor = (value as u16) << (4 * nibble as u32);
                scratch.mul_tables[nibble][value] = mul_tables_from_field(factor);
                scratch.affine[nibble][value] = affine_matrices_from_field(factor);
            }
        }
        scratch
    })
}

/// Precomputed 8×8 binary affine matrices for GFNI-accelerated GF(2^16) multiply.
///
/// GF(2^16) multiplication by a fixed factor is a linear map over GF(2),
/// representable as a 16×16 binary matrix. We partition it into four 8×8
/// sub-matrices:
///
/// ```text
/// [result_lo]   [m_ll  m_lh] [input_lo]
/// [result_hi] = [m_hl  m_hh] [input_hi]
/// ```
///
/// Each 8×8 matrix is packed into a `u64` in the format expected by
/// `gf2p8affineqb`: byte `7 - i` holds row `i` (output bit `i`), and bit `c`
/// of each byte is column `c` (input bit `c`), so row 0 is the top byte and
/// column 0 the least significant bit of each byte. This is the layout
/// the crate's `gf8::affine_from_images` builds.
#[derive(Clone)]
pub struct AffineMulMatrices {
    /// Maps input low byte → output low byte.
    pub m_ll: u64,
    /// Maps input high byte → output low byte.
    pub m_lh: u64,
    /// Maps input low byte → output high byte.
    pub m_hl: u64,
    /// Maps input high byte → output high byte.
    pub m_hh: u64,
    /// The original factor, for scalar tail processing.
    pub factor: u16,
}

/// Build the four 8×8 affine matrices for a given GF(2^16) factor.
///
/// For each input bit position, we evaluate `gf_mul(factor, 1 << bit)` and
/// record which output bits are set. The result is packed into the GFNI
/// row-major format.
///
/// A shared nibble cache supplies the matrices using four reads and three XOR
/// folds per matrix. This produces the same map as the scalar field construction.
#[inline]
pub fn precompute_affine_matrices(factor: u16) -> AffineMulMatrices {
    let scratch = nibble_scratch();
    let f = factor as usize;
    let a = &scratch.affine[0][f & 0xf];
    let b = &scratch.affine[1][(f >> 4) & 0xf];
    let c = &scratch.affine[2][(f >> 8) & 0xf];
    let d = &scratch.affine[3][(f >> 12) & 0xf];
    AffineMulMatrices {
        m_ll: a[0] ^ b[0] ^ c[0] ^ d[0],
        m_lh: a[1] ^ b[1] ^ c[1] ^ d[1],
        m_hl: a[2] ^ b[2] ^ c[2] ^ d[2],
        m_hh: a[3] ^ b[3] ^ c[3] ^ d[3],
        factor,
    }
}

/// Build `[m_ll, m_lh, m_hl, m_hh]` straight from field arithmetic.
fn affine_matrices_from_field(factor: u16) -> [u64; 4] {
    // Build the full 16×16 binary matrix: column `bit` = gf_mul(factor, 1 << bit).
    let mut cols = [0u16; 16];
    for bit in 0..16u32 {
        cols[bit as usize] = gf::mul(factor, 1 << bit);
    }
    affine_matrices_from_images(&cols)
}

/// Build `[m_ll, m_lh, m_hl, m_hh]` for any 16-bit binary linear map, from
/// the images `cols` of its sixteen input bits.
fn affine_matrices_from_images(cols: &[u16; 16]) -> [u64; 4] {
    // Extract four 8×8 sub-matrices and pack into GFNI format.
    //
    // GFNI gf2p8affineqb computes: result_bit[i] = popcount(row_i AND input) mod 2
    // where row_i is byte (7-i) of the matrix qword (row 0 at MSB byte).
    // The AND operates on matching bit positions: bit j of row ANDs with bit j
    // of input. In our le byte representation, bit 0 = LSB = GF bit 0.
    // So matrix column for GF input bit `col` maps to bit `col` in the row byte.
    let pack = |input_shift: usize, output_shift: usize| -> u64 {
        crate::gf8::affine_from_images(std::array::from_fn(|col| {
            (cols[input_shift + col] >> output_shift) as u8
        }))
    };

    [pack(0, 0), pack(8, 0), pack(0, 8), pack(8, 8)]
}

/// Multiply each u16 word in `src` by `factor` in GF(2^16) and XOR-accumulate
/// into `dst`.
///
/// Both slices are byte slices interpreted as little-endian u16 words.
/// They must have the same length and that length must be even.
///
/// # Panics
///
/// Panics if `src.len() != dst.len()` or if the length is odd.
#[inline]
pub fn mul_acc_region(factor: u16, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst must have equal length");
    assert!(src.len().is_multiple_of(2), "region length must be even");

    if factor == 0 || src.is_empty() {
        return;
    }

    if factor == 1 {
        #[cfg(all(target_arch = "arm", target_endian = "little"))]
        if crate::arm::neon() {
            // SAFETY: NEON was detected; the slices are distinct and equally long.
            unsafe { xor_acc_blocked_arm(dst, src.as_ptr(), INPUT_BATCH_BLOCK_BYTES) };
            return;
        }
        // factor=1 is just XOR.
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
        return;
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        // Top of the ladder once it exists: a native 16x16 GF(2) matrix
        // multiply is a closer fit for GF(2^16) than GFNI's four 8x8 affine
        // pieces. The gate is hard-wired off — see `mul_acc_region_avx512bmm`,
        // which is still a stub.
        #[cfg(target_arch = "x86_64")]
        if avx512bmm_enabled() {
            mul_acc_region_avx512bmm(factor, src, dst);
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
        {
            let matrices = precompute_affine_matrices(factor);
            unsafe { mul_acc_region_gfni_avx512(&matrices, src, dst) };
            return;
        }
        if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            let matrices = precompute_affine_matrices(factor);
            unsafe { mul_acc_region_gfni_avx2(&matrices, src, dst) };
            return;
        }
    }

    let tables = precompute_mul_tables(factor);

    // wasm dispatch is purely compile-time: the SIMD artifact is built with a
    // fixed `target_feature` set, so the tier is selected here, not at
    // runtime. A `+relaxed-simd` build takes the relaxed swizzle inside the
    // same kernel; wasm without simd128 falls through to the scalar tail.
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        mul_acc_region_wasm_simd128(&tables, src, dst);
        return;
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl") {
            unsafe { mul_acc_region_avx512(&tables, src, dst) };
            return;
        }
        if is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_region_avx2(&tables, src, dst) };
            return;
        }
        if is_x86_feature_detected!("ssse3") {
            unsafe { mul_acc_region_ssse3(&tables, src, dst) };
            return;
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::sve2::enabled() {
        // SAFETY: SVE2 was detected; the slices are distinct, of the asserted
        // equal and even length.
        unsafe {
            crate::sve2::map16_acc(&tables.tables, src.as_ptr(), dst.as_mut_ptr(), src.len())
        };
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        unsafe { mul_acc_region_neon(&tables, src, dst) };
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        // SAFETY: NEON was detected; the slices are distinct and equally long.
        unsafe { mul_acc_region_arm(&tables, src, dst) };
        return;
    }

    // On wasm without simd128 (and any other target with no SIMD kernel) the
    // scalar tail below consumes only `factor`; acknowledge the precomputed
    // tables so the unused fallback build stays warning-free.
    #[cfg(all(target_arch = "wasm32", not(target_feature = "simd128")))]
    let _ = &tables;

    #[allow(unreachable_code)]
    mul_acc_region_scalar(factor, src, dst);
}

/// Multiply each u16 word in `src` by multiple factors and XOR-accumulate into
/// corresponding destination buffers.
///
/// For each factor/dst pair, computes `dst[i] ^= gf_mul(src[i], factor)`.
/// Reads `src` once per SIMD chunk and applies all factors, reducing memory
/// bandwidth compared to calling `mul_acc_region` in a loop.
///
/// Pairs where `factor == 0` are skipped. All dst slices must have the same
/// length as `src`, and that length must be even.
///
/// # Panics
///
/// Panics if any `dst` length differs from `src`, or if lengths are odd.
pub fn mul_acc_multi_region(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    let len = src.len();
    assert!(len.is_multiple_of(2), "region length must be even");

    // Filter out zero factors.
    // (We can't actually filter the slice in place, so just skip in the loop.)
    if src.is_empty() {
        return;
    }

    for fd in factors_and_dsts.iter() {
        assert_eq!(fd.dst.len(), len, "all dst slices must match src length");
    }

    // Same four-arm ladder as `mul_acc_input_batch`: widest available kernel
    // first, GFNI preferred over table lookups at each width. Dispatch is
    // feature detection only — no per-microarchitecture selection.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
        {
            unsafe { mul_acc_multi_region_gfni_avx512(factors_and_dsts, src) };
            return;
        }
        if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_multi_region_gfni_avx2(factors_and_dsts, src) };
            return;
        }
        // Non-GFNI implied: execution fell past the GFNI arms above.
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl") {
            unsafe { mul_acc_multi_region_avx512(factors_and_dsts, src) };
            return;
        }
        if is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_multi_region_avx2(factors_and_dsts, src) };
            return;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Use CLMUL (PMULL) kernel when >2 non-zero factors — amortizes reduction cost.
        let nonzero_count = factors_and_dsts
            .iter()
            .filter(|fd| fd.factor != 0 && fd.factor != 1)
            .count();
        if nonzero_count > 2 {
            if clmul_sha3_available() {
                unsafe { mul_acc_multi_region_clmul_sha3(factors_and_dsts, src) };
            } else {
                unsafe { mul_acc_multi_region_clmul(factors_and_dsts, src) };
            }
        } else {
            unsafe { mul_acc_multi_region_neon(factors_and_dsts, src) };
        }
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        // Same rule as aarch64: CLMUL above two non-trivial factors.
        let nonzero_count = factors_and_dsts
            .iter()
            .filter(|fd| fd.factor != 0 && fd.factor != 1)
            .count();
        // SAFETY: NEON was detected; every destination has the source's
        // length and is a distinct borrow.
        unsafe { mul_acc_multi_region_arm(factors_and_dsts, src, nonzero_count > 2) };
        return;
    }

    // Fallback: call single-region for each factor.
    #[allow(unreachable_code)]
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor != 0 {
            mul_acc_region(fd.factor, src, fd.dst);
        }
    }
}

/// A (factor, destination) pair for multi-region multiply-accumulate.
pub struct FactorDst<'a> {
    pub factor: u16,
    pub dst: &'a mut [u8],
}

/// A (factor, source) pair for grouped-input multiply-accumulate into one destination.
pub struct FactorSrc<'a> {
    pub factor: u16,
    pub src: &'a [u8],
}

/// A precomputed multiply factor for grouped-input execution.
#[derive(Clone)]
pub struct PreparedInputFactor {
    pub factor: u16,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    x86: Option<PreparedX86Factor>,
    /// aarch64 nibble tables, built on first use.
    ///
    /// The aarch64 dispatch in [`mul_acc_input_batch_prepared`] sends batches
    /// of more than three live inputs to the CLMUL kernels, which derive their
    /// coefficients from `clmul_batch_coeff` broadcasts and never read these
    /// tables; only `mul_acc_input_batch_neon_prepared` consumes them. The
    /// create path prepares its factors before the batch width is known, and
    /// repair caches prepared factors across batches of differing widths, so
    /// the cheapest correct arrangement is to defer the build to the one
    /// consumer that needs it rather than to predict the dispatch at prepare
    /// time. Building eagerly cost 64 `gf::mul` calls plus a 128-byte stack
    /// zero per factor per output row on the CLMUL path, for tables nothing
    /// read.
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    tables: std::sync::OnceLock<MulTables>,
}

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
impl PreparedInputFactor {
    /// The nibble tables for this factor, computed on first call.
    ///
    /// Only meaningful for `factor > 1`; the NEON kernel filters factors 0 and
    /// 1 out before asking.
    #[inline]
    fn arm_tables(&self) -> &MulTables {
        self.tables
            .get_or_init(|| precompute_mul_tables(self.factor))
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[derive(Clone)]
enum PreparedX86Factor {
    Gfni(AffineMulMatrices),
    Avx2(MulTables),
}

/// A prepared (factor, source) pair for grouped-input multiply-accumulate.
pub struct PreparedFactorSrc<'a> {
    pub prepared: &'a PreparedInputFactor,
    pub src: &'a [u8],
}

pub fn prepare_input_factor(factor: u16) -> PreparedInputFactor {
    PreparedInputFactor {
        factor,
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        x86: if factor == 0 || factor == 1 {
            None
        } else if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            Some(PreparedX86Factor::Gfni(precompute_affine_matrices(factor)))
        } else if is_x86_feature_detected!("avx2") {
            Some(PreparedX86Factor::Avx2(precompute_mul_tables(factor)))
        } else {
            None
        },
        // Deliberately left empty: see `PreparedInputFactor::tables`. The NEON
        // kernel fills it through `arm_tables()` on the first batch that
        // actually shuffles; the CLMUL kernels never ask.
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        tables: std::sync::OnceLock::new(),
    }
}

/// Multiply multiple input regions by their corresponding factors and XOR-accumulate
/// the results into a single destination buffer.
///
/// For each factor/src pair, computes `dst[i] ^= gf_mul(src[i], factor)`.
/// Reads and writes `dst` once per SIMD chunk, which is a better fit for
/// grouped-input execution than repeatedly calling `mul_acc_region`.
pub fn mul_acc_input_batch(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    let len = dst.len();
    assert!(len.is_multiple_of(2), "region length must be even");

    if dst.is_empty() {
        return;
    }

    for fs in factors_and_srcs.iter() {
        assert_eq!(fs.src.len(), len, "all src slices must match dst length");
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
        {
            unsafe { mul_acc_input_batch_gfni_avx512(dst, factors_and_srcs) };
            return;
        }
        if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_input_batch_gfni_avx2(dst, factors_and_srcs) };
            return;
        }
        // Non-GFNI implied: execution fell past the GFNI arms above.
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl") {
            unsafe { mul_acc_input_batch_avx512(dst, factors_and_srcs) };
            return;
        }
        if is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_input_batch_avx2(dst, factors_and_srcs) };
            return;
        }
    }

    // SVE2 takes the table batches; above three sources the NEON CLMUL
    // kernel below stays faster on a 128-bit SVE2 core (see
    // `mul_acc_input_batch_sve2`).
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::sve2::enabled() && !(factors_and_srcs.len() > 3 && clmul_batch_enabled()) {
        // SAFETY: SVE2 was detected; every source has the destination's
        // length and is a shared borrow distinct from it.
        unsafe {
            mul_acc_input_batch_sve2(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.factor, None, fs.src.as_ptr())),
            )
        };
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // CLMul overtakes VTBL shuffle for larger input groups; use the SHA3
        // reduction flavor when FEAT_SHA3 is present.
        if factors_and_srcs.len() > 3 && clmul_batch_enabled() {
            if clmul_sha3_available() {
                unsafe { mul_acc_input_batch_clmul_sha3(dst, factors_and_srcs) };
            } else {
                unsafe { mul_acc_input_batch_clmul(dst, factors_and_srcs) };
            }
            return;
        }
        unsafe { mul_acc_input_batch_neon(dst, factors_and_srcs) };
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        // SAFETY: NEON was detected; every source has the destination's
        // length and is a shared borrow distinct from it.
        unsafe {
            mul_acc_input_batch_arm(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.factor, None, fs.src.as_ptr())),
                factors_and_srcs.len(),
                INPUT_BATCH_BLOCK_BYTES,
            )
        };
        return;
    }

    #[allow(unreachable_code)]
    for fs in factors_and_srcs {
        if fs.factor != 0 {
            mul_acc_region(fs.factor, fs.src, dst);
        }
    }
}

/// Whether the split byte-plane fast path is available: buffers can be
/// converted to a per-register lo/hi plane layout so the folded kernels run
/// without any per-iteration deinterleave/interleave shuffles.
///
/// This is the split *layout* gate. The GFNI folded kernel
/// ([`mul_acc_folded_group`]), the non-GFNI shuffle2x kernel
/// (`mul_acc_shuffle2x_group_avx2`) and the 128-bit SSSE3 shuffle kernel
/// (`mul_acc_shuffle_group_ssse3`) all consume the identical layout; which
/// kernel runs is chosen per group by [`folded_uses_gfni`] and
/// [`altmap_uses_avx2`].
///
/// The layout is defined by its *bytes*, not by the register width that
/// produces them: a 32-byte block is `[16 low bytes | 16 high bytes]` whether
/// it was written by one `vpshufb`+`vpermq` pair or by two `pshufb` plus two
/// `punpckq`. Widening this gate to SSSE3 therefore admits no-AVX x86 to the
/// existing folded controller without changing anything an AVX2+ host does.
pub fn altmap_supported() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        return is_x86_feature_detected!("avx2") || is_x86_feature_detected!("ssse3");
    }
    #[allow(unreachable_code)]
    false
}

/// Whether the split-layout helpers and kernels should take their 256-bit AVX2
/// form rather than the 128-bit SSSE3 form. Only meaningful when
/// [`altmap_supported`] is true.
///
/// `RARPAR_GF16_ALTMAP_SSE=1` forces the 128-bit form on an AVX2 host so the
/// SSSE3 tier can be exercised and A/B'd without no-AVX hardware. The variable
/// is read once and cached; it never *enables* a kernel whose features are
/// absent.
pub fn altmap_uses_avx2() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        static AVX2: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *AVX2.get_or_init(|| {
            if std::env::var_os("RARPAR_GF16_ALTMAP_SSE").is_some_and(|v| v == "1")
                && is_x86_feature_detected!("ssse3")
            {
                return false;
            }
            is_x86_feature_detected!("avx2")
        });
    }
    #[allow(unreachable_code)]
    false
}

/// Whether the folded path's non-GFNI arm runs the 512-bit shuffle2x kernel
/// under the current runtime configuration. Kernel ladders
/// use this to place the folded family the way the oracle places
/// `SHUFFLE_AVX512`: ahead of the AVX2-line XOR-JIT on wide silicon.
pub fn folded_wide_shuffle_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        return shuffle2x_avx512_enabled() && altmap_uses_avx2();
    }
    #[allow(unreachable_code)]
    false
}

pub fn folded_uses_gfni() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        return is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx2")
            && altmap_uses_avx2();
    }
    #[allow(unreachable_code)]
    false
}

/// Whether the fused two-group 512-bit folded kernel can run. Setting
/// `RARPAR_GF16_FOLDED_AVX512=0` pins the 256-bit kernel so wide hardware can
/// A/B the two widths without a rebuild.
#[cfg(target_arch = "x86_64")]
fn folded_avx512_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        if std::env::var_os("RARPAR_GF16_FOLDED_AVX512").is_some_and(|v| v == "0") {
            return false;
        }
        is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
    })
}

/// Whether the planar kernel prefetches each source four strips ahead of its
/// loads. Setting `RARPAR_GF16_VBMI_PF=0` pins the plain loop so a host can
/// A/B the hint without a rebuild.
#[cfg(target_arch = "x86_64")]
fn vbmi_prefetch_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| !std::env::var_os("RARPAR_GF16_VBMI_PF").is_some_and(|v| v == "0"))
}

/// Bytes ahead of its loads the planar kernel prefetches each source: four
/// 128-byte strips. One load instruction streaming eight sources defeats an
/// IP-stride prefetcher, and the kernel's loads outrun the L1 fill at 64 KiB
/// blocks on Sapphire Rapids. Measured at one worker, 1 GiB, 100 rows, encode
/// seconds against no hint: Sapphire Rapids 2.48 → 2.21 at 1 MiB blocks and
/// 2.62 → 2.25 at 64 KiB; Zen 4, whose hardware prefetcher keeps up, 2.09 →
/// 2.12 and 2.04 → 2.10. Two strips ahead measured the same on both; one
/// strip ahead took half of the Sapphire Rapids gain.
#[cfg(target_arch = "x86_64")]
const VBMI_PREFETCH_BYTES: usize = 512;

/// Whether the planar grouped-input GFNI kernel
/// ([`mul_acc_input_batch_gfni_avx512vbmi_prepared`]) can run: it needs
/// AVX512-VBMI's byte permute on top of GFNI+AVX512BW/VL. Setting
/// `RARPAR_GF16_GFNI_VBMI=0` pins the interleaved kernel so hardware with both
/// can A/B the two loop shapes without a rebuild.
#[cfg(target_arch = "x86_64")]
fn gfni_vbmi_batch_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        if std::env::var_os("RARPAR_GF16_GFNI_VBMI").is_some_and(|v| v == "0") {
            return false;
        }
        is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
            && is_x86_feature_detected!("avx512vbmi")
    })
}

/// Whether the 512-bit shuffle2x kernel can run. Setting
/// `RARPAR_GF16_SHUFFLE2X_AVX512=0` pins the 256-bit kernel so wide hardware
/// can A/B the two widths without a rebuild.
///
/// **Oracle alignment.** ParPar's `default_method` picks `GF16_SHUFFLE_AVX512`
/// on every AVX512BW/VL machine without GFNI (`gf16mul.cpp:1559-1564`) — the
/// tier c5-class Skylake/Cascade Lake silicon lands on. GFNI machines never
/// reach this gate: the create path routes them to the affine folded kernels
/// first, exactly as the oracle prefers affine over every shuffle.
#[cfg(target_arch = "x86_64")]
fn shuffle2x_avx512_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        if std::env::var_os("RARPAR_GF16_SHUFFLE2X_AVX512").is_some_and(|v| v == "0") {
            return false;
        }
        is_x86_feature_detected!("avx512f")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
    })
}

/// Whether the 512-bit shuffle2x path pairs adjacent groups into a single
/// twelve-source destination pass ([`mul_acc_shuffle2x_pair_avx512`]) rather
/// than one pass per six-source group. Setting `RARPAR_GF16_SHUFFLE2X_PAIR=0`
/// pins the single-group loop shape so hardware that runs this tier can A/B
/// the two shapes — same width, same arithmetic — without a rebuild.
#[cfg(target_arch = "x86_64")]
fn shuffle2x_pair_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED
        .get_or_init(|| !std::env::var_os("RARPAR_GF16_SHUFFLE2X_PAIR").is_some_and(|v| v == "0"))
}

// ---------------------------------------------------------------------------
// AVX512BMM (AMD bit-matrix multiply) — detection only, no kernel yet.
// ---------------------------------------------------------------------------

/// CPUID leaf carrying AMD's extended feature identifiers. AVX512BMM is
/// advertised in this leaf's `EAX`.
#[cfg(target_arch = "x86_64")]
const AVX512BMM_CPUID_LEAF: u32 = 0x8000_0021;

/// Bit position within [`AVX512BMM_CPUID_LEAF`]'s `EAX` that reports AVX512BMM.
#[cfg(target_arch = "x86_64")]
const AVX512BMM_CPUID_EAX_BIT: u32 = 23;

/// Master switch for the AVX512BMM tier, `false` until a kernel exists (see the
/// TODO on `mul_acc_region_avx512bmm`). Editing this constant is the *only* way
/// the tier can ever be selected: there is no environment pin and no build
/// flag, so no CPU — present or future — can reach the stub by advertising a
/// feature bit.
#[cfg(target_arch = "x86_64")]
const AVX512BMM_TIER_IMPLEMENTED: bool = false;

/// Whether this CPU advertises AVX512BMM: AMD's 16x16 GF(2) bit-matrix multiply
/// with OR/XOR accumulation (`VBMACOR16x16x16`, `VBMACXOR16x16x16`) plus
/// `VBITREV`, introduced with Zen 6.
///
/// Reported honestly whether or not a kernel exists. [`avx512bmm_enabled`] is
/// the separate gate deciding whether the tier may actually run, so this
/// function answering `true` means "hardware present, tier still unavailable".
///
/// `is_x86_feature_detected!` has no `avx512bmm` name (absent from `std_detect`,
/// which does not query this leaf at all), so the leaf is read directly. The
/// extended-leaf maximum from `0x80000000` is checked first because an
/// out-of-range CPUID leaf does not reliably return zero.
///
/// **The bit is `EAX[23]`, not `EBX[23]`.** The par2cmdline-turbo / ParPar
/// reference reads `EBX` of this leaf in `gf16mul.cpp`, but `EBX` there carries
/// microcode-patch and RAP size fields rather than feature bits, so their BMM
/// tier never engages on real silicon (and could mis-fire if that size field
/// ever sets bit 23). Do not "align" this with theirs.
pub fn avx512bmm_detected() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static DETECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *DETECTED.get_or_init(|| {
            // `__cpuid` is a safe intrinsic here: CPUID is baseline on x86_64,
            // so there is no target-feature precondition for a caller to
            // uphold and no unsafe block to justify.
            if crate::x86_arch::__cpuid(0x8000_0000).eax < AVX512BMM_CPUID_LEAF {
                return false;
            }
            crate::x86_arch::__cpuid(AVX512BMM_CPUID_LEAF).eax & (1u32 << AVX512BMM_CPUID_EAX_BIT)
                != 0
        });
    }
    #[allow(unreachable_code)]
    false
}

/// Whether the AVX512BMM tier may be selected by the kernel ladders.
///
/// Always `false` today: detection is real, the kernel is not. Kept as its own
/// predicate — rather than folding the constant into each ladder — so the one
/// place that decides selection is the one place a future implementer edits.
pub fn avx512bmm_enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        return AVX512BMM_TIER_IMPLEMENTED && avx512bmm_detected();
    }
    #[allow(unreachable_code)]
    false
}

// TODO: implement the AVX512BMM GF(2^16) multiply-accumulate kernel below.
//
// WHAT TO BUILD. Multiplication by a fixed factor in GF(2^16) is linear over
// GF(2), so it is a 16x16 binary matrix applied to each word — the same fact
// the GFNI tier exploits, except GFNI must decompose that matrix into four 8x8
// `gf2p8affineqb` transforms plus the XORs that merge them (see the module
// header and `precompute_affine_matrices`). `VBMACXOR16x16x16` is a native
// 16x16 GF(2) matrix multiply with XOR accumulation, so one instruction per
// tile should replace all four affine transforms *and* fold the
// XOR-accumulate into the destination. Build the per-factor matrix the way
// `affine_matrices_from_field` builds its four sub-matrices, undivided.
//
// WHY IT IS NOT BUILT. No AVX512BMM hardware is reachable. The extension ships
// first on Zen 6 (EPYC "Venice", launched 2026-07-23); as of 2026-08 the newest
// AMD instance family any major cloud rents is 5th-generation EPYC ("Turin",
// Zen 5), which has no BMM, and no Venice-based instance family has been
// announced. A kernel that cannot be executed even once would be guesswork.
//
// WHEN HARDWARE ARRIVES. (1) Implement the kernel. (2) Prove it bit-exact
// against `mul_acc_region_scalar` and the existing GFNI/AVX-512 tiers across
// the length ladder the other kernel tests use, straddling the full-width strip
// and the tail chain. (3) Benchmark it against the GFNI affine tier. Only then
// flip `AVX512BMM_TIER_IMPLEMENTED`, and extend the tier arm from
// `mul_acc_region` to the remaining ladders (`mul_acc_multi_region`,
// `mul_acc_input_batch`, `mul_acc_input_batch_prepared`, and a
// `PreparedX86Factor` flavor in `prepare_input_factor`). It should also become
// an `unsafe fn` carrying `#[target_feature(enable = "avx512bmm")]` like every
// other kernel here, once `std_detect`/`core_arch` carry that feature name.
#[cfg(target_arch = "x86_64")]
fn mul_acc_region_avx512bmm(_factor: u16, _src: &[u8], _dst: &mut [u8]) {
    unimplemented!("AVX512BMM GF(2^16) kernel is a stub; see avx512bmm_enabled")
}

/// Bytes per split-layout block: one 256-bit register holding 16 GF(2^16)
/// words as [16 low bytes | 16 high bytes].
pub const SPLIT_BLOCK_BYTES: usize = 32;

/// Sources per folded-kernel group. Each source needs two matrix registers
/// (see `mul_acc_folded_group`), so six sources keep all twelve matrices plus
/// both accumulators and the data register inside the 16-entry ymm file.
pub const FOLDED_GROUP: usize = 6;

/// Convert the 32-byte-aligned prefix of `buf` to split layout in place:
/// each 32-byte block holds the low bytes of its 16 GF(2^16) words in the
/// first 16 bytes and the high bytes in the second 16. The tail past the
/// aligned prefix keeps the normal interleaved layout.
pub fn altmap_encode(buf: &mut [u8]) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if altmap_supported() {
        if altmap_uses_avx2() {
            unsafe { split_encode_avx2(buf) };
        } else {
            unsafe { split_encode_ssse3(buf) };
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let _ = buf;
}

/// Inverse of [`altmap_encode`].
pub fn altmap_decode(buf: &mut [u8]) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if altmap_supported() {
        if altmap_uses_avx2() {
            unsafe { split_decode_avx2(buf) };
        } else {
            unsafe { split_decode_ssse3(buf) };
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let _ = buf;
}

/// Bytes of interleaved staging that one six-source group needs for a
/// destination of `dst_len` bytes. The kernels load at offsets up to this
/// length without bounds checks, so a product that does not fit `usize`
/// panics instead of wrapping to a length a short staging buffer satisfies.
fn folded_group_len(dst_len: usize) -> usize {
    dst_len
        .checked_mul(FOLDED_GROUP)
        .expect("folded group staging length overflows usize")
}

/// Encode `src` into split layout and scatter its blocks into `staging` as
/// lane `lane` of a `FOLDED_GROUP`-wide interleaved stream: block `k` of the
/// source lands at `staging[(k * FOLDED_GROUP + lane) * 32..]`. Interleaving
/// the group at block granularity means the multiply kernel walks one
/// sequential stream instead of `FOLDED_GROUP` parallel ones. The source tail
/// past the 32-byte prefix is not written; callers keep tails per source.
///
/// # Panics
///
/// Panics if `lane >= FOLDED_GROUP`, or if `staging` is shorter than the
/// whole 32-byte blocks of `src` times `FOLDED_GROUP`. Both are checked in
/// release builds before any unsafe work: the SIMD scatter writes at those
/// offsets without bounds checks. Panics on targets without the split kernels
/// (anything but x86-64 with SSSE3 or AVX2).
pub fn split_encode_scatter(src: &[u8], staging: &mut [u8], lane: usize) {
    assert!(
        lane < FOLDED_GROUP,
        "split_encode_scatter lane {lane} is not below FOLDED_GROUP ({FOLDED_GROUP})"
    );
    let vec_len = src.len() & !(SPLIT_BLOCK_BYTES - 1);
    let needed = vec_len
        .checked_mul(FOLDED_GROUP)
        .expect("split_encode_scatter staging length overflows usize");
    assert!(
        staging.len() >= needed,
        "split_encode_scatter staging holds {} bytes, needs {needed}",
        staging.len()
    );
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if altmap_supported() {
        if altmap_uses_avx2() {
            unsafe { split_encode_scatter_avx2(src, staging, lane, vec_len) };
        } else {
            unsafe { split_encode_scatter_ssse3(src, staging, lane, vec_len) };
        }
        return;
    }
    let _ = (src, staging, lane, vec_len);
    unreachable!("split staging requires x86_64 AVX2 support");
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn split_block_avx2(data: crate::x86_arch::__m256i) -> crate::x86_arch::__m256i {
    use crate::x86_arch::*;
    // Per 128-bit lane: even (low) bytes to the lower 8 bytes, odd (high)
    // bytes to the upper 8; then swap the middle 64-bit quarters so the
    // register reads [16 low bytes | 16 high bytes].
    let deint_128 = _mm_set_epi8(15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0);
    let deint = _mm256_broadcastsi128_si256(deint_128);
    let lanes = _mm256_shuffle_epi8(data, deint);
    _mm256_permute4x64_epi64::<0b1101_1000>(lanes)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn unsplit_block_avx2(data: crate::x86_arch::__m256i) -> crate::x86_arch::__m256i {
    use crate::x86_arch::*;
    // Inverse of `split_block_avx2`: un-swap the middle quarters, then
    // re-interleave low/high bytes within each lane.
    let int_128 = _mm_set_epi8(15, 7, 14, 6, 13, 5, 12, 4, 11, 3, 10, 2, 9, 1, 8, 0);
    let inter = _mm256_broadcastsi128_si256(int_128);
    let lanes = _mm256_permute4x64_epi64::<0b1101_1000>(data);
    _mm256_shuffle_epi8(lanes, inter)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn split_encode_avx2(buf: &mut [u8]) {
    use crate::x86_arch::*;
    unsafe {
        let vec_len = buf.len() & !(SPLIT_BLOCK_BYTES - 1);
        let mut offset = 0usize;
        while offset < vec_len {
            let data = _mm256_loadu_si256(buf.as_ptr().add(offset) as *const __m256i);
            let split = split_block_avx2(data);
            _mm256_storeu_si256(buf.as_mut_ptr().add(offset) as *mut __m256i, split);
            offset += SPLIT_BLOCK_BYTES;
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn split_decode_avx2(buf: &mut [u8]) {
    use crate::x86_arch::*;
    unsafe {
        let vec_len = buf.len() & !(SPLIT_BLOCK_BYTES - 1);
        let mut offset = 0usize;
        while offset < vec_len {
            let data = _mm256_loadu_si256(buf.as_ptr().add(offset) as *const __m256i);
            let joined = unsplit_block_avx2(data);
            _mm256_storeu_si256(buf.as_mut_ptr().add(offset) as *mut __m256i, joined);
            offset += SPLIT_BLOCK_BYTES;
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn split_encode_scatter_avx2(src: &[u8], staging: &mut [u8], lane: usize, vec_len: usize) {
    use crate::x86_arch::*;
    unsafe {
        let mut offset = 0usize;
        let mut out = lane * SPLIT_BLOCK_BYTES;
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        while offset < vec_len {
            let data = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
            let split = split_block_avx2(data);
            _mm256_storeu_si256(staging.as_mut_ptr().add(out) as *mut __m256i, split);
            offset += SPLIT_BLOCK_BYTES;
            out += stride;
        }
    }
}

// ---------------------------------------------------------------------------
// 128-bit (SSSE3) split-layout helpers.
//
// Faithful port of ParPar's `gf16_shuffle_prepare_block` / `finish_block`
// (par2cmdline-turbo `parpar/gf16/gf16_shuffle_x86_prepare.h:5-50`, instantiated
// at MWORD_SIZE=16 by `gf16_shuffle_ssse3.c`). The oracle's block is the same
// 32 bytes and the same two `pshufb` + two 64-bit unpacks; the one deliberate
// deviation is plane *order*: ParPar stores `[16 high | 16 low]`
// (`unpackhi_epi64` first), rarpar's layout is `[16 low | 16 high]`. Swapping
// which unpack is stored first costs nothing and keeps the bytes bit-identical
// to `split_block_avx2`, so one staging area feeds every altmap kernel.
// ---------------------------------------------------------------------------

/// Deinterleave one 128-bit vector into `[8 low bytes | 8 high bytes]` — the
/// oracle's `separate_low_high` (`gf16_shuffle_x86_common.h:69-81`) at
/// MWORD_SIZE=16, whose shuffle constant is the same byte order rarpar already
/// uses in `split_block_avx2` and `mul_acc_region_ssse3`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn separate_low_high_ssse3(data: crate::x86_arch::__m128i) -> crate::x86_arch::__m128i {
    use crate::x86_arch::*;
    let deint = _mm_set_epi8(15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0);
    _mm_shuffle_epi8(data, deint)
}

/// Split one 32-byte block (two 128-bit loads) into `[16 low | 16 high]`.
/// Byte-for-byte identical to `split_block_avx2` on the same input.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn split_block_ssse3(
    s0: crate::x86_arch::__m128i,
    s1: crate::x86_arch::__m128i,
) -> (crate::x86_arch::__m128i, crate::x86_arch::__m128i) {
    use crate::x86_arch::*;
    unsafe {
        let a = separate_low_high_ssse3(s0);
        let b = separate_low_high_ssse3(s1);
        // low plane = both vectors' low halves, high plane = both high halves.
        (_mm_unpacklo_epi64(a, b), _mm_unpackhi_epi64(a, b))
    }
}

/// Inverse of [`split_block_ssse3`] — the oracle's `gf16_shuffle_finish_block`
/// (`gf16_shuffle_x86_prepare.h:44-50`) with the plane roles swapped to match
/// rarpar's `[low | high]` order.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn unsplit_block_ssse3(
    lo: crate::x86_arch::__m128i,
    hi: crate::x86_arch::__m128i,
) -> (crate::x86_arch::__m128i, crate::x86_arch::__m128i) {
    use crate::x86_arch::*;
    (_mm_unpacklo_epi8(lo, hi), _mm_unpackhi_epi8(lo, hi))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn split_encode_ssse3(buf: &mut [u8]) {
    use crate::x86_arch::*;
    unsafe {
        let vec_len = buf.len() & !(SPLIT_BLOCK_BYTES - 1);
        let mut offset = 0usize;
        while offset < vec_len {
            let p = buf.as_ptr().add(offset);
            let s0 = _mm_loadu_si128(p as *const __m128i);
            let s1 = _mm_loadu_si128(p.add(16) as *const __m128i);
            let (lo, hi) = split_block_ssse3(s0, s1);
            let q = buf.as_mut_ptr().add(offset);
            _mm_storeu_si128(q as *mut __m128i, lo);
            _mm_storeu_si128(q.add(16) as *mut __m128i, hi);
            offset += SPLIT_BLOCK_BYTES;
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn split_decode_ssse3(buf: &mut [u8]) {
    use crate::x86_arch::*;
    unsafe {
        let vec_len = buf.len() & !(SPLIT_BLOCK_BYTES - 1);
        let mut offset = 0usize;
        while offset < vec_len {
            let p = buf.as_ptr().add(offset);
            let lo = _mm_loadu_si128(p as *const __m128i);
            let hi = _mm_loadu_si128(p.add(16) as *const __m128i);
            let (w0, w1) = unsplit_block_ssse3(lo, hi);
            let q = buf.as_mut_ptr().add(offset);
            _mm_storeu_si128(q as *mut __m128i, w0);
            _mm_storeu_si128(q.add(16) as *mut __m128i, w1);
            offset += SPLIT_BLOCK_BYTES;
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn split_encode_scatter_ssse3(src: &[u8], staging: &mut [u8], lane: usize, vec_len: usize) {
    use crate::x86_arch::*;
    unsafe {
        let mut offset = 0usize;
        let mut out = lane * SPLIT_BLOCK_BYTES;
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        while offset < vec_len {
            let p = src.as_ptr().add(offset);
            let s0 = _mm_loadu_si128(p as *const __m128i);
            let s1 = _mm_loadu_si128(p.add(16) as *const __m128i);
            let (lo, hi) = split_block_ssse3(s0, s1);
            let q = staging.as_mut_ptr().add(out);
            _mm_storeu_si128(q as *mut __m128i, lo);
            _mm_storeu_si128(q.add(16) as *mut __m128i, hi);
            offset += SPLIT_BLOCK_BYTES;
            out += stride;
        }
    }
}

/// Zero affine matrices: multiplying through them contributes nothing, which
/// lets partially filled groups run the uniform six-wide kernel.
pub const ZERO_AFFINE: AffineMulMatrices = AffineMulMatrices {
    m_ll: 0,
    m_lh: 0,
    m_hl: 0,
    m_hh: 0,
    factor: 0,
};

/// Precomputed 256-bit shuffle tables for the non-GFNI AVX2 "shuffle2x"
/// GF(2^16) multiply on the split byte-plane layout. Each table is a full
/// 32-byte `__m256i`: the low
/// 128-bit lane serves the low-byte plane, the high lane the high-byte plane,
/// so one `vpshufb` per table covers both planes at once.
///
/// The four tables are rearrangements of the eight [`MulTables`] nibble
/// byte-tables (`t[0..8]` = n0lo, n0hi, n1lo, n1hi, n2lo, n2hi, n3lo, n3hi):
/// `norm_lo=[n0lo|n2hi]`, `swap_lo=[n0hi|n2lo]`, `norm_hi=[n1lo|n3hi]`,
/// `swap_hi=[n1hi|n3lo]`. `norm` lookups land in the plane they belong to;
/// `swap` lookups land in the opposite plane and are folded in with one
/// `permute2x128` lane swap per destination block (see
/// `mul_acc_shuffle2x_group_avx2`). This mirrors the affine `norm=[ll|hh]`,
/// `swap=[hl|lh]` fold the GFNI kernel uses.
#[derive(Clone)]
pub struct Shuffle2xTables {
    pub norm_lo: [u8; 32],
    pub swap_lo: [u8; 32],
    pub norm_hi: [u8; 32],
    pub swap_hi: [u8; 32],
}

/// Zero shuffle2x tables: every lookup yields zero, so padding lanes of a
/// partially filled group contribute nothing (mirrors [`ZERO_AFFINE`]).
pub const ZERO_SHUFFLE2X: Shuffle2xTables = Shuffle2xTables {
    norm_lo: [0u8; 32],
    swap_lo: [0u8; 32],
    norm_hi: [0u8; 32],
    swap_hi: [0u8; 32],
};

/// Build the four shuffle2x tables for a GF(2^16) factor by rearranging the
/// eight nibble byte-tables from [`precompute_mul_tables`]. Byte-exact by
/// construction: the underlying products come from the shared scalar table
/// builder, so no new GF arithmetic is introduced.
pub fn precompute_shuffle2x_tables(factor: u16) -> Shuffle2xTables {
    let t = precompute_mul_tables(factor).tables;
    let cat = |lo: &[u8; 16], hi: &[u8; 16]| {
        let mut o = [0u8; 32];
        o[..16].copy_from_slice(lo);
        o[16..].copy_from_slice(hi);
        o
    };
    Shuffle2xTables {
        norm_lo: cat(&t[0], &t[5]),
        swap_lo: cat(&t[1], &t[4]),
        norm_hi: cat(&t[2], &t[7]),
        swap_hi: cat(&t[3], &t[6]),
    }
}

/// Multiply every six-source group of a batch into one split-layout
/// destination tile with a single call. `stagings[g]` is group `g`'s
/// interleaved stream sliced to this tile (each `dst.len() * FOLDED_GROUP`
/// bytes) and `matrices[g]` its six folded coefficient sets. One call per
/// (tile, output) amortizes call overhead across the whole batch, and a
/// small destination tile keeps the per-group dst reload in L1.
///
/// With 512-bit GFNI available, adjacent groups run fused two at a time: the
/// doubled register file holds both groups' folded matrices, so each
/// destination block is read and written once per twelve sources instead of
/// once per six. An odd trailing group falls back to the 256-bit kernel.
pub fn mul_acc_folded_batch(
    dst: &mut [u8],
    stagings: &[&[u8]],
    matrices: &[[&AffineMulMatrices; FOLDED_GROUP]],
) {
    assert_eq!(stagings.len(), matrices.len(), "one matrix set per group");
    #[cfg(target_arch = "x86_64")]
    if folded_avx512_enabled() {
        let len = dst.len();
        assert!(
            len.is_multiple_of(SPLIT_BLOCK_BYTES),
            "split dst length must be a multiple of {SPLIT_BLOCK_BYTES}"
        );
        let group_len = folded_group_len(len);
        for staging in stagings {
            assert!(
                staging.len() >= group_len,
                "staging must cover the full group"
            );
        }
        let mut g = 0usize;
        while g + 1 < stagings.len() {
            unsafe {
                mul_acc_folded_pair_gfni_avx512(
                    dst,
                    stagings[g],
                    stagings[g + 1],
                    &matrices[g],
                    &matrices[g + 1],
                )
            };
            g += 2;
        }
        if g < stagings.len() {
            mul_acc_folded_group(dst, stagings[g], &matrices[g]);
        }
        return;
    }
    for (staging, group_matrices) in stagings.iter().zip(matrices.iter()) {
        mul_acc_folded_group(dst, staging, group_matrices);
    }
}

/// Multiply every six-source group of a batch into one split-layout
/// destination tile with the non-GFNI AVX2 shuffle2x kernel. The counterpart
/// of [`mul_acc_folded_batch`] for boxes with AVX2 but no GFNI; one call per
/// (tile, output) amortizes call overhead across the batch. `tables[g]` are
/// group `g`'s six coefficient table sets (padding lanes = [`ZERO_SHUFFLE2X`]).
pub fn mul_acc_shuffle2x_batch(
    dst: &mut [u8],
    stagings: &[&[u8]],
    tables: &[[&Shuffle2xTables; FOLDED_GROUP]],
) {
    assert_eq!(stagings.len(), tables.len(), "one table set per group");
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let len = dst.len();
        assert!(
            len.is_multiple_of(SPLIT_BLOCK_BYTES),
            "split dst length must be a multiple of {SPLIT_BLOCK_BYTES}"
        );
        let group_len = folded_group_len(len);
        for staging in stagings {
            assert!(
                staging.len() >= group_len,
                "staging must cover the full group"
            );
        }
        debug_assert!(altmap_supported());
        if altmap_uses_avx2() {
            #[cfg(target_arch = "x86_64")]
            if shuffle2x_avx512_enabled() {
                // Adjacent groups run fused twelve sources at a time: lane
                // pairing frees enough table registers to hold both groups, so
                // each destination block is read and written once per twelve
                // sources instead of once per six. An odd trailing group falls
                // back to the single-group kernel.
                let mut group = 0usize;
                if shuffle2x_pair_enabled() {
                    while group + 1 < stagings.len() {
                        unsafe {
                            mul_acc_shuffle2x_pair_avx512(
                                dst,
                                stagings[group],
                                stagings[group + 1],
                                &tables[group],
                                &tables[group + 1],
                            )
                        };
                        group += 2;
                    }
                }
                for (staging, group_tables) in stagings[group..].iter().zip(tables[group..].iter())
                {
                    unsafe { mul_acc_shuffle2x_group_avx512(dst, staging, group_tables) };
                }
                return;
            }
            for (staging, group_tables) in stagings.iter().zip(tables.iter()) {
                unsafe { mul_acc_shuffle2x_group_avx2(dst, staging, group_tables) };
            }
        } else {
            for (staging, group_tables) in stagings.iter().zip(tables.iter()) {
                unsafe { mul_acc_shuffle_group_ssse3(dst, staging, group_tables) };
            }
        }
        return;
    }
    #[allow(unreachable_code)]
    {
        let _ = (dst, stagings, tables);
        unreachable!("shuffle2x batch requires x86_64 AVX2 support");
    }
}

/// Multiply one interleaved six-source group into a split-layout destination.
///
/// `dst` is a split-layout region (length a multiple of 32); `staging` holds
/// the group's blocks interleaved at 32-byte granularity (block `k` of lane
/// `l` at offset `(k * FOLDED_GROUP + l) * 32`) and must span
/// `dst.len() * FOLDED_GROUP` bytes.
///
/// Each source's four 8×8 GF(2) matrices are folded into two lane-paired
/// registers — norm = [ll | hh], swap = [hl | lh] — so one affine per pair
/// produces both plane contributions and the twelve matrix registers for the
/// whole group stay resident while the loop streams the staging area. The
/// cross-plane terms accumulate separately and fold in with a single lane
/// swap per block.
///
/// The full-register split layout uses all-low and all-high halves with a
/// `permute2x128` fold, allowing one staging layout to serve both GFNI and
/// non-GFNI kernels.
pub fn mul_acc_folded_group(
    dst: &mut [u8],
    staging: &[u8],
    matrices: &[&AffineMulMatrices; FOLDED_GROUP],
) {
    let len = dst.len();
    assert!(
        len.is_multiple_of(SPLIT_BLOCK_BYTES),
        "split dst length must be a multiple of {SPLIT_BLOCK_BYTES}"
    );
    assert!(
        staging.len() >= folded_group_len(len),
        "staging must cover the full group"
    );

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        debug_assert!(folded_uses_gfni());
        unsafe { mul_acc_folded_group_gfni_avx2(dst, staging, matrices) };
        return;
    }

    #[allow(unreachable_code)]
    {
        let _ = matrices;
        unreachable!("folded group kernel requires x86_64 GFNI support");
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_acc_folded_group_gfni_avx2(
    dst: &mut [u8],
    staging: &[u8],
    matrices: &[&AffineMulMatrices; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    unsafe {
        // norm = [ll | hh], swap = [hl | lh]: affine(data, norm) yields the
        // plane-aligned products in place, affine(data, swap) yields the
        // cross-plane products, folded in with one lane swap per block.
        macro_rules! fold {
            ($m:expr) => {
                (
                    _mm256_set_epi64x(
                        $m.m_hh as i64,
                        $m.m_hh as i64,
                        $m.m_ll as i64,
                        $m.m_ll as i64,
                    ),
                    _mm256_set_epi64x(
                        $m.m_lh as i64,
                        $m.m_lh as i64,
                        $m.m_hl as i64,
                        $m.m_hl as i64,
                    ),
                )
            };
        }
        let (n0, s0) = fold!(matrices[0]);
        let (n1, s1) = fold!(matrices[1]);
        let (n2, s2) = fold!(matrices[2]);
        let (n3, s3) = fold!(matrices[3]);
        let (n4, s4) = fold!(matrices[4]);
        let (n5, s5) = fold!(matrices[5]);

        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        let mut offset = 0usize;
        let mut src = 0usize;
        while offset < len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 128) as *const i8);

            let mut acc1 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let mut acc2 = _mm256_setzero_si256();

            macro_rules! lane {
                ($idx:literal, $n:expr, $s:expr) => {
                    let data = _mm256_loadu_si256(
                        staging.as_ptr().add(src + $idx * SPLIT_BLOCK_BYTES) as *const __m256i,
                    );
                    acc1 = _mm256_xor_si256(acc1, _mm256_gf2p8affine_epi64_epi8::<0>(data, $n));
                    acc2 = _mm256_xor_si256(acc2, _mm256_gf2p8affine_epi64_epi8::<0>(data, $s));
                };
            }
            lane!(0, n0, s0);
            lane!(1, n1, s1);
            lane!(2, n2, s2);
            lane!(3, n3, s3);
            lane!(4, n4, s4);
            lane!(5, n5, s5);

            let crossed = _mm256_permute2x128_si256::<0x01>(acc2, acc2);
            acc1 = _mm256_xor_si256(acc1, crossed);
            _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, acc1);

            offset += SPLIT_BLOCK_BYTES;
            src += stride;
        }
    }
}

/// Multiply one interleaved six-source group into a split-layout destination
/// with the non-GFNI AVX2 shuffle kernel, consuming the same split staging as
/// [`mul_acc_folded_group_gfni_avx2`].
///
/// Because the sources are already in split byte-plane layout, the hot loop
/// carries no per-block deinterleave. Each source costs four `vpshufb` — norm
/// and swap for the low nibble, norm and swap for the high nibble — half the
/// eight lookups the interleaved `mul_acc_input_batch_avx2_prepared` path
/// spends. `result` accumulates the plane-aligned (norm) products, `swapped`
/// the cross-plane (swap) products; one `permute2x128` lane swap per
/// destination block folds `swapped` into `result` for the whole group,
/// exactly as the GFNI kernel folds its `acc2`.
///
/// `tables[l]` are lane `l`'s shuffle2x tables (see [`Shuffle2xTables`]);
/// padding lanes use [`ZERO_SHUFFLE2X`].
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn mul_acc_shuffle2x_group_avx2(
    dst: &mut [u8],
    staging: &[u8],
    tables: &[&Shuffle2xTables; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    unsafe {
        let mask = _mm256_set1_epi8(0x0f);
        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        let mut offset = 0usize;
        let mut src = 0usize;
        while offset < len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 128) as *const i8);

            let mut result = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let mut swapped = _mm256_setzero_si256();

            // norm lookups land in the same plane; swap lookups land in the
            // opposite plane and are folded by the single lane swap below.
            macro_rules! lane {
                ($idx:literal, $t:expr) => {
                    let data = _mm256_loadu_si256(
                        staging.as_ptr().add(src + $idx * SPLIT_BLOCK_BYTES) as *const __m256i,
                    );
                    let lo = _mm256_and_si256(data, mask);
                    let hi = _mm256_and_si256(_mm256_srli_epi16(data, 4), mask);
                    let nl = _mm256_loadu_si256($t.norm_lo.as_ptr() as *const __m256i);
                    let sl = _mm256_loadu_si256($t.swap_lo.as_ptr() as *const __m256i);
                    let nh = _mm256_loadu_si256($t.norm_hi.as_ptr() as *const __m256i);
                    let sh = _mm256_loadu_si256($t.swap_hi.as_ptr() as *const __m256i);
                    result = _mm256_xor_si256(result, _mm256_shuffle_epi8(nl, lo));
                    swapped = _mm256_xor_si256(swapped, _mm256_shuffle_epi8(sl, lo));
                    result = _mm256_xor_si256(result, _mm256_shuffle_epi8(nh, hi));
                    swapped = _mm256_xor_si256(swapped, _mm256_shuffle_epi8(sh, hi));
                };
            }
            lane!(0, tables[0]);
            lane!(1, tables[1]);
            lane!(2, tables[2]);
            lane!(3, tables[3]);
            lane!(4, tables[4]);
            lane!(5, tables[5]);

            let crossed = _mm256_permute2x128_si256::<0x01>(swapped, swapped);
            result = _mm256_xor_si256(result, crossed);
            _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, result);

            offset += SPLIT_BLOCK_BYTES;
            src += stride;
        }
    }
}

/// Multiply one interleaved six-source group into a split-layout destination
/// with the 512-bit shuffle2x kernel — two destination blocks per iteration.
///
/// **Oracle port.** ParPar's `default_method` selects `GF16_SHUFFLE_AVX512`
/// for every AVX512BW/VL machine without GFNI (`gf16mul.cpp:1559-1564`); this
/// is that tier expressed over rarpar's split layout. A zmm destination load
/// covers two consecutive 32-byte split blocks, so its four 128-bit lanes are
/// `[lo_a | hi_a | lo_b | hi_b]`. Each [`Shuffle2xTables`] field is already
/// the `[low-plane table | high-plane table]` pair the ymm kernel uses;
/// duplicating it into both zmm halves makes every lane meet the table its
/// plane needs, so the arithmetic per block is instruction-identical to
/// [`mul_acc_shuffle2x_group_avx2`] at half the shuffle/XOR count per byte
/// and half the destination traffic. The cross-plane fold widens the same
/// way: `permute2x128` becomes a `shuffle_i32x4` swapping lanes pairwise
/// (`[1,0,3,2]`, imm `0xB1`).
///
/// The staging interleave places lane `l`'s blocks 192 bytes apart, so the
/// two blocks feeding one zmm are loaded as two ymm halves and joined with
/// one insert — the only instruction the widening adds per source. All 24
/// table registers for the group stay resident (6 sources x 4 tables), which
/// is exactly why this kernel is single-group where the GFNI pair kernel is
/// two-group: affine needs 2 matrix registers per source, shuffle needs 4.
/// An odd trailing 32-byte block runs one ymm iteration.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
unsafe fn mul_acc_shuffle2x_group_avx512(
    dst: &mut [u8],
    staging: &[u8],
    tables: &[&Shuffle2xTables; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    unsafe {
        // Duplicate a 32-byte [low | high] table pair into both zmm halves.
        let widen = |field: &[u8; 32]| {
            let half = _mm256_loadu_si256(field.as_ptr() as *const __m256i);
            _mm512_inserti64x4::<1>(_mm512_castsi256_si512(half), half)
        };
        let mut table_regs = [[_mm512_setzero_si512(); 4]; FOLDED_GROUP];
        for (regs, lane_tables) in table_regs.iter_mut().zip(tables.iter()) {
            *regs = [
                widen(&lane_tables.norm_lo),
                widen(&lane_tables.swap_lo),
                widen(&lane_tables.norm_hi),
                widen(&lane_tables.swap_hi),
            ];
        }

        let mask = _mm512_set1_epi8(0x0f);
        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        let wide_len = len & !(2 * SPLIT_BLOCK_BYTES - 1);
        let mut offset = 0usize;
        let mut src = 0usize;
        while offset < wide_len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 256) as *const i8);

            let mut result = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
            let mut swapped = _mm512_setzero_si512();

            macro_rules! lane {
                ($idx:literal) => {
                    let low_block = _mm256_loadu_si256(
                        staging.as_ptr().add(src + $idx * SPLIT_BLOCK_BYTES) as *const __m256i,
                    );
                    let high_block = _mm256_loadu_si256(
                        staging
                            .as_ptr()
                            .add(src + stride + $idx * SPLIT_BLOCK_BYTES) as *const __m256i,
                    );
                    let data =
                        _mm512_inserti64x4::<1>(_mm512_castsi256_si512(low_block), high_block);
                    let lo = _mm512_and_si512(data, mask);
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(data), mask);
                    let [nl, sl, nh, sh] = table_regs[$idx];
                    result = _mm512_xor_si512(result, _mm512_shuffle_epi8(nl, lo));
                    swapped = _mm512_xor_si512(swapped, _mm512_shuffle_epi8(sl, lo));
                    result = _mm512_xor_si512(result, _mm512_shuffle_epi8(nh, hi));
                    swapped = _mm512_xor_si512(swapped, _mm512_shuffle_epi8(sh, hi));
                };
            }
            lane!(0);
            lane!(1);
            lane!(2);
            lane!(3);
            lane!(4);
            lane!(5);

            // Pairwise 128-bit lane swap: [1, 0, 3, 2].
            let crossed = _mm512_shuffle_i32x4::<0xB1>(swapped, swapped);
            result = _mm512_xor_si512(result, crossed);
            _mm512_storeu_si512(dst.as_mut_ptr().add(offset) as *mut __m512i, result);

            offset += 2 * SPLIT_BLOCK_BYTES;
            src += 2 * stride;
        }
        if offset < len {
            mul_acc_shuffle2x_group_avx2(&mut dst[offset..], &staging[src..], tables);
        }
    }
}

/// Multiply two interleaved six-source groups into a split-layout destination
/// with one pass over `dst` — twelve sources per destination load/store.
///
/// **Oracle alignment.** ParPar's multi-region controller applies several
/// source regions per destination pass (`gf16_muladd_multi.h`), sized by each
/// method's `idealInputMultiple`: 3 for `SHUFFLE_AVX512`, 6 for
/// `SHUFFLE2X_AVX512`. This is that shape for rarpar's split layout, at twelve
/// regions — the whole `DEFAULT_INPUT_GROUPING` row lands in a single
/// destination read-modify-write instead of one per six-source group.
///
/// **Lane pairing is what pays for it.** `vpshufb` looks up inside each
/// 128-bit lane independently, so a zmm table register does not have to hold
/// one source's table twice (what [`mul_acc_shuffle2x_group_avx512`] does with
/// its `widen`): it can hold *two* sources' tables, `[x's 32 bytes | y's 32
/// bytes]`. The staging interleave already places lane `l`'s block at
/// `(block * FOLDED_GROUP + l) * 32`, so a single 64-byte load at an even lane
/// is exactly `[lane 2i's block | lane 2i+1's block]` of the same destination
/// block, in the lane order those joined tables expect. Two consequences, both
/// of them the point of this kernel:
///
/// - four table registers now cover a source *pair*, so twelve sources fit in
///   the same 24 zmm the single-group kernel spends on six, and one
///   destination read-modify-write serves twelve sources instead of six;
/// - the per-source `vinserti64x4` that kernel needs to build a zmm from two
///   32-byte blocks disappears. On Skylake-SP that insert issues on port 5,
///   the same port every `vpshufb` needs, and it was 19% of the single-group
///   loop's port-5 traffic.
///
/// Measured on the emitted assembly, per twelve source-block-into-destination-
/// block operations — the same unit of work for both kernels, and neither
/// spills: 62 vector ALU ops of which 31 are port-5-only for the single-group
/// kernel, 58 of which 26 for this one. The XOR reduction is *not* where the
/// difference comes from: LLVM already contracts the single-group kernel's XOR
/// chains into `vpternlog`, so both loops issue eleven of them. Writing the
/// ternary logic explicitly here only makes the reference's reduction
/// (`gf16_shuffle2x_avx512_round`, imm 0x96) legible in the source.
///
/// The reduction mirrors [`mul_acc_folded_pair_gfni_avx512`]: `vpermq 0x4e`
/// swaps the two 128-bit halves inside each 256-bit lane (the ymm kernel's
/// `permute2x128<0x01>` plane swap applied to both sources at once), then the
/// two halves — which accumulate into the *same* 32-byte destination block —
/// fold together with the prior destination bytes in one ternary-logic op.
/// Every XOR term per output byte is unchanged; only their association order
/// differs, so the bytes are identical to the 256-bit kernel's.
///
/// `dst.len()` must be a multiple of [`SPLIT_BLOCK_BYTES`] and each staging
/// must span `dst.len() * FOLDED_GROUP` bytes; both hold for every caller
/// through [`mul_acc_shuffle2x_batch`]. There is no tail: the kernel steps one
/// 32-byte destination block per iteration.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
unsafe fn mul_acc_shuffle2x_pair_avx512(
    dst: &mut [u8],
    staging_a: &[u8],
    staging_b: &[u8],
    tables_a: &[&Shuffle2xTables; FOLDED_GROUP],
    tables_b: &[&Shuffle2xTables; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    debug_assert!(dst.len().is_multiple_of(SPLIT_BLOCK_BYTES));
    debug_assert!(staging_a.len() >= dst.len() * FOLDED_GROUP);
    debug_assert!(staging_b.len() >= dst.len() * FOLDED_GROUP);

    unsafe {
        // Join two sources' 32-byte `[low-plane | high-plane]` tables into one
        // zmm: lanes 0-1 serve source `x`, lanes 2-3 source `y`.
        let join = |x: &[u8; 32], y: &[u8; 32]| {
            _mm512_inserti64x4::<1>(
                _mm512_castsi256_si512(_mm256_loadu_si256(x.as_ptr() as *const __m256i)),
                _mm256_loadu_si256(y.as_ptr() as *const __m256i),
            )
        };
        // Six source pairs: three from each group, in the order the loads walk
        // them. 6 x 4 = 24 table registers, the whole twelve-source row.
        const PAIRS: usize = FOLDED_GROUP / 2;
        let mut table_regs = [[_mm512_setzero_si512(); 4]; 2 * PAIRS];
        for (pair, regs) in table_regs.iter_mut().enumerate() {
            let tables = if pair < PAIRS { tables_a } else { tables_b };
            let lane = (pair % PAIRS) * 2;
            let (x, y) = (tables[lane], tables[lane + 1]);
            *regs = [
                join(&x.norm_lo, &y.norm_lo),
                join(&x.swap_lo, &y.swap_lo),
                join(&x.norm_hi, &y.norm_hi),
                join(&x.swap_hi, &y.swap_hi),
            ];
        }

        let mask = _mm512_set1_epi8(0x0f);
        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        let mut offset = 0usize;
        let mut src = 0usize;
        while offset < len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 128) as *const i8);

            // One 64-byte load covers source pair `$pair` of `$staging` for
            // this destination block; the two nibble indices feed all four of
            // that pair's tables.
            macro_rules! nibbles {
                ($staging:expr, $pair:literal) => {{
                    let data = _mm512_loadu_si512(
                        $staging.as_ptr().add(src + $pair * 2 * SPLIT_BLOCK_BYTES)
                            as *const __m512i,
                    );
                    (
                        _mm512_and_si512(data, mask),
                        _mm512_and_si512(_mm512_srli_epi16::<4>(data), mask),
                    )
                }};
            }

            // First pair seeds both accumulators, so neither needs a zeroing
            // XOR nor a dependency on the previous iteration.
            let (lo, hi) = nibbles!(staging_a, 0);
            let [nl, sl, nh, sh] = table_regs[0];
            let mut result =
                _mm512_xor_si512(_mm512_shuffle_epi8(nl, lo), _mm512_shuffle_epi8(nh, hi));
            let mut swapped =
                _mm512_xor_si512(_mm512_shuffle_epi8(sl, lo), _mm512_shuffle_epi8(sh, hi));

            // `acc = acc ^ p ^ q` in one ternary-logic op per nibble pair —
            // the reference's `_mm512_ternarylogic_epi32(..., 0x96)` reduction.
            macro_rules! pair {
                ($staging:expr, $pair:literal, $regs:literal) => {
                    let (lo, hi) = nibbles!($staging, $pair);
                    let [nl, sl, nh, sh] = table_regs[$regs];
                    result = _mm512_ternarylogic_epi64::<0x96>(
                        result,
                        _mm512_shuffle_epi8(nl, lo),
                        _mm512_shuffle_epi8(nh, hi),
                    );
                    swapped = _mm512_ternarylogic_epi64::<0x96>(
                        swapped,
                        _mm512_shuffle_epi8(sl, lo),
                        _mm512_shuffle_epi8(sh, hi),
                    );
                };
            }
            pair!(staging_a, 1, 1);
            pair!(staging_a, 2, 2);
            pair!(staging_b, 0, 3);
            pair!(staging_b, 1, 4);
            pair!(staging_b, 2, 5);

            let crossed = _mm512_permutex_epi64::<0x4e>(swapped);
            result = _mm512_xor_si512(result, crossed);
            let prior = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let mixed = _mm256_ternarylogic_epi64::<0x96>(
                prior,
                _mm512_castsi512_si256(result),
                _mm512_extracti64x4_epi64::<1>(result),
            );
            _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, mixed);

            offset += SPLIT_BLOCK_BYTES;
            src += stride;
        }
    }
}

/// The eight 128-bit nibble tables a single source needs, recovered from its
/// [`Shuffle2xTables`].
///
/// `precompute_shuffle2x_tables` stores the eight byte-tables of
/// [`precompute_mul_tables`] pairwise inside four 32-byte fields — `norm_lo =
/// [t0|t5]`, `swap_lo = [t1|t4]`, `norm_hi = [t2|t7]`, `swap_hi = [t3|t6]` —
/// so every table the 128-bit kernel wants is already present and merely needs
/// addressing by half. Reading them back costs no new GF arithmetic and lets
/// the SSSE3 tier reuse the controller's existing table cache untouched.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
struct ShuffleTables128 {
    /// `[n0lo, n0hi, n1lo, n1hi, n2lo, n2hi, n3lo, n3hi]` — the `t[0..8]`
    /// order of [`MulTables`].
    t: [crate::x86_arch::__m128i; 8],
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn load_shuffle_tables_128(tables: &Shuffle2xTables) -> ShuffleTables128 {
    use crate::x86_arch::*;
    unsafe {
        let half = |src: &[u8; 32], upper: bool| {
            _mm_loadu_si128(src.as_ptr().add(if upper { 16 } else { 0 }) as *const __m128i)
        };
        ShuffleTables128 {
            t: [
                half(&tables.norm_lo, false), // t0 = n0lo
                half(&tables.swap_lo, false), // t1 = n0hi
                half(&tables.norm_hi, false), // t2 = n1lo
                half(&tables.swap_hi, false), // t3 = n1hi
                half(&tables.swap_lo, true),  // t4 = n2lo
                half(&tables.norm_lo, true),  // t5 = n2hi
                half(&tables.swap_hi, true),  // t6 = n3lo
                half(&tables.norm_hi, true),  // t7 = n3hi
            ],
        }
    }
}

/// Multiply one interleaved six-source group into a split-layout destination
/// with the 128-bit SSSE3 shuffle kernel.
///
/// **Oracle port.** This is ParPar's `gf16_shuffle_muladd_ssse3` —
/// `parpar/gf16/gf16_shuffle_x86.h:236-252` (the `muladd` driver) around
/// `gf16_shuffle_muladd_round` at `:149-186`, instantiated at MWORD_SIZE=16 by
/// `parpar/gf16/gf16_shuffle_ssse3.c`. par2cmdline-turbo selects exactly this
/// kernel for the matrix-inversion `Galois16Mul` on an SSSE3-without-AVX CPU
/// (`gf16mul.cpp:1584-1585`, reached because `forInvert` skips the XOR-JIT arm
/// at `:1575-1581`).
///
/// The inner round is instruction-for-instruction the oracle's, at the same
/// 32 bytes per iteration with the same eight `pshufb`, the same eight `pxor`,
/// the same `and`/`srli`+`and` nibble extraction, and the same placement of
/// the destination XOR *between* the second and third table lookups so the two
/// accumulator chains stay independent. Two deliberate deviations, both
/// forced by the surrounding crate and neither changing the instruction mix:
///
/// 1. **Plane order.** ParPar's block is `[high | low]`, so its `ta` is the
///    high plane; rarpar's is `[low | high]`. The two source loads and the two
///    destination stores swap roles accordingly — `tpl`/`tph` are still built
///    by the identical lookups, they just live at the other offset.
/// 2. **Loop nest — block-major, not source-major.** ParPar drives one source
///    across the whole region per call, because SSE's sixteen registers cannot
///    hold a second source's eight tables; that is also why `gf16mul.cpp` sets
///    no `_mul_add_multi_packed` for this method, unlike its AVX-512 sibling.
///    That shape is tied to ParPar's *contiguous* per-source regions. rarpar
///    stages six lanes interleaved at 32-byte granularity, and a source-major
///    walk over that layout strides 192 bytes to consume 32 — half of every
///    64-byte line fetched is discarded, and the destination is re-streamed
///    once per lane. Measured on real SSSE3 silicon, the source-major port
///    lost to the interleaved-layout kernel it replaces at 1 MiB
///    (0.72x); block-major restores sequential staging reads and touches each
///    destination block once per six sources.
///
///    The arithmetic is untouched by this: per 32-byte block per source it is
///    still the oracle's eight `pshufb`, eight `pxor` and the same
///    `and`/`srli`+`and` nibble extraction. Only the order in which blocks and
///    sources are visited differs, and the tables — 768 bytes for the whole
///    group — stay L1-resident across the sweep instead of register-resident
///    for one lane.
///
/// The oracle's half-rate `prefetch` variant is not ported; the destination
/// prefetch here matches `mul_acc_shuffle2x_group_avx2`, whose access pattern
/// this kernel now shares. Zero-factor padding lanes carry
/// [`ZERO_SHUFFLE2X`], whose all-zero tables contribute nothing.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn mul_acc_shuffle_group_ssse3(
    dst: &mut [u8],
    staging: &[u8],
    tables: &[&Shuffle2xTables; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    unsafe {
        let mask = _mm_set1_epi8(0x0f);
        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;
        let t: [ShuffleTables128; FOLDED_GROUP] = [
            load_shuffle_tables_128(tables[0]),
            load_shuffle_tables_128(tables[1]),
            load_shuffle_tables_128(tables[2]),
            load_shuffle_tables_128(tables[3]),
            load_shuffle_tables_128(tables[4]),
            load_shuffle_tables_128(tables[5]),
        ];

        let mut offset = 0usize;
        let mut src = 0usize;
        while offset < len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 128) as *const i8);
            let dp = dst.as_mut_ptr().add(offset);
            let mut acc_lo = _mm_loadu_si128(dp as *const __m128i);
            let mut acc_hi = _mm_loadu_si128(dp.add(16) as *const __m128i);

            macro_rules! lane {
                ($idx:literal) => {
                    let sp = staging.as_ptr().add(src + $idx * SPLIT_BLOCK_BYTES);
                    // rarpar layout: low plane first, high plane second.
                    // ParPar reads `ta` (high) then `tb` (low); the roles are
                    // swapped here and nowhere else.
                    let lo = _mm_loadu_si128(sp as *const __m128i);
                    let hi = _mm_loadu_si128(sp.add(16) as *const __m128i);
                    let tb = &t[$idx].t;

                    // Nibble 0 (bits 0-3 of the low byte).
                    let mut ti = _mm_and_si128(mask, lo);
                    acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(tb[0], ti));
                    acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(tb[1], ti));

                    // Nibble 1 (bits 4-7 of the low byte).
                    ti = _mm_and_si128(_mm_srli_epi16(lo, 4), mask);
                    acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(tb[2], ti));
                    acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(tb[3], ti));

                    // Nibble 2 (bits 0-3 of the high byte).
                    ti = _mm_and_si128(mask, hi);
                    acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(tb[4], ti));
                    acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(tb[5], ti));

                    // Nibble 3 (bits 4-7 of the high byte).
                    ti = _mm_and_si128(_mm_srli_epi16(hi, 4), mask);
                    acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(tb[6], ti));
                    acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(tb[7], ti));
                };
            }
            lane!(0);
            lane!(1);
            lane!(2);
            lane!(3);
            lane!(4);
            lane!(5);

            _mm_storeu_si128(dp as *mut __m128i, acc_lo);
            _mm_storeu_si128(dp.add(16) as *mut __m128i, acc_hi);

            offset += SPLIT_BLOCK_BYTES;
            src += stride;
        }
    }
}

/// Multiply two interleaved six-source groups into a split-layout destination
/// with one pass over `dst`.
///
/// One 512-bit load spans two adjacent 32-byte split blocks of a group's
/// interleaved stream — two sources at the same block index — so each group
/// needs three data loads per destination block. Matrices fold per 128-bit
/// lane across the source pair: norm = [ll_x | hh_x | ll_y | hh_y], swap =
/// [hl_x | lh_x | hl_y | lh_y]. Twelve matrix registers cover both groups,
/// ternary-logic ops fuse the XOR reduction, and the narrowing fold is
/// amortized over a *pair* of destination blocks: two `vshufi64x2` regroup the
/// four accumulator halves into full-width low/high registers, so one 64-byte
/// read-modify-write lands both blocks instead of two 32-byte ones.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl")]
unsafe fn mul_acc_folded_pair_gfni_avx512(
    dst: &mut [u8],
    staging_a: &[u8],
    staging_b: &[u8],
    matrices_a: &[&AffineMulMatrices; FOLDED_GROUP],
    matrices_b: &[&AffineMulMatrices; FOLDED_GROUP],
) {
    use crate::x86_arch::*;

    unsafe {
        // Fold two sources' matrices into one register pair: lanes 0-1 serve
        // source `x`, lanes 2-3 source `y`, matching the [lo_x hi_x lo_y hi_y]
        // lane order of a 64-byte load from the interleaved stream.
        macro_rules! fold2 {
            ($mx:expr, $my:expr) => {
                (
                    _mm512_set_epi64(
                        $my.m_hh as i64,
                        $my.m_hh as i64,
                        $my.m_ll as i64,
                        $my.m_ll as i64,
                        $mx.m_hh as i64,
                        $mx.m_hh as i64,
                        $mx.m_ll as i64,
                        $mx.m_ll as i64,
                    ),
                    _mm512_set_epi64(
                        $my.m_lh as i64,
                        $my.m_lh as i64,
                        $my.m_hl as i64,
                        $my.m_hl as i64,
                        $mx.m_lh as i64,
                        $mx.m_lh as i64,
                        $mx.m_hl as i64,
                        $mx.m_hl as i64,
                    ),
                )
            };
        }
        let (na0, sa0) = fold2!(matrices_a[0], matrices_a[1]);
        let (na1, sa1) = fold2!(matrices_a[2], matrices_a[3]);
        let (na2, sa2) = fold2!(matrices_a[4], matrices_a[5]);
        let (nb0, sb0) = fold2!(matrices_b[0], matrices_b[1]);
        let (nb1, sb1) = fold2!(matrices_b[2], matrices_b[3]);
        let (nb2, sb2) = fold2!(matrices_b[4], matrices_b[5]);

        let len = dst.len();
        let stride = FOLDED_GROUP * SPLIT_BLOCK_BYTES;

        // Accumulate one 32-byte destination block's worth of products from
        // the staging offset `$src`, leaving the two sources' contributions in
        // the two 256-bit halves of each accumulator (still unreduced).
        macro_rules! accumulate {
            ($src:expr) => {{
                let s = $src;
                let da0 = _mm512_loadu_si512(staging_a.as_ptr().add(s) as *const __m512i);
                let da1 = _mm512_loadu_si512(staging_a.as_ptr().add(s + 64) as *const __m512i);
                let da2 = _mm512_loadu_si512(staging_a.as_ptr().add(s + 128) as *const __m512i);
                let db0 = _mm512_loadu_si512(staging_b.as_ptr().add(s) as *const __m512i);
                let db1 = _mm512_loadu_si512(staging_b.as_ptr().add(s + 64) as *const __m512i);
                let db2 = _mm512_loadu_si512(staging_b.as_ptr().add(s + 128) as *const __m512i);

                // acc = acc ^ p ^ q in one ternary-logic op per affine pair.
                let mut acc1 = _mm512_xor_si512(
                    _mm512_gf2p8affine_epi64_epi8::<0>(da0, na0),
                    _mm512_gf2p8affine_epi64_epi8::<0>(da1, na1),
                );
                acc1 = _mm512_ternarylogic_epi64::<0x96>(
                    acc1,
                    _mm512_gf2p8affine_epi64_epi8::<0>(da2, na2),
                    _mm512_gf2p8affine_epi64_epi8::<0>(db0, nb0),
                );
                acc1 = _mm512_ternarylogic_epi64::<0x96>(
                    acc1,
                    _mm512_gf2p8affine_epi64_epi8::<0>(db1, nb1),
                    _mm512_gf2p8affine_epi64_epi8::<0>(db2, nb2),
                );

                let mut acc2 = _mm512_xor_si512(
                    _mm512_gf2p8affine_epi64_epi8::<0>(da0, sa0),
                    _mm512_gf2p8affine_epi64_epi8::<0>(da1, sa1),
                );
                acc2 = _mm512_ternarylogic_epi64::<0x96>(
                    acc2,
                    _mm512_gf2p8affine_epi64_epi8::<0>(da2, sa2),
                    _mm512_gf2p8affine_epi64_epi8::<0>(db0, sb0),
                );
                acc2 = _mm512_ternarylogic_epi64::<0x96>(
                    acc2,
                    _mm512_gf2p8affine_epi64_epi8::<0>(db1, sb1),
                    _mm512_gf2p8affine_epi64_epi8::<0>(db2, sb2),
                );

                (acc1, acc2)
            }};
        }

        let mut offset = 0usize;
        let mut src = 0usize;

        // Two destination blocks per pass. The 512→256 narrowing that a single
        // block needs is a half-width reduction of one accumulator; done for a
        // block *pair* it is instead two `vshufi64x2` gathering the four low
        // halves and the four high halves into full-width registers, so one
        // `vpxorq` reduces both blocks at once and the [lo|hi] plane swap, the
        // dst read-modify-write and the store all run once per 64 bytes of
        // output instead of once per 32. Identical arithmetic, identical byte
        // order: shuffles only relocate whole 128-bit lanes, and the XOR terms
        // per output byte are unchanged.
        let pair_len = len & !(2 * SPLIT_BLOCK_BYTES - 1);
        while offset < pair_len {
            _mm_prefetch::<{ _MM_HINT_ET1 }>(dst.as_ptr().add(offset + 128) as *const i8);

            let (acc1_0, acc2_0) = accumulate!(src);
            let (acc1_1, acc2_1) = accumulate!(src + stride);

            // 0x44 = [a.lane0, a.lane1, b.lane0, b.lane1] = both low halves;
            // 0xee = [a.lane2, a.lane3, b.lane2, b.lane3] = both high halves.
            let red1 = _mm512_xor_si512(
                _mm512_shuffle_i64x2::<0x44>(acc1_0, acc1_1),
                _mm512_shuffle_i64x2::<0xee>(acc1_0, acc1_1),
            );
            let red2 = _mm512_xor_si512(
                _mm512_shuffle_i64x2::<0x44>(acc2_0, acc2_1),
                _mm512_shuffle_i64x2::<0xee>(acc2_0, acc2_1),
            );
            // 0x4e swaps the two 128-bit halves inside each 256-bit lane, i.e.
            // the `permute2x128<0x01>` plane swap applied to both blocks.
            let crossed = _mm512_permutex_epi64::<0x4e>(red2);
            let prior = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
            let mixed = _mm512_ternarylogic_epi64::<0x96>(prior, red1, crossed);
            _mm512_storeu_si512(dst.as_mut_ptr().add(offset) as *mut __m512i, mixed);

            offset += 2 * SPLIT_BLOCK_BYTES;
            src += 2 * stride;
        }

        // Odd trailing block: the original one-block narrowing tail.
        if offset < len {
            let (acc1, acc2) = accumulate!(src);
            let red1 = _mm256_xor_si256(
                _mm512_castsi512_si256(acc1),
                _mm512_extracti64x4_epi64::<1>(acc1),
            );
            let red2 = _mm256_xor_si256(
                _mm512_castsi512_si256(acc2),
                _mm512_extracti64x4_epi64::<1>(acc2),
            );
            let crossed = _mm256_permute2x128_si256::<0x01>(red2, red2);
            let prior = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let mixed = _mm256_ternarylogic_epi64::<0x96>(prior, red1, crossed);
            _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, mixed);
        }
    }
}

/// Block granularity of the grouped-input source layout: the 32-byte block the
/// aarch64 CLMUL and VTBL input-batch kernels consume per step (`vld2q`/`vst2q`
/// of one 16-word strip).
pub const INPUT_BATCH_BLOCK_BYTES: usize = 32;

/// Source lanes a caller should block-interleave into one contiguous stream for
/// [`mul_acc_input_batch_prepared_interleaved`].
///
/// On aarch64 this is the wide kernel's source-group width — the sources its
/// pass folds into the destination — so a full group runs one pass that reads
/// exactly one sequential stream plus its destination: two streams, which even
/// a 2-way L1D holds, with the pass's fixed per-block cost divided by sixteen.
/// The two levers were measured composing on an M5 (single band thread,
/// eight-volume corpus, medians of five): width 16 beats width 8 by 3.9% on
/// the fused flavour and 11.8% on the EOR3-merge flavour — width 16 lost to 8
/// before the wide pass existed, because an eight-source pass over a
/// sixteen-wide stream reads every other block and skips the rest. Everywhere
/// else the grouped-input kernels walk one source region at a time and a
/// lane-major layout is what they want, so the advertised width is 1 (no
/// interleave).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
pub const INPUT_BATCH_INTERLEAVE_LANES: usize = CLMUL_SRC_GROUP_WIDE;
#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
)))]
pub const INPUT_BATCH_INTERLEAVE_LANES: usize = 1;

/// How many sources a caller should fold per [`mul_acc_input_batch`] call on
/// this machine: `1` where walking the destination once per source is the
/// faster shape, else the widest pass the grouped kernels make.
///
/// The grouped kernels save destination traffic but spend more instructions
/// per product than the single-source region kernels on some tiers. Measured
/// over a 1 GiB GF(2^16) Cauchy create and a 50-block repair, one thread,
/// 100 recovery blocks of 1 MiB:
///
/// - GFNI (affine products, no table loads): the batch of 16 beats one
///   source at a time by 1.2–1.4× on both Zen 4 and Sapphire Rapids.
/// - AVX-512BW without GFNI (Skylake-SP): the shuffle batch is 0.70× of the
///   per-source kernel on create and 0.79× on repair.
/// - AVX2 without GFNI (Zen 3): the batch is 0.9× of per-source.
/// - NEON with PMULL: the CLMUL batch wins by 1.3× at eight workers.
///
/// Callers that stage source groups for I/O reasons may still stage the
/// wider group and fold it one source at a time when this returns `1`.
#[must_use]
pub fn input_batch_width() -> usize {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            return 2 * SRC_STREAM_GROUP;
        }
        return 1;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if clmul_batch_enabled() {
            return 2 * CLMUL_SRC_GROUP_WIDE;
        }
        return 1;
    }
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    {
        if crate::arm::neon() && clmul_batch_enabled() {
            return 2 * CLMUL_SRC_GROUP_WIDE;
        }
        return 1;
    }
    #[allow(unreachable_code)]
    1
}

/// Multiply multiple input regions by prepared factors and XOR-accumulate the
/// results into a single destination buffer.
pub fn mul_acc_input_batch_prepared(dst: &mut [u8], factors_and_srcs: &[PreparedFactorSrc<'_>]) {
    let len = dst.len();
    assert!(len.is_multiple_of(2), "region length must be even");

    if dst.is_empty() {
        return;
    }

    for fs in factors_and_srcs.iter() {
        assert_eq!(fs.src.len(), len, "all src slices must match dst length");
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
        {
            unsafe { mul_acc_input_batch_gfni_avx512_best(dst, factors_and_srcs) };
            return;
        }
        if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_input_batch_gfni_avx2_prepared(dst, factors_and_srcs) };
            return;
        }
        // Non-GFNI implied: execution fell past the GFNI arms above, so
        // `prepare_input_factor` built Avx2-table-flavored factors on this
        // machine — exactly what the 512-bit shuffle kernel consumes.
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl") {
            unsafe { mul_acc_input_batch_avx512_prepared(dst, factors_and_srcs) };
            return;
        }
        if is_x86_feature_detected!("avx2") {
            unsafe { mul_acc_input_batch_avx2_prepared(dst, factors_and_srcs) };
            return;
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::sve2::enabled() && !(factors_and_srcs.len() > 3 && clmul_batch_enabled()) {
        // SAFETY: as in `mul_acc_input_batch`.
        unsafe {
            mul_acc_input_batch_sve2(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.prepared.factor, Some(fs.prepared), fs.src.as_ptr())),
            )
        };
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // CLMUL preparation is six broadcasts, so larger prepared batches use
        // the same threshold and raw factor carried by `PreparedInputFactor`.
        if factors_and_srcs.len() > 3 && clmul_batch_enabled() {
            if clmul_sha3_available() {
                unsafe { mul_acc_input_batch_clmul_sha3_prepared(dst, factors_and_srcs) };
            } else {
                unsafe { mul_acc_input_batch_clmul_prepared(dst, factors_and_srcs) };
            }
            return;
        }
        unsafe { mul_acc_input_batch_neon_prepared(dst, factors_and_srcs) };
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        // SAFETY: as in `mul_acc_input_batch`.
        unsafe {
            mul_acc_input_batch_arm(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.prepared.factor, Some(fs.prepared), fs.src.as_ptr())),
                factors_and_srcs.len(),
                INPUT_BATCH_BLOCK_BYTES,
            )
        };
        return;
    }

    #[allow(unreachable_code)]
    {
        let mut fallback_inputs = KernelBatch::<FactorSrc<'_>>::new();
        fallback_inputs.fill(factors_and_srcs.iter().map(|fs| FactorSrc {
            factor: fs.prepared.factor,
            src: fs.src,
        }));
        mul_acc_input_batch(dst, &fallback_inputs);
    }
}

/// Multiply a **block-interleaved** group of source lanes by their prepared
/// factors and XOR-accumulate all of them into one destination.
///
/// `stream` carries `lanes` source regions interleaved at
/// [`INPUT_BATCH_BLOCK_BYTES`]: lane `l`'s block `b` starts at
/// `(b * lanes + l) * INPUT_BATCH_BLOCK_BYTES`. One pass over the group
/// therefore walks `stream` from front to back exactly once instead of walking
/// `lanes` separate regions in lockstep — the same number of bytes, one memory
/// stream instead of `lanes` of them, which is what makes the pass fit an L1D
/// of any associativity rather than needing `lanes + 1` ways.
///
/// `factors[i]` belongs to lane `i`. `factors.len()` may be smaller than
/// `lanes` when a batch is only partly live; the layout stride still follows
/// `lanes`, because that is how the bytes were written. `lanes == 1` is the
/// lane-major layout and `stream` is then simply lane 0's region.
///
/// Panics unless `stream.len() == lanes * dst.len()`, `factors.len() <= lanes`,
/// `lanes >= 1`, and — for `lanes > 1` — `dst.len()` is a whole number of
/// blocks. The interleave is only expressible per whole block.
pub fn mul_acc_input_batch_prepared_interleaved(
    dst: &mut [u8],
    factors: &[PreparedInputFactor],
    stream: &[u8],
    lanes: usize,
) {
    let len = dst.len();
    assert!(lanes >= 1, "an interleaved group needs at least one lane");
    assert!(
        factors.len() <= lanes,
        "an interleaved group cannot carry more factors than lanes"
    );
    assert!(len.is_multiple_of(2), "region length must be even");
    assert!(
        lanes == 1 || len.is_multiple_of(INPUT_BATCH_BLOCK_BYTES),
        "an interleaved region must be a whole number of blocks"
    );
    // Checked: the kernels read `stream` without bounds checks, so a wrapped
    // product must not pass for the length of a short stream.
    assert_eq!(
        Some(stream.len()),
        lanes.checked_mul(len),
        "interleaved stream must hold every lane of the region"
    );

    if len == 0 || factors.is_empty() {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Same dispatch rule as `mul_acc_input_batch_prepared`: CLMUL above
        // three live sources, VTBL below it.
        if factors.len() > 3 && clmul_batch_enabled() {
            if clmul_sha3_available() {
                unsafe { mul_acc_input_batch_clmul_sha3_interleaved(dst, factors, stream, lanes) };
            } else {
                unsafe { mul_acc_input_batch_clmul_interleaved(dst, factors, stream, lanes) };
            }
            return;
        }
        unsafe { mul_acc_input_batch_neon_prepared_interleaved(dst, factors, stream, lanes) };
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        let base = stream.as_ptr();
        // SAFETY: lane `i` starts `i` blocks into `stream` and advances by
        // `lanes` blocks, which the asserts above keep inside `stream`.
        unsafe {
            mul_acc_input_batch_arm(
                dst,
                factors.iter().enumerate().map(|(lane, prepared)| {
                    (
                        prepared.factor,
                        Some(prepared),
                        base.add(lane * INPUT_BATCH_BLOCK_BYTES),
                    )
                }),
                factors.len(),
                lanes * INPUT_BATCH_BLOCK_BYTES,
            )
        };
        return;
    }

    #[allow(unreachable_code)]
    {
        // Portable definition of the layout. Only the aarch64 create family
        // stages its inputs this way, so on every other target this is a
        // correctness path rather than a hot one: it is what the differential
        // tests measure the vector kernels against, and what a future target
        // adopting the layout would fall back to. GF(2^16) addition is XOR, so
        // folding lane by lane inside a block gives the identical bytes to any
        // other order.
        for (block, dst_block) in dst.chunks_mut(INPUT_BATCH_BLOCK_BYTES).enumerate() {
            let block_base = block * lanes * INPUT_BATCH_BLOCK_BYTES;
            for (lane, prepared) in factors.iter().enumerate() {
                let start = block_base + lane * INPUT_BATCH_BLOCK_BYTES;
                mul_acc_region_scalar(
                    prepared.factor,
                    &stream[start..start + dst_block.len()],
                    dst_block,
                );
            }
        }
    }
}

/// Scalar fallback: one word at a time using gf::mul + gf::add.
fn mul_acc_region_scalar(factor: u16, src: &[u8], dst: &mut [u8]) {
    let word_count = src.len() / 2;
    for w in 0..word_count {
        let s = u16::from_le_bytes([src[w * 2], src[w * 2 + 1]]);
        let d = u16::from_le_bytes([dst[w * 2], dst[w * 2 + 1]]);
        let result = gf::add(d, gf::mul(s, factor));
        let bytes = result.to_le_bytes();
        dst[w * 2] = bytes[0];
        dst[w * 2 + 1] = bytes[1];
    }
}

// ---------------------------------------------------------------------------
// GFNI + AVX2 kernel: 64 bytes (32 GF elements) per iteration
//
// Uses gf2p8affineqb to apply 8×8 binary matrix transforms instead of
// PSHUFB nibble lookups. Each 16-bit GF multiply decomposes into:
//
//   result_lo = affine(input_lo, M_ll) XOR affine(input_hi, M_lh)
//   result_hi = affine(input_lo, M_hl) XOR affine(input_hi, M_hh)
//
// This is 4 affine + 2 XOR vs. 8 PSHUFB + 4 AND + 4 SRLI + 6 XOR in the
// split-nibble approach — roughly half the instructions per element.
//
// Data marshalling is the same full-width pair deinterleave as
// `mul_acc_region_avx2`: two vectors fold into one full vector of lo bytes
// and one of hi bytes, so every gf2p8affineqb lane carries data (the old
// single-vector deinterleave left the upper 8 lanes per 128-bit lane zero,
// wasting half of each affine).
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_acc_region_gfni_avx2(matrices: &AffineMulMatrices, src: &[u8], dst: &mut [u8]) {
    use crate::x86_arch::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        // Broadcast each 8×8 matrix (u64) into all four 64-bit lanes of a __m256i.
        let m_ll = _mm256_set1_epi64x(matrices.m_ll as i64);
        let m_lh = _mm256_set1_epi64x(matrices.m_lh as i64);
        let m_hl = _mm256_set1_epi64x(matrices.m_hl as i64);
        let m_hh = _mm256_set1_epi64x(matrices.m_hh as i64);

        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        while offset + 64 <= len {
            let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
            let s1 = _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);

            // Deinterleave the pair into full lo/hi byte planes (per lane:
            // [plane(s0) | plane(s1)] qword halves).
            let a = _mm256_shuffle_epi8(s0, deint_pair);
            let b = _mm256_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm256_unpacklo_epi64(a, b);
            let hi_bytes = _mm256_unpackhi_epi64(a, b);

            let result_lo = _mm256_xor_si256(
                _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, m_ll),
                _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, m_lh),
            );
            let result_hi = _mm256_xor_si256(
                _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, m_hl),
                _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, m_hh),
            );

            // Reinterleave within each lane: low qwords → s0's words, high
            // qwords → s1's words.
            let product0 = _mm256_unpacklo_epi8(result_lo, result_hi);
            let product1 = _mm256_unpackhi_epi8(result_lo, result_hi);

            // XOR-accumulate.
            let d0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let d1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(offset) as *mut __m256i,
                _mm256_xor_si256(d0, product0),
            );
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(offset + 32) as *mut __m256i,
                _mm256_xor_si256(d1, product1),
            );

            offset += 64;
        }
    }

    // Tail: fall through to SSSE3 for a remaining full-width 32-byte block +
    // scalar (GFNI has no 128-bit kernel here; the shuffle tables are
    // byte-exact, so results are identical).
    if offset < len {
        let tables = precompute_mul_tables(matrices.factor);
        unsafe { mul_acc_region_ssse3(&tables, &src[offset..], &mut dst[offset..]) };
    }
}

// ---------------------------------------------------------------------------
// GFNI + AVX-512 kernel: 128 bytes (64 GF elements) per iteration
//
// Same algorithm as GFNI+AVX2 but 2× wider (512-bit registers), with the
// same full-width pair deinterleave as `mul_acc_region_avx512`: two 64-byte
// vectors fold into one full vector of lo bytes and one of hi bytes, so all
// gf2p8affineqb lanes carry data.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl")]
unsafe fn mul_acc_region_gfni_avx512(matrices: &AffineMulMatrices, src: &[u8], dst: &mut [u8]) {
    use crate::x86_arch::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        let m_ll = _mm512_set1_epi64(matrices.m_ll as i64);
        let m_lh = _mm512_set1_epi64(matrices.m_lh as i64);
        let m_hl = _mm512_set1_epi64(matrices.m_hl as i64);
        let m_hh = _mm512_set1_epi64(matrices.m_hh as i64);

        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        while offset + 128 <= len {
            let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
            let s1 = _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);

            // Deinterleave the pair into full lo/hi byte planes (per lane:
            // [plane(s0) | plane(s1)] qword halves).
            let a = _mm512_shuffle_epi8(s0, deint_pair);
            let b = _mm512_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm512_unpacklo_epi64(a, b);
            let hi_bytes = _mm512_unpackhi_epi64(a, b);

            let result_lo = _mm512_xor_si512(
                _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, m_ll),
                _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, m_lh),
            );
            let result_hi = _mm512_xor_si512(
                _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, m_hl),
                _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, m_hh),
            );

            // Reinterleave within each lane: low qwords → s0's words, high
            // qwords → s1's words.
            let product0 = _mm512_unpacklo_epi8(result_lo, result_hi);
            let product1 = _mm512_unpackhi_epi8(result_lo, result_hi);

            // XOR-accumulate.
            let d0 = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
            let d1 = _mm512_loadu_si512(dst.as_ptr().add(offset + 64) as *const __m512i);
            _mm512_storeu_si512(
                dst.as_mut_ptr().add(offset) as *mut __m512i,
                _mm512_xor_si512(d0, product0),
            );
            _mm512_storeu_si512(
                dst.as_mut_ptr().add(offset + 64) as *mut __m512i,
                _mm512_xor_si512(d1, product1),
            );

            offset += 128;
        }
    }

    // Tail: fall through to GFNI+AVX2 for 64-byte blocks, then SSSE3/scalar.
    if offset < len {
        unsafe { mul_acc_region_gfni_avx2(matrices, &src[offset..], &mut dst[offset..]) };
    }
}

// ---------------------------------------------------------------------------
// AVX-512 shuffle kernel: 128 bytes (64 GF elements) per iteration
//
// Same split-nibble algorithm as AVX2 but 2× wider (512-bit registers), with
// the same full-width pair deinterleave: VPSHUFB and the qword unpacks are
// per-128-bit-lane, so two 64-byte vectors fold into one full vector of lo
// bytes and one of hi bytes, and the eight lookups serve 64 words per round.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw,avx512vl")]
unsafe fn mul_acc_region_avx512(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    use crate::x86_arch::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        let mask_0f = _mm512_set1_epi8(0x0F);

        // Broadcast each 16-byte table into all four 128-bit lanes.
        let t0 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[0].as_ptr() as *const __m128i));
        let t1 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[1].as_ptr() as *const __m128i));
        let t2 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[2].as_ptr() as *const __m128i));
        let t3 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[3].as_ptr() as *const __m128i));
        let t4 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[4].as_ptr() as *const __m128i));
        let t5 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[5].as_ptr() as *const __m128i));
        let t6 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[6].as_ptr() as *const __m128i));
        let t7 =
            _mm512_broadcast_i32x4(_mm_loadu_si128(tables.tables[7].as_ptr() as *const __m128i));

        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        while offset + 128 <= len {
            let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
            let s1 = _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);

            // Deinterleave the pair into full lo/hi byte planes (per lane:
            // [plane(s0) | plane(s1)] qword halves).
            let a = _mm512_shuffle_epi8(s0, deint_pair);
            let b = _mm512_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm512_unpacklo_epi64(a, b);
            let hi_bytes = _mm512_unpackhi_epi64(a, b);

            let lo_n0 = _mm512_and_si512(lo_bytes, mask_0f);
            let lo_n1 = _mm512_and_si512(_mm512_srli_epi16(lo_bytes, 4), mask_0f);
            let hi_n0 = _mm512_and_si512(hi_bytes, mask_0f);
            let hi_n1 = _mm512_and_si512(_mm512_srli_epi16(hi_bytes, 4), mask_0f);

            // 8 lookups serving all 64 words.
            let p0_lo = _mm512_shuffle_epi8(t0, lo_n0);
            let p0_hi = _mm512_shuffle_epi8(t1, lo_n0);
            let p1_lo = _mm512_shuffle_epi8(t2, lo_n1);
            let p1_hi = _mm512_shuffle_epi8(t3, lo_n1);
            let p2_lo = _mm512_shuffle_epi8(t4, hi_n0);
            let p2_hi = _mm512_shuffle_epi8(t5, hi_n0);
            let p3_lo = _mm512_shuffle_epi8(t6, hi_n1);
            let p3_hi = _mm512_shuffle_epi8(t7, hi_n1);

            let result_lo = _mm512_xor_si512(
                _mm512_xor_si512(p0_lo, p1_lo),
                _mm512_xor_si512(p2_lo, p3_lo),
            );
            let result_hi = _mm512_xor_si512(
                _mm512_xor_si512(p0_hi, p1_hi),
                _mm512_xor_si512(p2_hi, p3_hi),
            );

            // Reinterleave within each lane: low qwords → s0's words, high
            // qwords → s1's words.
            let product0 = _mm512_unpacklo_epi8(result_lo, result_hi);
            let product1 = _mm512_unpackhi_epi8(result_lo, result_hi);

            let d0 = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
            let d1 = _mm512_loadu_si512(dst.as_ptr().add(offset + 64) as *const __m512i);
            _mm512_storeu_si512(
                dst.as_mut_ptr().add(offset) as *mut __m512i,
                _mm512_xor_si512(d0, product0),
            );
            _mm512_storeu_si512(
                dst.as_mut_ptr().add(offset + 64) as *mut __m512i,
                _mm512_xor_si512(d1, product1),
            );

            offset += 128;
        }
    }

    // Tail: fall through to AVX2 for 64-byte blocks, then SSSE3/scalar.
    if offset < len {
        unsafe { mul_acc_region_avx2(tables, &src[offset..], &mut dst[offset..]) };
    }
}

// ---------------------------------------------------------------------------
// SSSE3 kernel: 32 bytes (16 GF elements) per iteration
//
// Full-width lookups: two input vectors are deinterleaved into one FULL
// vector of lo bytes and one FULL vector of hi bytes, so every lane of the
// eight PSHUFB lookups carries data (a single-vector deinterleave would park
// the planes in the low halves and waste the upper lanes).
//
// Algorithm per 32-byte block:
//   1. Deinterleave pair: PSHUFB each vector to [8 lo | 8 hi], then
//      punpcklqdq/punpckhqdq to gather [16 lo] and [16 hi]
//   2. Extract 4 nibbles (2 per byte plane)
//   3. 8× PSHUFB lookups (4 nibbles × {result_lo, result_hi})
//   4. XOR contributions together
//   5. Reinterleave via unpacklo/unpackhi_epi8 (both halves carry data)
//   6. XOR-accumulate into dst
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
pub(crate) unsafe fn mul_acc_region_ssse3(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    use crate::x86_arch::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        let mask_0f = _mm_set1_epi8(0x0F);

        // Load the 8 shuffle tables into registers.
        let t0 = _mm_loadu_si128(tables.tables[0].as_ptr() as *const __m128i);
        let t1 = _mm_loadu_si128(tables.tables[1].as_ptr() as *const __m128i);
        let t2 = _mm_loadu_si128(tables.tables[2].as_ptr() as *const __m128i);
        let t3 = _mm_loadu_si128(tables.tables[3].as_ptr() as *const __m128i);
        let t4 = _mm_loadu_si128(tables.tables[4].as_ptr() as *const __m128i);
        let t5 = _mm_loadu_si128(tables.tables[5].as_ptr() as *const __m128i);
        let t6 = _mm_loadu_si128(tables.tables[6].as_ptr() as *const __m128i);
        let t7 = _mm_loadu_si128(tables.tables[7].as_ptr() as *const __m128i);

        // Pair deinterleave mask: even (lo) bytes to the low 8 positions, odd
        // (hi) bytes to the high 8 — [lo0..lo7 | hi0..hi7] per vector.
        let deint_pair = _mm_set_epi8(15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0);

        while offset + 32 <= len {
            let s0 = _mm_loadu_si128(src.as_ptr().add(offset) as *const __m128i);
            let s1 = _mm_loadu_si128(src.as_ptr().add(offset + 16) as *const __m128i);

            // Deinterleave the pair into full lo/hi byte planes.
            let a = _mm_shuffle_epi8(s0, deint_pair); // [lo(s0) | hi(s0)]
            let b = _mm_shuffle_epi8(s1, deint_pair); // [lo(s1) | hi(s1)]
            let lo_bytes = _mm_unpacklo_epi64(a, b); // 16 lo bytes (words 0-15)
            let hi_bytes = _mm_unpackhi_epi64(a, b); // 16 hi bytes (words 0-15)

            // Extract nibbles.
            let lo_n0 = _mm_and_si128(lo_bytes, mask_0f);
            let lo_n1 = _mm_and_si128(_mm_srli_epi16(lo_bytes, 4), mask_0f);
            let hi_n0 = _mm_and_si128(hi_bytes, mask_0f);
            let hi_n1 = _mm_and_si128(_mm_srli_epi16(hi_bytes, 4), mask_0f);

            // 8 lookups serving all 16 words: each nibble contributes to both
            // result lo and hi bytes.
            let p0_lo = _mm_shuffle_epi8(t0, lo_n0);
            let p0_hi = _mm_shuffle_epi8(t1, lo_n0);
            let p1_lo = _mm_shuffle_epi8(t2, lo_n1);
            let p1_hi = _mm_shuffle_epi8(t3, lo_n1);
            let p2_lo = _mm_shuffle_epi8(t4, hi_n0);
            let p2_hi = _mm_shuffle_epi8(t5, hi_n0);
            let p3_lo = _mm_shuffle_epi8(t6, hi_n1);
            let p3_hi = _mm_shuffle_epi8(t7, hi_n1);

            // XOR contributions for result lo bytes and result hi bytes.
            let result_lo = _mm_xor_si128(_mm_xor_si128(p0_lo, p1_lo), _mm_xor_si128(p2_lo, p3_lo));
            let result_hi = _mm_xor_si128(_mm_xor_si128(p0_hi, p1_hi), _mm_xor_si128(p2_hi, p3_hi));

            // Reinterleave: low halves → words 0-7, high halves → words 8-15.
            let product0 = _mm_unpacklo_epi8(result_lo, result_hi);
            let product1 = _mm_unpackhi_epi8(result_lo, result_hi);

            // XOR-accumulate.
            let d0 = _mm_loadu_si128(dst.as_ptr().add(offset) as *const __m128i);
            let d1 = _mm_loadu_si128(dst.as_ptr().add(offset + 16) as *const __m128i);
            _mm_storeu_si128(
                dst.as_mut_ptr().add(offset) as *mut __m128i,
                _mm_xor_si128(d0, product0),
            );
            _mm_storeu_si128(
                dst.as_mut_ptr().add(offset + 16) as *mut __m128i,
                _mm_xor_si128(d1, product1),
            );

            offset += 32;
        }
    }

    // Scalar tail (< one 32-byte block; lengths 16..=31 land here too).
    if offset < len {
        mul_acc_region_scalar(tables.factor, &src[offset..], &mut dst[offset..]);
    }
}

// ---------------------------------------------------------------------------
// AVX2 kernel: 64 bytes (32 GF elements) per iteration
//
// Same full-width pair-deinterleave as SSSE3, per 128-bit lane: VPSHUFB and
// the qword unpacks operate within each lane independently, so lane k of
// lo_bytes/hi_bytes holds [plane(v0 lane k) | plane(v1 lane k)] and the
// epi8 unpacks re-emit v0's words from the low qwords and v1's words from
// the high qwords — full lane utilization with no cross-lane permutes.
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn mul_acc_region_avx2(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    use crate::x86_arch::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        let mask_0f = _mm256_set1_epi8(0x0F);

        // Broadcast each 16-byte table into both 128-bit lanes.
        let t0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[0].as_ptr() as *const __m128i
        ));
        let t1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[1].as_ptr() as *const __m128i
        ));
        let t2 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[2].as_ptr() as *const __m128i
        ));
        let t3 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[3].as_ptr() as *const __m128i
        ));
        let t4 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[4].as_ptr() as *const __m128i
        ));
        let t5 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[5].as_ptr() as *const __m128i
        ));
        let t6 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[6].as_ptr() as *const __m128i
        ));
        let t7 = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            tables.tables[7].as_ptr() as *const __m128i
        ));

        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        while offset + 64 <= len {
            let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
            let s1 = _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);

            // Deinterleave the pair into full lo/hi byte planes (per lane:
            // [plane(s0) | plane(s1)] qword halves).
            let a = _mm256_shuffle_epi8(s0, deint_pair);
            let b = _mm256_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm256_unpacklo_epi64(a, b);
            let hi_bytes = _mm256_unpackhi_epi64(a, b);

            // Extract nibbles.
            let lo_n0 = _mm256_and_si256(lo_bytes, mask_0f);
            let lo_n1 = _mm256_and_si256(_mm256_srli_epi16(lo_bytes, 4), mask_0f);
            let hi_n0 = _mm256_and_si256(hi_bytes, mask_0f);
            let hi_n1 = _mm256_and_si256(_mm256_srli_epi16(hi_bytes, 4), mask_0f);

            // 8 lookups serving all 32 words.
            let p0_lo = _mm256_shuffle_epi8(t0, lo_n0);
            let p0_hi = _mm256_shuffle_epi8(t1, lo_n0);
            let p1_lo = _mm256_shuffle_epi8(t2, lo_n1);
            let p1_hi = _mm256_shuffle_epi8(t3, lo_n1);
            let p2_lo = _mm256_shuffle_epi8(t4, hi_n0);
            let p2_hi = _mm256_shuffle_epi8(t5, hi_n0);
            let p3_lo = _mm256_shuffle_epi8(t6, hi_n1);
            let p3_hi = _mm256_shuffle_epi8(t7, hi_n1);

            // XOR contributions.
            let result_lo = _mm256_xor_si256(
                _mm256_xor_si256(p0_lo, p1_lo),
                _mm256_xor_si256(p2_lo, p3_lo),
            );
            let result_hi = _mm256_xor_si256(
                _mm256_xor_si256(p0_hi, p1_hi),
                _mm256_xor_si256(p2_hi, p3_hi),
            );

            // Reinterleave within each lane: low qwords → s0's words, high
            // qwords → s1's words.
            let product0 = _mm256_unpacklo_epi8(result_lo, result_hi);
            let product1 = _mm256_unpackhi_epi8(result_lo, result_hi);

            // XOR-accumulate.
            let d0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
            let d1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(offset) as *mut __m256i,
                _mm256_xor_si256(d0, product0),
            );
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(offset + 32) as *mut __m256i,
                _mm256_xor_si256(d1, product1),
            );

            offset += 64;
        }
    }

    // Tail: fall through to SSSE3 for a remaining 32-byte block + scalar.
    if offset < len {
        unsafe { mul_acc_region_ssse3(tables, &src[offset..], &mut dst[offset..]) };
    }
}

// ---------------------------------------------------------------------------
// NEON kernel (aarch64): 32 bytes (16 GF elements) per iteration
//
// Full-width lookups: `vld2q_u8` loads a 32-byte block directly as separated
// even/odd byte planes (the same idiom as the CLMUL kernels), so every lane of
// the eight `vqtbl1q` lookups carries data — 16 words per lookup round instead
// of the 8 a single-vector `vuzp1q(s, s)` deinterleave would leave (upper
// halves discarded).
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_region_neon(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    use std::arch::aarch64::*;

    let len = src.len();
    let mut offset = 0usize;

    unsafe {
        let mask_0f = vdupq_n_u8(0x0F);

        let t0 = vld1q_u8(tables.tables[0].as_ptr());
        let t1 = vld1q_u8(tables.tables[1].as_ptr());
        let t2 = vld1q_u8(tables.tables[2].as_ptr());
        let t3 = vld1q_u8(tables.tables[3].as_ptr());
        let t4 = vld1q_u8(tables.tables[4].as_ptr());
        let t5 = vld1q_u8(tables.tables[5].as_ptr());
        let t6 = vld1q_u8(tables.tables[6].as_ptr());
        let t7 = vld1q_u8(tables.tables[7].as_ptr());

        while offset + 32 <= len {
            if NEON_SRC_PREFETCH {
                prefetch_src_l1(src.as_ptr().wrapping_add(offset + 64));
            }

            // Deinterleaving load: .0 = lo bytes of 16 words, .1 = hi bytes.
            let s = vld2q_u8(src.as_ptr().add(offset));
            let lo_bytes = s.0;
            let hi_bytes = s.1;

            // Extract nibbles.
            let lo_n0 = vandq_u8(lo_bytes, mask_0f);
            let lo_n1 = vandq_u8(vshrq_n_u8(lo_bytes, 4), mask_0f);
            let hi_n0 = vandq_u8(hi_bytes, mask_0f);
            let hi_n1 = vandq_u8(vshrq_n_u8(hi_bytes, 4), mask_0f);

            // 8 lookups, all lanes live.
            let p0_lo = vqtbl1q_u8(t0, lo_n0);
            let p0_hi = vqtbl1q_u8(t1, lo_n0);
            let p1_lo = vqtbl1q_u8(t2, lo_n1);
            let p1_hi = vqtbl1q_u8(t3, lo_n1);
            let p2_lo = vqtbl1q_u8(t4, hi_n0);
            let p2_hi = vqtbl1q_u8(t5, hi_n0);
            let p3_lo = vqtbl1q_u8(t6, hi_n1);
            let p3_hi = vqtbl1q_u8(t7, hi_n1);

            // XOR contributions.
            let result_lo = veorq_u8(veorq_u8(p0_lo, p1_lo), veorq_u8(p2_lo, p3_lo));
            let result_hi = veorq_u8(veorq_u8(p0_hi, p1_hi), veorq_u8(p2_hi, p3_hi));

            // XOR-accumulate on the destination's byte planes; the
            // interleaving store puts the words back together.
            let mut d = vld2q_u8(dst.as_ptr().add(offset));
            d.0 = veorq_u8(d.0, result_lo);
            d.1 = veorq_u8(d.1, result_hi);
            vst2q_u8(dst.as_mut_ptr().add(offset), d);

            offset += 32;
        }
    }

    // Scalar tail (< one 32-byte block; lengths 16..=31 land here too).
    if offset < len {
        mul_acc_region_scalar(tables.factor, &src[offset..], &mut dst[offset..]);
    }
}

// ---------------------------------------------------------------------------
// 32-bit ARM NEON glue: the aarch64 NEON and CLMUL kernels above as whole-loop
// assembly routines in `crate::arm`, with the same scalar tails.
// ---------------------------------------------------------------------------

/// [`mul_acc_region_neon`] on 32-bit ARM.
///
/// # Safety
/// NEON must be available; the slices have equal lengths.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn mul_acc_region_arm(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    let blocks = src.len() / 32;
    // SAFETY: the caller's contract; `blocks` whole blocks lie in both slices.
    unsafe {
        crate::arm::gf16_mul_acc(
            tables.tables.as_ptr().cast(),
            src.as_ptr(),
            dst.as_mut_ptr(),
            blocks,
        )
    };
    let offset = blocks * 32;
    if offset < src.len() {
        mul_acc_region_scalar(tables.factor, &src[offset..], &mut dst[offset..]);
    }
}

/// [`xor_acc_blocked`] on 32-bit ARM: `dst ^= src`, the source's 32-byte
/// blocks `src_block_stride` bytes apart.
///
/// # Safety
/// NEON must be available; the source-readability contract of
/// [`mul_acc_input_batch_clmul_body`].
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn xor_acc_blocked_arm(dst: &mut [u8], src: *const u8, src_block_stride: usize) {
    let len = dst.len();
    let blocks = len / INPUT_BATCH_BLOCK_BYTES;
    // SAFETY: the caller's contract.
    unsafe { crate::arm::xor_blocks(dst.as_mut_ptr(), src, blocks, src_block_stride) };
    let offset = blocks * INPUT_BATCH_BLOCK_BYTES;
    if offset < len {
        // SAFETY: the tail lies inside the last block, contiguous in either
        // layout.
        let tail =
            unsafe { std::slice::from_raw_parts(src.add(blocks * src_block_stride), len - offset) };
        for (d, s) in dst[offset..].iter_mut().zip(tail) {
            *d ^= *s;
        }
    }
}

/// [`mul_acc_multi_region_neon`] (`clmul == false`) or
/// [`mul_acc_multi_region_clmul`] (`clmul == true`) on 32-bit ARM.
///
/// # Safety
/// NEON must be available; every destination has the source's length.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn mul_acc_multi_region_arm(
    factors_and_dsts: &mut [FactorDst<'_>],
    src: &[u8],
    clmul: bool,
) {
    let len = src.len();
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            // SAFETY: NEON; equal lengths, distinct borrows.
            unsafe { xor_acc_blocked_arm(fd.dst, src.as_ptr(), INPUT_BATCH_BLOCK_BYTES) };
        }
    }
    let blocks = len / 32;
    if blocks > 0 && factors_and_dsts.iter().any(|fd| fd.factor > 1) {
        if clmul {
            let mut entries = KernelBatch::<crate::arm::ClmulEntry>::new();
            entries.fill(
                factors_and_dsts
                    .iter_mut()
                    .filter(|fd| fd.factor > 1)
                    .map(|fd| crate::arm::ClmulEntry::new(fd.dst.as_mut_ptr(), fd.factor)),
            );
            // SAFETY: every entry's destination holds `blocks` whole blocks
            // and is distinct from the source and the others.
            unsafe {
                crate::arm::gf16_clmul_multi(src.as_ptr(), entries.as_ptr(), entries.len(), blocks)
            };
        } else {
            let mut tables = KernelBatch::<MulTables>::new();
            tables.fill(
                factors_and_dsts
                    .iter()
                    .filter(|fd| fd.factor > 1)
                    .map(|fd| precompute_mul_tables(fd.factor)),
            );
            let mut entries = KernelBatch::<crate::arm::TableEntry>::new();
            entries.fill(
                factors_and_dsts
                    .iter_mut()
                    .filter(|fd| fd.factor > 1)
                    .zip(tables.iter())
                    .map(|(fd, t)| crate::arm::TableEntry {
                        region: fd.dst.as_mut_ptr(),
                        tables: t.tables.as_ptr().cast(),
                    }),
            );
            // SAFETY: as above; every entry's tables are 128 bytes.
            unsafe {
                crate::arm::gf16_multi(src.as_ptr(), entries.as_ptr(), entries.len(), blocks)
            };
        }
    }
    let vec_len = blocks * 32;
    if vec_len < len {
        for fd in factors_and_dsts.iter_mut().filter(|fd| fd.factor > 1) {
            mul_acc_region_scalar(fd.factor, &src[vec_len..], &mut fd.dst[vec_len..]);
        }
    }
}

/// The grouped-input kernels on 32-bit ARM, with the aarch64 dispatch rule:
/// the CLMUL kernel ([`mul_acc_input_batch_clmul_body`]) above three inputs
/// unless `RARPAR_GF16_CLMUL_BATCH=0`, else the table kernel
/// ([`mul_acc_input_batch_neon_prepared_blocked`]). A prepared factor lends
/// its cached tables.
///
/// # Safety
/// NEON must be available; the source-readability contract of
/// [`mul_acc_input_batch_clmul_body`].
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn mul_acc_input_batch_arm<'a>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (u16, Option<&'a PreparedInputFactor>, *const u8)> + Clone,
    count: usize,
    src_block_stride: usize,
) {
    if count > 3 && clmul_batch_enabled() {
        // SAFETY: the caller's contract.
        unsafe { mul_acc_input_batch_clmul_arm(dst, inputs, src_block_stride) };
    } else {
        // SAFETY: the caller's contract.
        unsafe { mul_acc_input_batch_tables_arm(dst, inputs, src_block_stride) };
    }
}

/// [`mul_acc_input_batch_clmul_body`] on 32-bit ARM: the same factor-1 fold,
/// the same groups and passes, the same tails.
///
/// # Safety
/// As [`mul_acc_input_batch_arm`].
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn mul_acc_input_batch_clmul_arm<'a>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (u16, Option<&'a PreparedInputFactor>, *const u8)> + Clone,
    src_block_stride: usize,
) {
    use crate::arm::{BatchArgs, ClmulEntry};
    let len = dst.len();
    let blocks = len / INPUT_BATCH_BLOCK_BYTES;
    let vec_len = blocks * INPUT_BATCH_BLOCK_BYTES;
    let tail_offset = blocks * src_block_stride;
    for (factor, _, src) in inputs.clone() {
        if factor == 1 {
            // SAFETY: the caller's contract.
            unsafe { xor_acc_blocked_arm(dst, src, src_block_stride) };
        }
    }
    let mut it = inputs.filter(|&(factor, _, _)| factor > 1);
    loop {
        let mut group = [(0u16, ClmulEntry::new(std::ptr::null(), 0)); CLMUL_SRC_GROUP_WIDE];
        let mut n = 0;
        for (factor, _, src) in it.by_ref().take(CLMUL_SRC_GROUP_WIDE) {
            group[n] = (factor, ClmulEntry::new(src, factor));
            n += 1;
        }
        if n == 0 {
            return;
        }
        let entries: [ClmulEntry; CLMUL_SRC_GROUP_WIDE] = std::array::from_fn(|i| group[i].1);
        // The aarch64 passes: sixteen at once, else eight and the rest.
        let split = if n == CLMUL_SRC_GROUP_WIDE || n <= CLMUL_SRC_GROUP {
            n
        } else {
            CLMUL_SRC_GROUP
        };
        if blocks > 0 {
            for pass in [&entries[..split], &entries[split..n]] {
                if pass.is_empty() {
                    continue;
                }
                let args = BatchArgs {
                    dst: dst.as_mut_ptr(),
                    blocks,
                    stride: src_block_stride,
                    entries: pass.as_ptr(),
                    count: pass.len(),
                };
                // SAFETY: the caller's contract, for every source of the pass.
                unsafe { crate::arm::gf16_clmul_batch(&args) };
            }
        }
        if vec_len < len {
            for &(factor, entry) in &group[..n] {
                // SAFETY: the tail lies inside the last block, contiguous in
                // either layout.
                let s = unsafe {
                    std::slice::from_raw_parts(entry.region.add(tail_offset), len - vec_len)
                };
                mul_acc_region_scalar(factor, s, &mut dst[vec_len..]);
            }
        }
    }
}

/// [`mul_acc_input_batch_neon_prepared_blocked`] on 32-bit ARM: one pass
/// over the destination for every input, XOR inputs included.
///
/// # Safety
/// As [`mul_acc_input_batch_arm`].
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn mul_acc_input_batch_tables_arm<'a>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (u16, Option<&'a PreparedInputFactor>, *const u8)> + Clone,
    src_block_stride: usize,
) {
    use crate::arm::{BatchArgs, TableEntry};
    let len = dst.len();
    let blocks = len / INPUT_BATCH_BLOCK_BYTES;
    let vec_len = blocks * INPUT_BATCH_BLOCK_BYTES;
    let tail_offset = blocks * src_block_stride;
    let mut owned = KernelBatch::<MulTables>::new();
    owned.fill(
        inputs
            .clone()
            .filter(|&(factor, prepared, _)| factor > 1 && prepared.is_none())
            .map(|(factor, _, _)| precompute_mul_tables(factor)),
    );
    let mut owned_tables = owned.iter();
    let mut entries = KernelBatch::<TableEntry>::new();
    entries.fill(inputs.clone().filter(|&(factor, _, _)| factor != 0).map(
        |(factor, prepared, src)| {
            TableEntry {
                region: src,
                tables: match (factor, prepared) {
                    (1, _) => std::ptr::null(),
                    (_, Some(prepared)) => prepared.arm_tables().tables.as_ptr().cast(),
                    (_, None) => owned_tables
                        .next()
                        .expect("one owned table set per unprepared factor")
                        .tables
                        .as_ptr()
                        .cast(),
                },
            }
        },
    ));
    if entries.is_empty() {
        return;
    }
    if blocks > 0 {
        let args = BatchArgs {
            dst: dst.as_mut_ptr(),
            blocks,
            stride: src_block_stride,
            entries: entries.as_ptr(),
            count: entries.len(),
        };
        // SAFETY: the caller's contract; every table pointer addresses 128
        // bytes that outlive the call.
        unsafe { crate::arm::gf16_batch(&args) };
    }
    if vec_len < len {
        for (factor, _, src) in inputs.filter(|&(factor, _, _)| factor != 0) {
            // SAFETY: the tail lies inside the last block, contiguous in
            // either layout.
            let s = unsafe { std::slice::from_raw_parts(src.add(tail_offset), len - vec_len) };
            if factor == 1 {
                for (d, s) in dst[vec_len..].iter_mut().zip(s) {
                    *d ^= *s;
                }
            } else {
                mul_acc_region_scalar(factor, s, &mut dst[vec_len..]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// wasm simd128 kernel: 32 bytes (16 GF elements) per iteration
//
// The split-nibble algorithm of the NEON kernel above, on all sixteen lanes:
// two shuffles split a 32-byte block into its sixteen low and sixteen high
// bytes, eight swizzles produce sixteen products, and two shuffles weave them
// back. The earlier form loaded 16 bytes and split them into planes of which
// only the low eight lanes were consumed, so half of every swizzle was
// discarded; this one does the same eight swizzles per 32 bytes instead.
// The body is `fused16_wasm::accumulate`, shared with the FFT linear maps.
//
// A `+relaxed-simd` build takes `i8x16.relaxed_swizzle`, identical here: the
// nibble indices are already in 0..=15 (see `gf8::fused_wasm::swizzle`).
//
// Dispatch is compile-time: the artifact is built with `+simd128` (and
// optionally `+relaxed-simd`), so there is no runtime feature detection.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
fn mul_acc_region_wasm_simd128(tables: &MulTables, src: &[u8], dst: &mut [u8]) {
    let offset = fused16_wasm::accumulate(tables, src, dst);
    // Scalar tail (fewer than sixteen symbols).
    if offset < src.len() {
        mul_acc_region_scalar(tables.factor, &src[offset..], &mut dst[offset..]);
    }
}

// ---------------------------------------------------------------------------
// Multi-region GFNI + AVX2 kernel
//
// Reads src once per 64-byte block, applies all factors to all destinations.
// The full-width pair deinterleave (see `mul_acc_region_gfni_avx2`) is
// hoisted once per block: every factor reuses the same full lo/hi byte
// planes and costs only its four affines plus the per-destination
// unpack/XOR/store.
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_acc_multi_region_gfni_avx2(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    use crate::x86_arch::*;

    let len = src.len();

    struct BroadcastAffine {
        m_ll: __m256i,
        m_lh: __m256i,
        m_hl: __m256i,
        m_hh: __m256i,
        factor: u16,
        dst_idx: usize,
    }

    // Precompute affine matrices for all non-zero factors.
    let mut all_matrices = KernelBatch::<BroadcastAffine>::new();
    all_matrices.fill(
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor != 0 && fd.factor != 1)
            .map(|(idx, fd)| {
                let matrices = precompute_affine_matrices(fd.factor);
                BroadcastAffine {
                    m_ll: _mm256_set1_epi64x(matrices.m_ll as i64),
                    m_lh: _mm256_set1_epi64x(matrices.m_lh as i64),
                    m_hl: _mm256_set1_epi64x(matrices.m_hl as i64),
                    m_hh: _mm256_set1_epi64x(matrices.m_hh as i64),
                    factor: matrices.factor,
                    dst_idx: idx,
                }
            }),
    );

    // Handle factor=1 (XOR-only) destinations.
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    if all_matrices.is_empty() {
        return;
    }

    unsafe {
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        let mut offset = 0usize;
        while offset + 64 <= len {
            let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
            let s1 = _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);

            // Full-width pair deinterleave, hoisted once per block (see
            // `mul_acc_region_gfni_avx2` for the lane mapping).
            let a = _mm256_shuffle_epi8(s0, deint_pair);
            let b = _mm256_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm256_unpacklo_epi64(a, b);
            let hi_bytes = _mm256_unpackhi_epi64(a, b);

            for matrices in &all_matrices {
                let dst_ptr = factors_and_dsts[matrices.dst_idx].dst.as_ptr();
                let d0 = _mm256_loadu_si256(dst_ptr.add(offset) as *const __m256i);
                let d1 = _mm256_loadu_si256(dst_ptr.add(offset + 32) as *const __m256i);

                let result_lo = _mm256_xor_si256(
                    _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, matrices.m_ll),
                    _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, matrices.m_lh),
                );
                let result_hi = _mm256_xor_si256(
                    _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, matrices.m_hl),
                    _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, matrices.m_hh),
                );

                // Reinterleave within each lane: low qwords → s0's words,
                // high qwords → s1's words.
                let product0 = _mm256_unpacklo_epi8(result_lo, result_hi);
                let product1 = _mm256_unpackhi_epi8(result_lo, result_hi);

                let out = factors_and_dsts[matrices.dst_idx].dst.as_mut_ptr();
                _mm256_storeu_si256(
                    out.add(offset) as *mut __m256i,
                    _mm256_xor_si256(d0, product0),
                );
                _mm256_storeu_si256(
                    out.add(offset + 32) as *mut __m256i,
                    _mm256_xor_si256(d1, product1),
                );
            }

            offset += 64;
        }

        // Tail: scalar for remaining bytes.
        if offset < len {
            for matrices in &all_matrices {
                mul_acc_region_scalar(
                    matrices.factor,
                    &src[offset..],
                    &mut factors_and_dsts[matrices.dst_idx].dst[offset..],
                );
            }
        }
    }
}

/// 512-bit GFNI multi-region kernel: the width-doubled twin of
/// [`mul_acc_multi_region_gfni_avx2`], reached by the repair-side callers
/// (Gaussian elimination's row updates and the recovery apply loops). Without
/// it, AVX-512 boxes ran those at 256 bits while the grouped-input path
/// already had a 512-bit arm — the same asymmetry `mul_acc_input_batch` fixed.
///
/// One 128-byte source strip is deinterleaved once and reused for every
/// factor, so the per-factor cost is four affines plus the destination
/// read-modify-write.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl")]
unsafe fn mul_acc_multi_region_gfni_avx512(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    use crate::x86_arch::*;

    let len = src.len();

    struct BroadcastAffine {
        m_ll: __m512i,
        m_lh: __m512i,
        m_hl: __m512i,
        m_hh: __m512i,
        dst_idx: usize,
    }

    let mut all_matrices = KernelBatch::<BroadcastAffine>::new();
    all_matrices.fill(
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor != 0 && fd.factor != 1)
            .map(|(idx, fd)| {
                let matrices = precompute_affine_matrices(fd.factor);
                BroadcastAffine {
                    m_ll: _mm512_set1_epi64(matrices.m_ll as i64),
                    m_lh: _mm512_set1_epi64(matrices.m_lh as i64),
                    m_hl: _mm512_set1_epi64(matrices.m_hl as i64),
                    m_hh: _mm512_set1_epi64(matrices.m_hh as i64),
                    dst_idx: idx,
                }
            }),
    );

    // Handle factor=1 (XOR-only) destinations across the whole region.
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    if all_matrices.is_empty() {
        return;
    }

    let vec_len = len & !127;
    unsafe {
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        let mut offset = 0usize;
        while offset < vec_len {
            let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
            let s1 = _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);

            // Full-width pair deinterleave, hoisted once per strip. The
            // 4-lane word trace is identical to the grouped-input 512-bit
            // kernel (see `mul_acc_input_batch_gfni_avx512_prepared`).
            let a = _mm512_shuffle_epi8(s0, deint_pair);
            let b = _mm512_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm512_unpacklo_epi64(a, b);
            let hi_bytes = _mm512_unpackhi_epi64(a, b);

            for matrices in &all_matrices {
                let dst_ptr = factors_and_dsts[matrices.dst_idx].dst.as_ptr();
                let d0 = _mm512_loadu_si512(dst_ptr.add(offset) as *const __m512i);
                let d1 = _mm512_loadu_si512(dst_ptr.add(offset + 64) as *const __m512i);

                let result_lo = _mm512_xor_si512(
                    _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, matrices.m_ll),
                    _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, matrices.m_lh),
                );
                let result_hi = _mm512_xor_si512(
                    _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, matrices.m_hl),
                    _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, matrices.m_hh),
                );

                let product0 = _mm512_unpacklo_epi8(result_lo, result_hi);
                let product1 = _mm512_unpackhi_epi8(result_lo, result_hi);

                let out = factors_and_dsts[matrices.dst_idx].dst.as_mut_ptr();
                _mm512_storeu_si512(
                    out.add(offset) as *mut __m512i,
                    _mm512_xor_si512(d0, product0),
                );
                _mm512_storeu_si512(
                    out.add(offset + 64) as *mut __m512i,
                    _mm512_xor_si512(d1, product1),
                );
            }

            offset += 128;
        }
    }

    // Tail: reuse the 256-bit kernel for the remainder. factor==1 pairs were
    // already applied across the whole region above, so neutralize them here
    // (factor 0 is skipped) instead of letting the delegate XOR them twice.
    if vec_len < len {
        let mut tail = KernelBatch::<FactorDst<'_>>::new();
        tail.fill(factors_and_dsts.iter_mut().map(|fd| FactorDst {
            factor: if fd.factor == 1 { 0 } else { fd.factor },
            dst: &mut fd.dst[vec_len..],
        }));
        unsafe { mul_acc_multi_region_gfni_avx2(&mut tail, &src[vec_len..]) };
    }
}

/// Non-GFNI AVX2 multi-region kernel. Boxes without GFNI previously fell all
/// the way back to one `mul_acc_region` call per factor, redoing the source
/// deinterleave and nibble split for every destination. Hoisting both out of
/// the factor loop leaves eight `vpshufb` plus the destination
/// read-modify-write per factor per 64-byte strip.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn mul_acc_multi_region_avx2(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    use crate::x86_arch::*;

    let len = src.len();

    struct BroadcastTables {
        tables: [__m256i; 8],
        factor: u16,
        dst_idx: usize,
    }

    let mut all_tables = KernelBatch::<BroadcastTables>::new();
    all_tables.fill(
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor != 0 && fd.factor != 1)
            .map(|(idx, fd)| {
                let tables = precompute_mul_tables(fd.factor);
                let load_table = |i: usize| unsafe {
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(
                        tables.tables[i].as_ptr() as *const __m128i
                    ))
                };
                BroadcastTables {
                    tables: [
                        load_table(0),
                        load_table(1),
                        load_table(2),
                        load_table(3),
                        load_table(4),
                        load_table(5),
                        load_table(6),
                        load_table(7),
                    ],
                    factor: tables.factor,
                    dst_idx: idx,
                }
            }),
    );

    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    if all_tables.is_empty() {
        return;
    }

    unsafe {
        let mask_0f = _mm256_set1_epi8(0x0F);
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        let mut offset = 0usize;
        while offset + 64 <= len {
            let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
            let s1 = _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);

            let a = _mm256_shuffle_epi8(s0, deint_pair);
            let b = _mm256_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm256_unpacklo_epi64(a, b);
            let hi_bytes = _mm256_unpackhi_epi64(a, b);

            // Nibble split is factor-independent: hoist it out of the loop
            // below so every destination reuses the same four indices.
            let lo_n0 = _mm256_and_si256(lo_bytes, mask_0f);
            let lo_n1 = _mm256_and_si256(_mm256_srli_epi16(lo_bytes, 4), mask_0f);
            let hi_n0 = _mm256_and_si256(hi_bytes, mask_0f);
            let hi_n1 = _mm256_and_si256(_mm256_srli_epi16(hi_bytes, 4), mask_0f);

            for tables in &all_tables {
                let dst_ptr = factors_and_dsts[tables.dst_idx].dst.as_ptr();
                let d0 = _mm256_loadu_si256(dst_ptr.add(offset) as *const __m256i);
                let d1 = _mm256_loadu_si256(dst_ptr.add(offset + 32) as *const __m256i);

                let result_lo = _mm256_xor_si256(
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables.tables[0], lo_n0),
                        _mm256_shuffle_epi8(tables.tables[2], lo_n1),
                    ),
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables.tables[4], hi_n0),
                        _mm256_shuffle_epi8(tables.tables[6], hi_n1),
                    ),
                );
                let result_hi = _mm256_xor_si256(
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables.tables[1], lo_n0),
                        _mm256_shuffle_epi8(tables.tables[3], lo_n1),
                    ),
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables.tables[5], hi_n0),
                        _mm256_shuffle_epi8(tables.tables[7], hi_n1),
                    ),
                );

                let product0 = _mm256_unpacklo_epi8(result_lo, result_hi);
                let product1 = _mm256_unpackhi_epi8(result_lo, result_hi);

                let out = factors_and_dsts[tables.dst_idx].dst.as_mut_ptr();
                _mm256_storeu_si256(
                    out.add(offset) as *mut __m256i,
                    _mm256_xor_si256(d0, product0),
                );
                _mm256_storeu_si256(
                    out.add(offset + 32) as *mut __m256i,
                    _mm256_xor_si256(d1, product1),
                );
            }

            offset += 64;
        }

        if offset < len {
            for tables in &all_tables {
                mul_acc_region_scalar(
                    tables.factor,
                    &src[offset..],
                    &mut factors_and_dsts[tables.dst_idx].dst[offset..],
                );
            }
        }
    }
}

/// Non-GFNI AVX-512 multi-region kernel: the width-doubled twin of
/// [`mul_acc_multi_region_avx2`], mirroring the grouped-input ladder's
/// non-GFNI 512-bit arm.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw,avx512vl")]
unsafe fn mul_acc_multi_region_avx512(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    use crate::x86_arch::*;

    let len = src.len();

    struct BroadcastTables {
        tables: [__m512i; 8],
        dst_idx: usize,
    }

    let mut all_tables = KernelBatch::<BroadcastTables>::new();
    all_tables.fill(
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor != 0 && fd.factor != 1)
            .map(|(idx, fd)| {
                let tables = precompute_mul_tables(fd.factor);
                let load_table = |i: usize| unsafe {
                    _mm512_broadcast_i32x4(_mm_loadu_si128(
                        tables.tables[i].as_ptr() as *const __m128i
                    ))
                };
                BroadcastTables {
                    tables: [
                        load_table(0),
                        load_table(1),
                        load_table(2),
                        load_table(3),
                        load_table(4),
                        load_table(5),
                        load_table(6),
                        load_table(7),
                    ],
                    dst_idx: idx,
                }
            }),
    );

    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    if all_tables.is_empty() {
        return;
    }

    let vec_len = len & !127;
    unsafe {
        let mask_0f = _mm512_set1_epi8(0x0F);
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        let mut offset = 0usize;
        while offset < vec_len {
            let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
            let s1 = _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);

            let a = _mm512_shuffle_epi8(s0, deint_pair);
            let b = _mm512_shuffle_epi8(s1, deint_pair);
            let lo_bytes = _mm512_unpacklo_epi64(a, b);
            let hi_bytes = _mm512_unpackhi_epi64(a, b);

            let lo_n0 = _mm512_and_si512(lo_bytes, mask_0f);
            let lo_n1 = _mm512_and_si512(_mm512_srli_epi16::<4>(lo_bytes), mask_0f);
            let hi_n0 = _mm512_and_si512(hi_bytes, mask_0f);
            let hi_n1 = _mm512_and_si512(_mm512_srli_epi16::<4>(hi_bytes), mask_0f);

            for tables in &all_tables {
                let dst_ptr = factors_and_dsts[tables.dst_idx].dst.as_ptr();
                let d0 = _mm512_loadu_si512(dst_ptr.add(offset) as *const __m512i);
                let d1 = _mm512_loadu_si512(dst_ptr.add(offset + 64) as *const __m512i);

                // Four lookups per plane reduce in two ops: one fused 3-way
                // ternary-logic XOR plus a plain XOR for the fourth term.
                let result_lo = _mm512_xor_si512(
                    _mm512_ternarylogic_epi64::<0x96>(
                        _mm512_shuffle_epi8(tables.tables[0], lo_n0),
                        _mm512_shuffle_epi8(tables.tables[2], lo_n1),
                        _mm512_shuffle_epi8(tables.tables[4], hi_n0),
                    ),
                    _mm512_shuffle_epi8(tables.tables[6], hi_n1),
                );
                let result_hi = _mm512_xor_si512(
                    _mm512_ternarylogic_epi64::<0x96>(
                        _mm512_shuffle_epi8(tables.tables[1], lo_n0),
                        _mm512_shuffle_epi8(tables.tables[3], lo_n1),
                        _mm512_shuffle_epi8(tables.tables[5], hi_n0),
                    ),
                    _mm512_shuffle_epi8(tables.tables[7], hi_n1),
                );

                let product0 = _mm512_unpacklo_epi8(result_lo, result_hi);
                let product1 = _mm512_unpackhi_epi8(result_lo, result_hi);

                let out = factors_and_dsts[tables.dst_idx].dst.as_mut_ptr();
                _mm512_storeu_si512(
                    out.add(offset) as *mut __m512i,
                    _mm512_xor_si512(d0, product0),
                );
                _mm512_storeu_si512(
                    out.add(offset + 64) as *mut __m512i,
                    _mm512_xor_si512(d1, product1),
                );
            }

            offset += 128;
        }
    }

    if vec_len < len {
        let mut tail = KernelBatch::<FactorDst<'_>>::new();
        tail.fill(factors_and_dsts.iter_mut().map(|fd| FactorDst {
            factor: if fd.factor == 1 { 0 } else { fd.factor },
            dst: &mut fd.dst[vec_len..],
        }));
        unsafe { mul_acc_multi_region_avx2(&mut tail, &src[vec_len..]) };
    }
}

// ---------------------------------------------------------------------------
// Grouped-input GFNI + AVX2 kernel
//
// Keeps one destination chunk hot in registers while accumulating multiple
// source regions into it instead of repeatedly issuing single-input updates
// against the same destination buffer.
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_acc_input_batch_gfni_avx2(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        m_ll: __m256i,
        m_lh: __m256i,
        m_hl: __m256i,
        m_hh: __m256i,
        factor: u16,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor == 1)
            .map(|fs| fs.src),
    );

    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor != 0 && fs.factor != 1)
            .map(|fs| {
                let matrices = precompute_affine_matrices(fs.factor);
                PreparedInput {
                    m_ll: _mm256_set1_epi64x(matrices.m_ll as i64),
                    m_lh: _mm256_set1_epi64x(matrices.m_lh as i64),
                    m_hl: _mm256_set1_epi64x(matrices.m_hl as i64),
                    m_hh: _mm256_set1_epi64x(matrices.m_hh as i64),
                    factor: matrices.factor,
                    src: fs.src,
                }
            }),
    );

    unsafe {
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Sources are walked in small groups, one full destination pass per
        // group: bounding the concurrent read streams keeps them within the
        // core's line-fill buffers. A single pass over a large batch turns
        // into 60+ interleaved streams and stalls on L1 misses.
        let vec_len = len & !63;
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 64 <= vec_len {
                let mut acc0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
                let mut acc1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
                        let s1 =
                            _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);
                        acc0 = _mm256_xor_si256(acc0, s0);
                        acc1 = _mm256_xor_si256(acc1, s1);
                    }
                }

                // The accumulator is split into byte planes once per chunk
                // and the products XOR into the planes; the chunk is
                // re-interleaved once before the store. That drops the two
                // byte unpacks the merge cost per source.
                let a = _mm256_shuffle_epi8(acc0, deint_pair);
                let b = _mm256_shuffle_epi8(acc1, deint_pair);
                let mut acc_lo = _mm256_unpacklo_epi64(a, b);
                let mut acc_hi = _mm256_unpackhi_epi64(a, b);

                for input in group {
                    let s0 = _mm256_loadu_si256(input.src.as_ptr().add(offset) as *const __m256i);
                    let s1 =
                        _mm256_loadu_si256(input.src.as_ptr().add(offset + 32) as *const __m256i);

                    // Full-width pair deinterleave (see `mul_acc_region_gfni_avx2`).
                    let a = _mm256_shuffle_epi8(s0, deint_pair);
                    let b = _mm256_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm256_unpacklo_epi64(a, b);
                    let hi_bytes = _mm256_unpackhi_epi64(a, b);

                    let result_lo = _mm256_xor_si256(
                        _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_ll),
                        _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_lh),
                    );
                    let result_hi = _mm256_xor_si256(
                        _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_hl),
                        _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_hh),
                    );

                    acc_lo = _mm256_xor_si256(acc_lo, result_lo);
                    acc_hi = _mm256_xor_si256(acc_hi, result_hi);
                }

                _mm256_storeu_si256(
                    dst.as_mut_ptr().add(offset) as *mut __m256i,
                    _mm256_unpacklo_epi8(acc_lo, acc_hi),
                );
                _mm256_storeu_si256(
                    dst.as_mut_ptr().add(offset + 32) as *mut __m256i,
                    _mm256_unpackhi_epi8(acc_lo, acc_hi),
                );
                offset += 64;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }

        let offset = vec_len;
        if offset < len {
            let tail = &mut dst[offset..];
            for src in &xor_inputs {
                for (d, s) in tail.iter_mut().zip(src[offset..].iter()) {
                    *d ^= *s;
                }
            }
            for input in &prepared {
                mul_acc_region_scalar(input.factor, &input.src[offset..], tail);
            }
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_acc_input_batch_gfni_avx2_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        m_ll: __m256i,
        m_lh: __m256i,
        m_hl: __m256i,
        m_hh: __m256i,
        factor: u16,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.prepared.factor == 1)
            .map(|fs| fs.src),
    );

    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter_map(|fs| match fs.prepared.x86.as_ref() {
                Some(PreparedX86Factor::Gfni(matrices)) => Some(PreparedInput {
                    m_ll: _mm256_set1_epi64x(matrices.m_ll as i64),
                    m_lh: _mm256_set1_epi64x(matrices.m_lh as i64),
                    m_hl: _mm256_set1_epi64x(matrices.m_hl as i64),
                    m_hh: _mm256_set1_epi64x(matrices.m_hh as i64),
                    factor: matrices.factor,
                    src: fs.src,
                }),
                _ => None,
            }),
    );

    unsafe {
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Sources are walked in small groups, one full destination pass per
        // group: bounding the concurrent read streams keeps them within the
        // core's line-fill buffers. A single pass over a large batch turns
        // into 60+ interleaved streams and stalls on L1 misses.
        let vec_len = len & !63;
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 64 <= vec_len {
                let mut acc0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
                let mut acc1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
                        let s1 =
                            _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);
                        acc0 = _mm256_xor_si256(acc0, s0);
                        acc1 = _mm256_xor_si256(acc1, s1);
                    }
                }

                // The accumulator is split into byte planes once per chunk
                // and the products XOR into the planes; the chunk is
                // re-interleaved once before the store. That drops the two
                // byte unpacks the merge cost per source.
                let a = _mm256_shuffle_epi8(acc0, deint_pair);
                let b = _mm256_shuffle_epi8(acc1, deint_pair);
                let mut acc_lo = _mm256_unpacklo_epi64(a, b);
                let mut acc_hi = _mm256_unpackhi_epi64(a, b);

                for input in group {
                    let s0 = _mm256_loadu_si256(input.src.as_ptr().add(offset) as *const __m256i);
                    let s1 =
                        _mm256_loadu_si256(input.src.as_ptr().add(offset + 32) as *const __m256i);

                    // Full-width pair deinterleave (see `mul_acc_region_gfni_avx2`).
                    let a = _mm256_shuffle_epi8(s0, deint_pair);
                    let b = _mm256_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm256_unpacklo_epi64(a, b);
                    let hi_bytes = _mm256_unpackhi_epi64(a, b);

                    let result_lo = _mm256_xor_si256(
                        _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_ll),
                        _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_lh),
                    );
                    let result_hi = _mm256_xor_si256(
                        _mm256_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_hl),
                        _mm256_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_hh),
                    );

                    acc_lo = _mm256_xor_si256(acc_lo, result_lo);
                    acc_hi = _mm256_xor_si256(acc_hi, result_hi);
                }

                _mm256_storeu_si256(
                    dst.as_mut_ptr().add(offset) as *mut __m256i,
                    _mm256_unpacklo_epi8(acc_lo, acc_hi),
                );
                _mm256_storeu_si256(
                    dst.as_mut_ptr().add(offset + 32) as *mut __m256i,
                    _mm256_unpackhi_epi8(acc_lo, acc_hi),
                );
                offset += 64;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }

        let offset = vec_len;
        if offset < len {
            let tail = &mut dst[offset..];
            for src in &xor_inputs {
                for (d, s) in tail.iter_mut().zip(src[offset..].iter()) {
                    *d ^= *s;
                }
            }
            for input in &prepared {
                mul_acc_region_scalar(input.factor, &input.src[offset..], tail);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Grouped-input GFNI + AVX-512 kernel
//
// 512-bit counterpart to the GFNI+AVX2 grouped-input path: each 128-byte dst
// strip is loaded and stored once while every prepared source in the batch
// is multiplied into it, with the full-width pair deinterleave of
// `mul_acc_input_batch_avx512_prepared` so all gf2p8affineqb lanes carry
// data.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl")]
unsafe fn mul_acc_input_batch_gfni_avx512_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        m_ll: __m512i,
        m_lh: __m512i,
        m_hl: __m512i,
        m_hh: __m512i,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.prepared.factor == 1)
            .map(|fs| fs.src),
    );

    // Prepared factors must be the GFNI flavor on this path (the dispatchers
    // guarantee it on-machine). A foreign Avx2-flavored factor would be
    // filtered out here AND by the AVX2 tail delegate below (whose vector
    // loop and scalar tail both iterate a Gfni-filtered list), so its entire
    // contribution would silently vanish from the result.
    debug_assert!(
        factors_and_srcs.iter().all(|fs| matches!(
            fs.prepared.x86.as_ref(),
            None | Some(PreparedX86Factor::Gfni(_))
        )),
        "gfni avx512 batch requires GFNI-flavored prepared factors"
    );
    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter_map(|fs| match fs.prepared.x86.as_ref() {
                Some(PreparedX86Factor::Gfni(matrices)) => Some(PreparedInput {
                    m_ll: _mm512_set1_epi64(matrices.m_ll as i64),
                    m_lh: _mm512_set1_epi64(matrices.m_lh as i64),
                    m_hl: _mm512_set1_epi64(matrices.m_hl as i64),
                    m_hh: _mm512_set1_epi64(matrices.m_hh as i64),
                    src: fs.src,
                }),
                _ => None,
            }),
    );

    let vec_len = len & !127;
    unsafe {
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Same source-group blocking as the 256-bit kernel: bound the
        // concurrent read streams per destination pass.
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 128 <= vec_len {
                let mut acc0 = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
                let mut acc1 = _mm512_loadu_si512(dst.as_ptr().add(offset + 64) as *const __m512i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
                        let s1 =
                            _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);
                        acc0 = _mm512_xor_si512(acc0, s0);
                        acc1 = _mm512_xor_si512(acc1, s1);
                    }
                }

                for input in group {
                    let s0 = _mm512_loadu_si512(input.src.as_ptr().add(offset) as *const __m512i);
                    let s1 =
                        _mm512_loadu_si512(input.src.as_ptr().add(offset + 64) as *const __m512i);

                    // Full-width pair deinterleave — 4-lane word trace (zmm
                    // 128-bit lanes L0..L3; word w[i] = le u16 at strip byte
                    // 2i, so the 128-byte strip holds w[0..64)):
                    //   s0 = strip[0..64):   lane Lk = words w[8k..8k+8)
                    //   s1 = strip[64..128): lane Lk = words w[32+8k..32+8k+8)
                    //   a = shuffle(s0, deint_pair):
                    //     lane Lk = [lo(w[8k..8k+8)) | hi(w[8k..8k+8))]
                    //   b = shuffle(s1, deint_pair):
                    //     lane Lk = [lo(w[32+8k..)) | hi(w[32+8k..))]
                    //   lo_bytes = unpacklo_epi64(a, b):
                    //     lane Lk = [lo of s0's Lk words | lo of s1's Lk words]
                    //   hi_bytes = unpackhi_epi64(a, b): same with hi bytes.
                    //   gf2p8affineqb transforms bytes in place (the matrix is
                    //   broadcast to every qword), so result_lo/result_hi keep
                    //   that byte→word placement; then
                    //   unpacklo_epi8(result_lo, result_hi):
                    //     lane Lk = product words w[8k..8k+8) re-interleaved
                    //     → acc0 (dst strip bytes [0..64))
                    //   unpackhi_epi8(result_lo, result_hi):
                    //     lane Lk = product words w[32+8k..32+8k+8)
                    //     → acc1 (dst strip bytes [64..128)).
                    let a = _mm512_shuffle_epi8(s0, deint_pair);
                    let b = _mm512_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm512_unpacklo_epi64(a, b);
                    let hi_bytes = _mm512_unpackhi_epi64(a, b);

                    let result_lo = _mm512_xor_si512(
                        _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_ll),
                        _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_lh),
                    );
                    let result_hi = _mm512_xor_si512(
                        _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, input.m_hl),
                        _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, input.m_hh),
                    );

                    acc0 = _mm512_xor_si512(acc0, _mm512_unpacklo_epi8(result_lo, result_hi));
                    acc1 = _mm512_xor_si512(acc1, _mm512_unpackhi_epi8(result_lo, result_hi));
                }

                _mm512_storeu_si512(dst.as_mut_ptr().add(offset) as *mut __m512i, acc0);
                _mm512_storeu_si512(dst.as_mut_ptr().add(offset + 64) as *mut __m512i, acc1);
                offset += 128;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }
    }

    // Tail: reuse the 256-bit prepared kernel for the remainder.
    if vec_len < len {
        let mut tail_srcs = KernelBatch::<PreparedFactorSrc<'_>>::new();
        tail_srcs.fill(factors_and_srcs.iter().map(|fs| PreparedFactorSrc {
            prepared: fs.prepared,
            src: &fs.src[vec_len..],
        }));
        unsafe { mul_acc_input_batch_gfni_avx2_prepared(&mut dst[vec_len..], &tail_srcs) };
    }
}

// ---------------------------------------------------------------------------
// Grouped-input GFNI + AVX-512 + VBMI planar kernel
//
// Same contract as `mul_acc_input_batch_gfni_avx512_prepared`, with the
// destination strip held in byte planes for the whole source loop. The
// interleaved kernel splits every source into low/high byte planes (two
// vpshufb plus two qword unpacks), multiplies, and re-interleaves the product
// into the accumulator (two byte unpacks): six shuffle-port µops per source
// next to four gf2p8affineqb. Here the accumulator is split once per strip,
// each source is split with two VBMI byte permutes straight from its two
// 64-byte loads, the four affine products XOR into the planes, and the planes
// are re-interleaved once before the store: two shuffle-port µops per source.
// The matrices stay as qwords in the prepared list so the affine instructions
// take them as embedded-broadcast memory operands (8 bytes per load, not 64).
//
// Byte planes: `lo[i]` is byte `2i` of the 128-byte strip, the low byte of
// word `i`; `hi[i]` is byte `2i + 1`. The affine transform works per byte, so
// a planar product keeps its word placement and `acc0 = interleave(lo[0..32),
// hi[0..32))`, `acc1 = interleave(lo[32..64), hi[32..64))` restore the strip.
// ---------------------------------------------------------------------------

/// Byte-permute indices for `_mm512_permutex2var_epi8(a, idx, b)` over the
/// two halves of a 128-byte strip: index `2i` / `2i + 1` (bit 6 selecting
/// `b`) gathers word `i`'s low / high byte into plane position `i`.
#[cfg(target_arch = "x86_64")]
const PLANE_INDEX: [[u8; 64]; 2] = {
    let mut idx = [[0u8; 64]; 2];
    let mut i = 0;
    while i < 64 {
        idx[0][i] = (2 * i) as u8;
        idx[1][i] = (2 * i + 1) as u8;
        i += 1;
    }
    idx
};

/// Byte-permute indices restoring strip half `h` from the planes
/// (`a = lo`, `b = hi`): position `2i` takes `lo[32h + i]`, position `2i + 1`
/// takes `hi[32h + i]`.
#[cfg(target_arch = "x86_64")]
const MERGE_INDEX: [[u8; 64]; 2] = {
    let mut idx = [[0u8; 64]; 2];
    let mut h = 0;
    while h < 2 {
        let mut i = 0;
        while i < 32 {
            idx[h][2 * i] = (32 * h + i) as u8;
            idx[h][2 * i + 1] = (64 + 32 * h + i) as u8;
            i += 1;
        }
        h += 1;
    }
    idx
};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl,avx512vbmi")]
unsafe fn mul_acc_input_batch_gfni_avx512vbmi_prepared<const PREFETCH: usize>(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    use crate::x86_arch::*;

    let len = dst.len();

    /// Matrices as qwords, broadcast at the use site so the affine
    /// instruction loads eight bytes per operand.
    struct PreparedInput<'a> {
        m_ll: i64,
        m_lh: i64,
        m_hl: i64,
        m_hh: i64,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.prepared.factor == 1)
            .map(|fs| fs.src),
    );

    // Same flavor contract as the interleaved kernel: a foreign Avx2-flavored
    // factor would vanish from both this loop and the AVX2 tail delegate.
    debug_assert!(
        factors_and_srcs.iter().all(|fs| matches!(
            fs.prepared.x86.as_ref(),
            None | Some(PreparedX86Factor::Gfni(_))
        )),
        "gfni avx512vbmi batch requires GFNI-flavored prepared factors"
    );
    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter_map(|fs| match fs.prepared.x86.as_ref() {
                Some(PreparedX86Factor::Gfni(matrices)) => Some(PreparedInput {
                    m_ll: matrices.m_ll as i64,
                    m_lh: matrices.m_lh as i64,
                    m_hl: matrices.m_hl as i64,
                    m_hh: matrices.m_hh as i64,
                    src: fs.src,
                }),
                _ => None,
            }),
    );

    let vec_len = len & !127;
    unsafe {
        let idx_lo = _mm512_loadu_si512(PLANE_INDEX[0].as_ptr() as *const __m512i);
        let idx_hi = _mm512_loadu_si512(PLANE_INDEX[1].as_ptr() as *const __m512i);
        let idx_first = _mm512_loadu_si512(MERGE_INDEX[0].as_ptr() as *const __m512i);
        let idx_second = _mm512_loadu_si512(MERGE_INDEX[1].as_ptr() as *const __m512i);

        // Same source-group blocking as the interleaved kernels: bound the
        // concurrent read streams per destination pass. Eight was measured
        // against four and sixteen on Zen 4 and Sapphire Rapids at one
        // worker: four costs 4% of create on Zen 4 and ties on Sapphire
        // Rapids, sixteen costs 50% on Zen 4 (the sixteen streams overrun its
        // 32 KiB L1) and 4% on Sapphire Rapids.
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 128 <= vec_len {
                let mut acc0 = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
                let mut acc1 = _mm512_loadu_si512(dst.as_ptr().add(offset + 64) as *const __m512i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
                        let s1 =
                            _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);
                        acc0 = _mm512_xor_si512(acc0, s0);
                        acc1 = _mm512_xor_si512(acc1, s1);
                    }
                }

                // Split the strip once; every product lands in the planes.
                let mut acc_lo = _mm512_permutex2var_epi8(acc0, idx_lo, acc1);
                let mut acc_hi = _mm512_permutex2var_epi8(acc0, idx_hi, acc1);

                for input in group {
                    // See `VBMI_PREFETCH_BYTES`. A hint past the slice is
                    // architecturally harmless, and the wrapping arithmetic
                    // keeps the pointer unused.
                    if PREFETCH > 0 {
                        let ahead = input.src.as_ptr().wrapping_add(offset + PREFETCH);
                        _mm_prefetch::<_MM_HINT_T0>(ahead as *const i8);
                        _mm_prefetch::<_MM_HINT_T0>(ahead.wrapping_add(64) as *const i8);
                    }
                    let s0 = _mm512_loadu_si512(input.src.as_ptr().add(offset) as *const __m512i);
                    let s1 =
                        _mm512_loadu_si512(input.src.as_ptr().add(offset + 64) as *const __m512i);
                    let lo_bytes = _mm512_permutex2var_epi8(s0, idx_lo, s1);
                    let hi_bytes = _mm512_permutex2var_epi8(s0, idx_hi, s1);

                    let result_lo = _mm512_xor_si512(
                        _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, _mm512_set1_epi64(input.m_ll)),
                        _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, _mm512_set1_epi64(input.m_lh)),
                    );
                    let result_hi = _mm512_xor_si512(
                        _mm512_gf2p8affine_epi64_epi8::<0>(lo_bytes, _mm512_set1_epi64(input.m_hl)),
                        _mm512_gf2p8affine_epi64_epi8::<0>(hi_bytes, _mm512_set1_epi64(input.m_hh)),
                    );
                    acc_lo = _mm512_xor_si512(acc_lo, result_lo);
                    acc_hi = _mm512_xor_si512(acc_hi, result_hi);
                }

                _mm512_storeu_si512(
                    dst.as_mut_ptr().add(offset) as *mut __m512i,
                    _mm512_permutex2var_epi8(acc_lo, idx_first, acc_hi),
                );
                _mm512_storeu_si512(
                    dst.as_mut_ptr().add(offset + 64) as *mut __m512i,
                    _mm512_permutex2var_epi8(acc_lo, idx_second, acc_hi),
                );
                offset += 128;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }
    }

    // Tail: reuse the 256-bit prepared kernel for the remainder.
    if vec_len < len {
        let mut tail_srcs = KernelBatch::<PreparedFactorSrc<'_>>::new();
        tail_srcs.fill(factors_and_srcs.iter().map(|fs| PreparedFactorSrc {
            prepared: fs.prepared,
            src: &fs.src[vec_len..],
        }));
        unsafe { mul_acc_input_batch_gfni_avx2_prepared(&mut dst[vec_len..], &tail_srcs) };
    }
}

/// The best 512-bit GFNI grouped-input kernel for this machine: the planar
/// VBMI loop where the byte permute exists (every GFNI+AVX-512 part shipped
/// so far), else the interleaved one.
///
/// # Safety
/// GFNI, AVX512BW and AVX512VL must be present; the prepared factors must be
/// GFNI-flavored.
#[cfg(target_arch = "x86_64")]
unsafe fn mul_acc_input_batch_gfni_avx512_best(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    if gfni_vbmi_batch_enabled() {
        if vbmi_prefetch_enabled() {
            unsafe {
                mul_acc_input_batch_gfni_avx512vbmi_prepared::<VBMI_PREFETCH_BYTES>(
                    dst,
                    factors_and_srcs,
                )
            }
        } else {
            unsafe { mul_acc_input_batch_gfni_avx512vbmi_prepared::<0>(dst, factors_and_srcs) }
        }
    } else {
        unsafe { mul_acc_input_batch_gfni_avx512_prepared(dst, factors_and_srcs) }
    }
}

/// A GFNI-forced prepared factor for the unprepared 512-bit entry: inside a
/// `gfni`-gated kernel the affine variant is always the right one, so skip
/// `prepare_input_factor`'s runtime feature probe.
#[cfg(any(target_arch = "x86_64", all(target_arch = "x86", test)))]
fn prepare_input_factor_gfni(factor: u16) -> PreparedInputFactor {
    PreparedInputFactor {
        factor,
        x86: (factor > 1).then(|| PreparedX86Factor::Gfni(precompute_affine_matrices(factor))),
    }
}

/// Unprepared 512-bit GFNI grouped-input entry: computes the affine matrices
/// inline (batch-setup cost, amortized over the whole region — the same
/// trade the unprepared 256-bit kernel makes) and runs the prepared kernel.
/// This is what the tiled matrix elimination's rank-k apply reaches on
/// GFNI+AVX512 hardware; without it those solves ran the 256-bit kernel.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512bw,avx512vl")]
unsafe fn mul_acc_input_batch_gfni_avx512(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    let mut prepared = KernelBatch::<PreparedInputFactor>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .map(|fs| prepare_input_factor_gfni(fs.factor)),
    );
    let mut pairs = KernelBatch::<PreparedFactorSrc<'_>>::new();
    pairs.fill(
        prepared
            .iter()
            .zip(factors_and_srcs.iter())
            .map(|(prepared, fs)| PreparedFactorSrc {
                prepared,
                src: fs.src,
            }),
    );
    unsafe { mul_acc_input_batch_gfni_avx512_best(dst, &pairs) };
}

// ---------------------------------------------------------------------------
// Grouped-input AVX2 kernel
//
// Split-nibble counterpart to the GFNI grouped-input path. This keeps x86
// machines without GFNI from falling all the way back to repeated dst
// load/store cycles for every input region. Sources stream through the same
// full-width pair deinterleave as `mul_acc_region_avx2`, so the eight lookups
// per source serve all 32 words of a 64-byte destination strip.
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn mul_acc_input_batch_avx2(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        tables: [__m256i; 8],
        factor: u16,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor == 1)
            .map(|fs| fs.src),
    );

    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor != 0 && fs.factor != 1)
            .map(|fs| {
                let tables = precompute_mul_tables(fs.factor);
                let load_table = |idx: usize| unsafe {
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(
                        tables.tables[idx].as_ptr() as *const __m128i
                    ))
                };
                PreparedInput {
                    tables: [
                        load_table(0),
                        load_table(1),
                        load_table(2),
                        load_table(3),
                        load_table(4),
                        load_table(5),
                        load_table(6),
                        load_table(7),
                    ],
                    factor: tables.factor,
                    src: fs.src,
                }
            }),
    );

    unsafe {
        let mask_0f = _mm256_set1_epi8(0x0F);
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Same source-group blocking as the GFNI kernels: bound the
        // concurrent read streams per destination pass.
        let vec_len = len & !63;
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 64 <= vec_len {
                let mut acc0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
                let mut acc1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
                        let s1 =
                            _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);
                        acc0 = _mm256_xor_si256(acc0, s0);
                        acc1 = _mm256_xor_si256(acc1, s1);
                    }
                }

                for input in group {
                    let s0 = _mm256_loadu_si256(input.src.as_ptr().add(offset) as *const __m256i);
                    let s1 =
                        _mm256_loadu_si256(input.src.as_ptr().add(offset + 32) as *const __m256i);

                    // Full-width pair deinterleave (see `mul_acc_region_avx2`).
                    let a = _mm256_shuffle_epi8(s0, deint_pair);
                    let b = _mm256_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm256_unpacklo_epi64(a, b);
                    let hi_bytes = _mm256_unpackhi_epi64(a, b);

                    let lo_n0 = _mm256_and_si256(lo_bytes, mask_0f);
                    let lo_n1 = _mm256_and_si256(_mm256_srli_epi16(lo_bytes, 4), mask_0f);
                    let hi_n0 = _mm256_and_si256(hi_bytes, mask_0f);
                    let hi_n1 = _mm256_and_si256(_mm256_srli_epi16(hi_bytes, 4), mask_0f);

                    let p0_lo = _mm256_shuffle_epi8(input.tables[0], lo_n0);
                    let p0_hi = _mm256_shuffle_epi8(input.tables[1], lo_n0);
                    let p1_lo = _mm256_shuffle_epi8(input.tables[2], lo_n1);
                    let p1_hi = _mm256_shuffle_epi8(input.tables[3], lo_n1);
                    let p2_lo = _mm256_shuffle_epi8(input.tables[4], hi_n0);
                    let p2_hi = _mm256_shuffle_epi8(input.tables[5], hi_n0);
                    let p3_lo = _mm256_shuffle_epi8(input.tables[6], hi_n1);
                    let p3_hi = _mm256_shuffle_epi8(input.tables[7], hi_n1);

                    let result_lo = _mm256_xor_si256(
                        _mm256_xor_si256(p0_lo, p1_lo),
                        _mm256_xor_si256(p2_lo, p3_lo),
                    );
                    let result_hi = _mm256_xor_si256(
                        _mm256_xor_si256(p0_hi, p1_hi),
                        _mm256_xor_si256(p2_hi, p3_hi),
                    );

                    acc0 = _mm256_xor_si256(acc0, _mm256_unpacklo_epi8(result_lo, result_hi));
                    acc1 = _mm256_xor_si256(acc1, _mm256_unpackhi_epi8(result_lo, result_hi));
                }

                _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, acc0);
                _mm256_storeu_si256(dst.as_mut_ptr().add(offset + 32) as *mut __m256i, acc1);
                offset += 64;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }
        let offset = vec_len;

        if offset < len {
            for src in &xor_inputs {
                for (d, s) in dst[offset..].iter_mut().zip(src[offset..].iter()) {
                    *d ^= *s;
                }
            }
            for input in &prepared {
                mul_acc_region_scalar(input.factor, &input.src[offset..], &mut dst[offset..]);
            }
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn mul_acc_input_batch_avx2_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        tables: [__m256i; 8],
        factor: u16,
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.prepared.factor == 1)
            .map(|fs| fs.src),
    );

    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter_map(|fs| match fs.prepared.x86.as_ref() {
                Some(PreparedX86Factor::Avx2(tables)) => {
                    let load_table = |idx: usize| unsafe {
                        _mm256_broadcastsi128_si256(_mm_loadu_si128(
                            tables.tables[idx].as_ptr() as *const __m128i
                        ))
                    };
                    Some(PreparedInput {
                        tables: [
                            load_table(0),
                            load_table(1),
                            load_table(2),
                            load_table(3),
                            load_table(4),
                            load_table(5),
                            load_table(6),
                            load_table(7),
                        ],
                        factor: tables.factor,
                        src: fs.src,
                    })
                }
                _ => None,
            }),
    );

    unsafe {
        let mask_0f = _mm256_set1_epi8(0x0F);
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm256_broadcastsi128_si256(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Same source-group blocking as the GFNI kernels: bound the
        // concurrent read streams per destination pass.
        let vec_len = len & !63;
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 64 <= vec_len {
                let mut acc0 = _mm256_loadu_si256(dst.as_ptr().add(offset) as *const __m256i);
                let mut acc1 = _mm256_loadu_si256(dst.as_ptr().add(offset + 32) as *const __m256i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm256_loadu_si256(src.as_ptr().add(offset) as *const __m256i);
                        let s1 =
                            _mm256_loadu_si256(src.as_ptr().add(offset + 32) as *const __m256i);
                        acc0 = _mm256_xor_si256(acc0, s0);
                        acc1 = _mm256_xor_si256(acc1, s1);
                    }
                }

                for input in group {
                    let s0 = _mm256_loadu_si256(input.src.as_ptr().add(offset) as *const __m256i);
                    let s1 =
                        _mm256_loadu_si256(input.src.as_ptr().add(offset + 32) as *const __m256i);

                    // Full-width pair deinterleave (see `mul_acc_region_avx2`).
                    let a = _mm256_shuffle_epi8(s0, deint_pair);
                    let b = _mm256_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm256_unpacklo_epi64(a, b);
                    let hi_bytes = _mm256_unpackhi_epi64(a, b);

                    let lo_n0 = _mm256_and_si256(lo_bytes, mask_0f);
                    let lo_n1 = _mm256_and_si256(_mm256_srli_epi16(lo_bytes, 4), mask_0f);
                    let hi_n0 = _mm256_and_si256(hi_bytes, mask_0f);
                    let hi_n1 = _mm256_and_si256(_mm256_srli_epi16(hi_bytes, 4), mask_0f);

                    let p0_lo = _mm256_shuffle_epi8(input.tables[0], lo_n0);
                    let p0_hi = _mm256_shuffle_epi8(input.tables[1], lo_n0);
                    let p1_lo = _mm256_shuffle_epi8(input.tables[2], lo_n1);
                    let p1_hi = _mm256_shuffle_epi8(input.tables[3], lo_n1);
                    let p2_lo = _mm256_shuffle_epi8(input.tables[4], hi_n0);
                    let p2_hi = _mm256_shuffle_epi8(input.tables[5], hi_n0);
                    let p3_lo = _mm256_shuffle_epi8(input.tables[6], hi_n1);
                    let p3_hi = _mm256_shuffle_epi8(input.tables[7], hi_n1);

                    let result_lo = _mm256_xor_si256(
                        _mm256_xor_si256(p0_lo, p1_lo),
                        _mm256_xor_si256(p2_lo, p3_lo),
                    );
                    let result_hi = _mm256_xor_si256(
                        _mm256_xor_si256(p0_hi, p1_hi),
                        _mm256_xor_si256(p2_hi, p3_hi),
                    );

                    acc0 = _mm256_xor_si256(acc0, _mm256_unpacklo_epi8(result_lo, result_hi));
                    acc1 = _mm256_xor_si256(acc1, _mm256_unpackhi_epi8(result_lo, result_hi));
                }

                _mm256_storeu_si256(dst.as_mut_ptr().add(offset) as *mut __m256i, acc0);
                _mm256_storeu_si256(dst.as_mut_ptr().add(offset + 32) as *mut __m256i, acc1);
                offset += 64;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }
        let offset = vec_len;

        if offset < len {
            for src in &xor_inputs {
                for (d, s) in dst[offset..].iter_mut().zip(src[offset..].iter()) {
                    *d ^= *s;
                }
            }
            for input in &prepared {
                mul_acc_region_scalar(input.factor, &input.src[offset..], &mut dst[offset..]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Grouped-input AVX-512 kernel (non-GFNI)
//
// 512-bit counterpart to the split-nibble AVX2 grouped-input path, for
// AVX-512 boxes without GFNI: same SRC_STREAM_GROUP source blocking, tables
// broadcast per 128-bit lane (as in `mul_acc_region_avx512`), and the
// full-width pair deinterleave so the eight lookups per source serve all 64
// words of a 128-byte destination strip.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw,avx512vl")]
unsafe fn mul_acc_input_batch_avx512_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    use crate::x86_arch::*;

    let len = dst.len();

    struct PreparedInput<'a> {
        tables: [__m512i; 8],
        src: &'a [u8],
    }

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.prepared.factor == 1)
            .map(|fs| fs.src),
    );

    // Prepared factors must be the split-nibble (Avx2 table) flavor on this
    // path (the dispatchers guarantee it on-machine). A foreign GFNI-flavored
    // factor would be filtered out here AND by the AVX2 tail delegate below
    // (whose vector loop and scalar tail both iterate an Avx2-filtered list),
    // so its entire contribution would silently vanish from the result.
    debug_assert!(
        factors_and_srcs.iter().all(|fs| matches!(
            fs.prepared.x86.as_ref(),
            None | Some(PreparedX86Factor::Avx2(_))
        )),
        "avx512 shuffle batch requires Avx2-table-flavored prepared factors"
    );
    let mut prepared = KernelBatch::<PreparedInput<'_>>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .filter_map(|fs| match fs.prepared.x86.as_ref() {
                Some(PreparedX86Factor::Avx2(tables)) => {
                    let load_table = |idx: usize| unsafe {
                        _mm512_broadcast_i32x4(_mm_loadu_si128(
                            tables.tables[idx].as_ptr() as *const __m128i
                        ))
                    };
                    Some(PreparedInput {
                        tables: [
                            load_table(0),
                            load_table(1),
                            load_table(2),
                            load_table(3),
                            load_table(4),
                            load_table(5),
                            load_table(6),
                            load_table(7),
                        ],
                        src: fs.src,
                    })
                }
                _ => None,
            }),
    );

    let vec_len = len & !127;
    unsafe {
        let mask_0f = _mm512_set1_epi8(0x0F);
        // Pair deinterleave mask (same [evens | odds] pattern in each lane).
        let deint_pair = _mm512_broadcast_i32x4(_mm_set_epi8(
            15, 13, 11, 9, 7, 5, 3, 1, 14, 12, 10, 8, 6, 4, 2, 0,
        ));

        // Same source-group blocking as the 256-bit kernel: bound the
        // concurrent read streams per destination pass.
        let mut first_pass = true;
        let mut group_start = 0usize;
        loop {
            let group_end = (group_start + SRC_STREAM_GROUP).min(prepared.len());
            let group = &prepared[group_start..group_end];

            let mut offset = 0usize;
            while offset + 128 <= vec_len {
                let mut acc0 = _mm512_loadu_si512(dst.as_ptr().add(offset) as *const __m512i);
                let mut acc1 = _mm512_loadu_si512(dst.as_ptr().add(offset + 64) as *const __m512i);

                if first_pass {
                    for src in &xor_inputs {
                        let s0 = _mm512_loadu_si512(src.as_ptr().add(offset) as *const __m512i);
                        let s1 =
                            _mm512_loadu_si512(src.as_ptr().add(offset + 64) as *const __m512i);
                        acc0 = _mm512_xor_si512(acc0, s0);
                        acc1 = _mm512_xor_si512(acc1, s1);
                    }
                }

                for input in group {
                    let s0 = _mm512_loadu_si512(input.src.as_ptr().add(offset) as *const __m512i);
                    let s1 =
                        _mm512_loadu_si512(input.src.as_ptr().add(offset + 64) as *const __m512i);

                    // Full-width pair deinterleave (see `mul_acc_region_avx512`).
                    let a = _mm512_shuffle_epi8(s0, deint_pair);
                    let b = _mm512_shuffle_epi8(s1, deint_pair);
                    let lo_bytes = _mm512_unpacklo_epi64(a, b);
                    let hi_bytes = _mm512_unpackhi_epi64(a, b);

                    let lo_n0 = _mm512_and_si512(lo_bytes, mask_0f);
                    let lo_n1 = _mm512_and_si512(_mm512_srli_epi16(lo_bytes, 4), mask_0f);
                    let hi_n0 = _mm512_and_si512(hi_bytes, mask_0f);
                    let hi_n1 = _mm512_and_si512(_mm512_srli_epi16(hi_bytes, 4), mask_0f);

                    let p0_lo = _mm512_shuffle_epi8(input.tables[0], lo_n0);
                    let p0_hi = _mm512_shuffle_epi8(input.tables[1], lo_n0);
                    let p1_lo = _mm512_shuffle_epi8(input.tables[2], lo_n1);
                    let p1_hi = _mm512_shuffle_epi8(input.tables[3], lo_n1);
                    let p2_lo = _mm512_shuffle_epi8(input.tables[4], hi_n0);
                    let p2_hi = _mm512_shuffle_epi8(input.tables[5], hi_n0);
                    let p3_lo = _mm512_shuffle_epi8(input.tables[6], hi_n1);
                    let p3_hi = _mm512_shuffle_epi8(input.tables[7], hi_n1);

                    let result_lo = _mm512_xor_si512(
                        _mm512_xor_si512(p0_lo, p1_lo),
                        _mm512_xor_si512(p2_lo, p3_lo),
                    );
                    let result_hi = _mm512_xor_si512(
                        _mm512_xor_si512(p0_hi, p1_hi),
                        _mm512_xor_si512(p2_hi, p3_hi),
                    );

                    acc0 = _mm512_xor_si512(acc0, _mm512_unpacklo_epi8(result_lo, result_hi));
                    acc1 = _mm512_xor_si512(acc1, _mm512_unpackhi_epi8(result_lo, result_hi));
                }

                _mm512_storeu_si512(dst.as_mut_ptr().add(offset) as *mut __m512i, acc0);
                _mm512_storeu_si512(dst.as_mut_ptr().add(offset + 64) as *mut __m512i, acc1);
                offset += 128;
            }

            first_pass = false;
            group_start = group_end;
            if group_start >= prepared.len() {
                break;
            }
        }
    }

    // Tail: reuse the 256-bit prepared kernel for the remainder.
    if vec_len < len {
        let mut tail_srcs = KernelBatch::<PreparedFactorSrc<'_>>::new();
        tail_srcs.fill(factors_and_srcs.iter().map(|fs| PreparedFactorSrc {
            prepared: fs.prepared,
            src: &fs.src[vec_len..],
        }));
        unsafe { mul_acc_input_batch_avx2_prepared(&mut dst[vec_len..], &tail_srcs) };
    }
}

/// An Avx2-table-forced prepared factor for the unprepared 512-bit shuffle
/// entry: inside the non-GFNI `avx512bw` kernel the split-nibble tables are
/// always the right flavor, so skip `prepare_input_factor`'s runtime feature
/// probe (which would build GFNI matrices on GFNI hardware and starve this
/// kernel — it consumes only the Avx2 table flavor).
#[cfg(any(target_arch = "x86_64", all(target_arch = "x86", test)))]
fn prepare_input_factor_shuffle(factor: u16) -> PreparedInputFactor {
    PreparedInputFactor {
        factor,
        x86: (factor > 1).then(|| PreparedX86Factor::Avx2(precompute_mul_tables(factor))),
    }
}

/// Unprepared 512-bit shuffle grouped-input entry: computes the nibble tables
/// inline (batch-setup cost, amortized over the whole region — the same trade
/// the unprepared 256-bit kernel makes) and runs the prepared kernel.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw,avx512vl")]
unsafe fn mul_acc_input_batch_avx512(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    let mut prepared = KernelBatch::<PreparedInputFactor>::new();
    prepared.fill(
        factors_and_srcs
            .iter()
            .map(|fs| prepare_input_factor_shuffle(fs.factor)),
    );
    let mut pairs = KernelBatch::<PreparedFactorSrc<'_>>::new();
    pairs.fill(
        prepared
            .iter()
            .zip(factors_and_srcs.iter())
            .map(|(prepared, fs)| PreparedFactorSrc {
                prepared,
                src: fs.src,
            }),
    );
    unsafe { mul_acc_input_batch_avx512_prepared(dst, &pairs) };
}

// ---------------------------------------------------------------------------
// Multi-region CLMUL kernel (aarch64)
//
// One source region × many (factor, dst) pairs. Karatsuba PMULL products per
// coefficient with the packed Barrett reduction shared with the input-batch
// CLMUL kernels ([`clmul_barrett_reduce`], polynomial 0x1100b). The source's
// byte planes are deinterleaved once per 32-byte block and reused across every
// destination.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn mul_acc_multi_region_clmul_body<const SHA3: bool>(
    factors_and_dsts: &mut [FactorDst<'_>],
    src: &[u8],
) {
    use std::arch::aarch64::*;

    let len = src.len();

    // factor==1 destinations are a plain XOR.
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    let mut coeffs = KernelBatch::<(ClmulBatchCoeff, usize)>::new();
    coeffs.fill(unsafe {
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor > 1)
            .map(|(idx, fd)| (clmul_batch_coeff(fd.factor), idx))
    });
    if coeffs.is_empty() {
        return;
    }

    let vec_len = len & !31;
    unsafe {
        let mut offset = 0usize;
        while offset < vec_len {
            let planes = clmul_load_planes(src.as_ptr().add(offset));
            for (coeff, dst_idx) in &coeffs {
                let r = clmul_barrett_reduce::<SHA3>(clmul_partials(planes, coeff));
                let dst = factors_and_dsts[*dst_idx].dst.as_mut_ptr().add(offset);
                let mut vb = vld2q_u8(dst as *const u8);
                vb.0 = eor3q::<SHA3>(r[0], r[1], vb.0);
                vb.1 = eor3q::<SHA3>(r[2], r[3], vb.1);
                vst2q_u8(dst, vb);
            }
            offset += 32;
        }
    }

    // Scalar tail (< one 32-byte block).
    if vec_len < len {
        for &(_, dst_idx) in &coeffs {
            let factor = factors_and_dsts[dst_idx].factor;
            mul_acc_region_scalar(
                factor,
                &src[vec_len..],
                &mut factors_and_dsts[dst_idx].dst[vec_len..],
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_multi_region_clmul(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    unsafe { mul_acc_multi_region_clmul_body::<false>(factors_and_dsts, src) }
}

/// EOR3-reduction flavor, selected when FEAT_SHA3 is detected.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_multi_region_clmul_sha3(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    unsafe { mul_acc_multi_region_clmul_body::<true>(factors_and_dsts, src) }
}

// ---------------------------------------------------------------------------
// Input-batch CLMUL kernels (aarch64)
//
// Many sources accumulate into one destination; each 32-byte block runs one
// packed Barrett reduction with polynomial 0x1100b shared by every source.
// Sharing reduction work is why CLMul overtakes VTBL shuffle for larger input
// groups.
//
// Three accumulation flavors are available:
//   - plain NEON: PMULL then EOR per partial.
//   - SHA3 non-Apple: per-source product sets merged with EOR3, two sources per
//     merge.
//   - SHA3 Apple: PMULL+EOR kept adjacent via inline asm so Apple cores fuse
//     the pair; EOR3 is not used for accumulation, though reduction still uses
//     it.
// Each pass processes at most eight sources; larger batches make additional
// passes over the destination.
// ---------------------------------------------------------------------------

/// Select the Apple SHA3 accumulation strategy at build time.
#[cfg(target_arch = "aarch64")]
const CLMUL_APPLE_FUSION: bool = cfg!(target_vendor = "apple");

/// Sources processed per narrow CLMUL pass on aarch64 — the reference
/// encoder's `CLMUL_NUM_REGIONS`, and still the shape every partial group runs.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
const CLMUL_SRC_GROUP: usize = 8;

/// Sources processed per *wide* CLMUL pass on aarch64.
///
/// A pass costs a fixed amount of work per 32-byte block regardless of how many
/// sources it carries: the destination's `LD2`/`ST2` read-modify-write, the
/// packed Barrett reduction, and the fold into the destination. On a core whose
/// vector pipes are the binding resource — Neoverse V2 runs this loop with all
/// four V pipes at ~98% occupancy and the load pipes at half — that fixed cost
/// is what to attack, because it is charged once per pass and divided by the
/// number of sources the pass carries.
///
/// Per 32-byte block at eight sources the fixed part is ~32 of the ~138 vector
/// issue slots (destination `LD2` 2 + `ST2` 4 + reduction 24 + fold 2) and each
/// source adds ~12 (`LD2` 2, the Karatsuba middle `EOR` 1, six `PMULL` 6, its
/// share of the `EOR3` merge tree 3). Sixteen sources in one pass spend
/// (32 + 16×12)/16 = 14.0 slots per source where eight spend 138/8 = 17.25.
/// The extra live coefficients spill, but a spill reload is a load-pipe uop and
/// costs no vector slot at all, so the trade pays in the resource that is not
/// binding. Partial groups keep using [`CLMUL_SRC_GROUP`], so the widths this
/// kernel already generated are untouched.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
const CLMUL_SRC_GROUP_WIDE: usize = 16;

/// Whether the input-batch dispatch may pick the CLMUL kernels. Setting
/// `RARPAR_GF16_CLMUL_BATCH=0` pins the VTBL shuffle path so the two can be
/// A/B'd without a rebuild (same escape-hatch pattern as
/// `RARPAR_GF16_FOLDED_AVX512`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
fn clmul_batch_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("RARPAR_GF16_CLMUL_BATCH").is_none_or(|v| v != "0"))
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn clmul_sha3_available() -> bool {
    std::arch::is_aarch64_feature_detected!("sha3")
}

/// Whether the Apple PMULL+EOR fusion flavor may be used.
///
/// `RARPAR_GF16_CLMUL_APPLE_FUSION=0` selects the non-Apple EOR3-merge flavor
/// instead — the one a Neoverse part runs — so that flavor can be disassembled
/// and A/B'd on Apple silicon, which also has FEAT_SHA3. Same escape-hatch
/// pattern as `RARPAR_GF16_CLMUL_BATCH`. Off Apple there is only one SHA3
/// flavor: the constant is already `false`, the check folds away, and the
/// environment is never read.
#[cfg(target_arch = "aarch64")]
fn clmul_apple_fusion_enabled() -> bool {
    if !CLMUL_APPLE_FUSION {
        return false;
    }
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED
        .get_or_init(|| std::env::var_os("RARPAR_GF16_CLMUL_APPLE_FUSION").is_none_or(|v| v != "0"))
}

/// Per-source broadcast coefficients: factor split into lo/hi bytes plus the
/// Karatsuba middle term.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct ClmulBatchCoeff {
    lo: std::arch::aarch64::poly8x16_t,
    hi: std::arch::aarch64::poly8x16_t,
    mid: std::arch::aarch64::poly8x16_t,
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_batch_coeff(factor: u16) -> ClmulBatchCoeff {
    use std::arch::aarch64::*;
    let lo = (factor & 0xFF) as u8;
    let hi = (factor >> 8) as u8;
    unsafe {
        ClmulBatchCoeff {
            lo: vdupq_n_p8(lo),
            hi: vdupq_n_p8(hi),
            mid: vdupq_n_p8(lo ^ hi),
        }
    }
}

/// Six per-block Karatsuba partial products shared with `gf_pmul`.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub(crate) struct ClmulPartials {
    pub(crate) low1: std::arch::aarch64::poly16x8_t,
    pub(crate) low2: std::arch::aarch64::poly16x8_t,
    pub(crate) mid1: std::arch::aarch64::poly16x8_t,
    pub(crate) mid2: std::arch::aarch64::poly16x8_t,
    pub(crate) high1: std::arch::aarch64::poly16x8_t,
    pub(crate) high2: std::arch::aarch64::poly16x8_t,
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn veorq_p16x(
    a: std::arch::aarch64::poly16x8_t,
    b: std::arch::aarch64::poly16x8_t,
) -> std::arch::aarch64::poly16x8_t {
    use std::arch::aarch64::*;
    unsafe {
        vreinterpretq_p16_u16(veorq_u16(
            vreinterpretq_u16_p16(a),
            vreinterpretq_u16_p16(b),
        ))
    }
}

/// 3-way XOR: EOR3 when the SHA3 flavor is active, paired EOR otherwise.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn eor3q<const SHA3: bool>(
    a: std::arch::aarch64::uint8x16_t,
    b: std::arch::aarch64::uint8x16_t,
    c: std::arch::aarch64::uint8x16_t,
) -> std::arch::aarch64::uint8x16_t {
    use std::arch::aarch64::*;
    unsafe {
        if SHA3 {
            veor3q_u8(a, b, c)
        } else {
            veorq_u8(a, veorq_u8(b, c))
        }
    }
}

/// A 32-byte block's deinterleaved byte planes (`vld2`): the even (lo) and
/// odd (hi) bytes of the LE u16 words, plus their XOR (the Karatsuba middle
/// operand). Shared by the input-batch and multi-region CLMUL kernels so a
/// one-src-many-dst caller can deinterleave once per block.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct ClmulSrcPlanes {
    lo: std::arch::aarch64::poly8x16_t,
    hi: std::arch::aarch64::poly8x16_t,
    mid: std::arch::aarch64::poly8x16_t,
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_load_planes(src: *const u8) -> ClmulSrcPlanes {
    use std::arch::aarch64::*;
    unsafe {
        let data = vld2q_u8(src);
        ClmulSrcPlanes {
            lo: vreinterpretq_p8_u8(data.0),
            hi: vreinterpretq_p8_u8(data.1),
            mid: vreinterpretq_p8_u8(veorq_u8(data.0, data.1)),
        }
    }
}

/// `PMULL` on the low halves, as one asm instruction.
///
/// Paired with [`pmull_high`] below; see that function for why the intrinsics
/// are not used here.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn pmull_low(
    a: std::arch::aarch64::poly8x16_t,
    b: std::arch::aarch64::poly8x16_t,
) -> std::arch::aarch64::poly16x8_t {
    use std::arch::aarch64::*;
    let result: uint16x8_t;
    unsafe {
        std::arch::asm!(
            "pmull {r:v}.8h, {a:v}.8b, {b:v}.8b",
            r = lateout(vreg) result,
            a = in(vreg) vreinterpretq_u8_p8(a),
            b = in(vreg) vreinterpretq_u8_p8(b),
            options(pure, nomem, nostack),
        );
        vreinterpretq_p16_u16(result)
    }
}

/// `PMULL2` on the high halves, as one asm instruction.
///
/// `vmull_high_p8(x, c)` looks like the obvious spelling, but every `c` here is
/// a `vdupq_n_p8` broadcast, so LLVM sees that the coefficient's high half
/// equals its low half and rewrites the multiply as `ext c,c,#8` + `pmull` —
/// two instructions where one would do, on every high product of every source
/// of every block. That is 24 extra instructions per 32-byte block on an
/// eight-source pass (measured: 191 vs the reference's 159 for the plain NEON
/// flavor). Emitting the instruction directly is how the reference kernel
/// (`parpar/gf16/gf16_clmul_neon.h`, `pmull_low`/`pmull_high`) avoids the same
/// rewrite. `lateout` lets the result share a register with an input: the
/// operands are read before the destination is written.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn pmull_high(
    a: std::arch::aarch64::poly8x16_t,
    b: std::arch::aarch64::poly8x16_t,
) -> std::arch::aarch64::poly16x8_t {
    use std::arch::aarch64::*;
    let result: uint16x8_t;
    unsafe {
        std::arch::asm!(
            "pmull2 {r:v}.8h, {a:v}.16b, {b:v}.16b",
            r = lateout(vreg) result,
            a = in(vreg) vreinterpretq_u8_p8(a),
            b = in(vreg) vreinterpretq_u8_p8(b),
            options(pure, nomem, nostack),
        );
        vreinterpretq_p16_u16(result)
    }
}

/// The six Karatsuba products of loaded planes and broadcast coefficients.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_partials(d: ClmulSrcPlanes, c: &ClmulBatchCoeff) -> ClmulPartials {
    unsafe {
        ClmulPartials {
            low1: pmull_low(d.lo, c.lo),
            low2: pmull_high(d.lo, c.lo),
            mid1: pmull_low(d.mid, c.mid),
            mid2: pmull_high(d.mid, c.mid),
            high1: pmull_low(d.hi, c.hi),
            high2: pmull_high(d.hi, c.hi),
        }
    }
}

/// Load one source's byte planes and produce its six products for a 32-byte
/// block.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_round1(src: *const u8, c: &ClmulBatchCoeff) -> ClmulPartials {
    unsafe { clmul_partials(clmul_load_planes(src), c) }
}

/// Accumulating round, plain-NEON flavor: six PMULL plus six EOR operations.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_round_acc(acc: &mut ClmulPartials, src: *const u8, c: &ClmulBatchCoeff) {
    unsafe {
        let p = clmul_round1(src, c);
        acc.low1 = veorq_p16x(acc.low1, p.low1);
        acc.low2 = veorq_p16x(acc.low2, p.low2);
        acc.mid1 = veorq_p16x(acc.mid1, p.mid1);
        acc.mid2 = veorq_p16x(acc.mid2, p.mid2);
        acc.high1 = veorq_p16x(acc.high1, p.high1);
        acc.high2 = veorq_p16x(acc.high2, p.high2);
    }
}

/// PMULL immediately followed by EOR, as one asm unit, so Apple cores fuse the
/// pair. `out` (not `lateout`) keeps the result register distinct from all
/// inputs while `sum` is still live.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn pmacl_low_fused(
    sum: std::arch::aarch64::poly16x8_t,
    a: std::arch::aarch64::poly8x16_t,
    b: std::arch::aarch64::poly8x16_t,
) -> std::arch::aarch64::poly16x8_t {
    use std::arch::aarch64::*;
    let result: uint16x8_t;
    unsafe {
        std::arch::asm!(
            "pmull {r:v}.8h, {a:v}.8b, {b:v}.8b",
            "eor {r:v}.16b, {r:v}.16b, {s:v}.16b",
            r = out(vreg) result,
            a = in(vreg) vreinterpretq_u8_p8(a),
            b = in(vreg) vreinterpretq_u8_p8(b),
            s = in(vreg) vreinterpretq_u16_p16(sum),
            options(pure, nomem, nostack),
        );
        vreinterpretq_p16_u16(result)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn pmacl_high_fused(
    sum: std::arch::aarch64::poly16x8_t,
    a: std::arch::aarch64::poly8x16_t,
    b: std::arch::aarch64::poly8x16_t,
) -> std::arch::aarch64::poly16x8_t {
    use std::arch::aarch64::*;
    let result: uint16x8_t;
    unsafe {
        std::arch::asm!(
            "pmull2 {r:v}.8h, {a:v}.16b, {b:v}.16b",
            "eor {r:v}.16b, {r:v}.16b, {s:v}.16b",
            r = out(vreg) result,
            a = in(vreg) vreinterpretq_u8_p8(a),
            b = in(vreg) vreinterpretq_u8_p8(b),
            s = in(vreg) vreinterpretq_u16_p16(sum),
            options(pure, nomem, nostack),
        );
        vreinterpretq_p16_u16(result)
    }
}

/// Accumulating round, Apple-fusion flavor.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_round_acc_fused(acc: &mut ClmulPartials, src: *const u8, c: &ClmulBatchCoeff) {
    use std::arch::aarch64::*;
    unsafe {
        let data = vld2q_u8(src);
        let d_lo = vreinterpretq_p8_u8(data.0);
        let d_hi = vreinterpretq_p8_u8(data.1);
        let d_mid = vreinterpretq_p8_u8(veorq_u8(data.0, data.1));
        acc.low1 = pmacl_low_fused(acc.low1, d_lo, c.lo);
        acc.low2 = pmacl_high_fused(acc.low2, d_lo, c.lo);
        acc.mid1 = pmacl_low_fused(acc.mid1, d_mid, c.mid);
        acc.mid2 = pmacl_high_fused(acc.mid2, d_mid, c.mid);
        acc.high1 = pmacl_low_fused(acc.high1, d_hi, c.hi);
        acc.high2 = pmacl_high_fused(acc.high2, d_hi, c.hi);
    }
}

/// Merge one source's product set into the accumulators with plain EOR.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_merge1(acc: &mut ClmulPartials, b: ClmulPartials) {
    unsafe {
        acc.low1 = veorq_p16x(acc.low1, b.low1);
        acc.low2 = veorq_p16x(acc.low2, b.low2);
        acc.mid1 = veorq_p16x(acc.mid1, b.mid1);
        acc.mid2 = veorq_p16x(acc.mid2, b.mid2);
        acc.high1 = veorq_p16x(acc.high1, b.high1);
        acc.high2 = veorq_p16x(acc.high2, b.high2);
    }
}

/// Merge two sources' product sets at once with EOR3.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_merge2<const SHA3: bool>(
    acc: &mut ClmulPartials,
    b: ClmulPartials,
    c: ClmulPartials,
) {
    use std::arch::aarch64::*;
    unsafe {
        macro_rules! m {
            ($f:ident) => {
                acc.$f = vreinterpretq_p16_u8(eor3q::<SHA3>(
                    vreinterpretq_u8_p16(acc.$f),
                    vreinterpretq_u8_p16(b.$f),
                    vreinterpretq_u8_p16(c.$f),
                ));
            };
        }
        m!(low1);
        m!(low2);
        m!(mid1);
        m!(mid2);
        m!(high1);
        m!(high2);
    }
}

/// Packed Barrett reduction for polynomial 0x1100b with first reduction
/// coefficient 0x1111a. Returns four byte-plane vectors; the block result's
/// even plane is `out[0]^out[1]` and the odd plane is `out[2]^out[3]`. The
/// `SHA3` flavor carries an extra term into the final EOR3 instead of using the
/// non-SHA3 `vqtbl1q` bit fold.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) unsafe fn clmul_barrett_reduce<const SHA3: bool>(
    p: ClmulPartials,
) -> [std::arch::aarch64::uint8x16_t; 4] {
    use std::arch::aarch64::*;
    unsafe {
        // put data in proper form
        let hib = vuzpq_u8(vreinterpretq_u8_p16(p.high1), vreinterpretq_u8_p16(p.high2));
        let lob = vuzpq_u8(vreinterpretq_u8_p16(p.low1), vreinterpretq_u8_p16(p.low2));
        // merge mid into high/low
        let midb = vuzpq_u8(vreinterpretq_u8_p16(p.mid1), vreinterpretq_u8_p16(p.mid2));
        let libytes = veorq_u8(hib.0, lob.1);
        let lob1 = eor3q::<SHA3>(libytes, lob.0, midb.0);
        let hib0 = eor3q::<SHA3>(libytes, hib.1, midb.1);

        // Barrett reduction: multiply the high half by 0x11110
        let th0 = vsriq_n_u8::<4>(vshlq_n_u8::<4>(hib.1), hib0);
        let th1 = veorq_u8(hib.1, vshrq_n_u8::<4>(hib.1));
        let th0 = eor3q::<SHA3>(th0, th1, hib0);

        // low bits of th0 are dead past this point; trim now for a shorter
        // dependency chain
        let th0_hi3 = vshrq_n_u8::<5>(th0);
        // non-SHA3: `th0_hi3 ^= th0_hi3 >> 2` in one table op; SHA3 carries
        // the `>> 2` term into the final EOR3 instead
        let (th0_hi3, th0_hi1) = if SHA3 {
            (th0_hi3, vshrq_n_u8::<2>(th0_hi3))
        } else {
            let tbl = vld1q_u8([0u8, 1, 2, 3, 5, 4, 7, 6, 0, 0, 0, 0, 0, 0, 0, 0].as_ptr());
            (vqtbl1q_u8(tbl, th0_hi3), vdupq_n_u8(0))
        };

        // 0x1a's 0x10 part is handled above; shift in the 0x8 (hib.1 holds at
        // most 7 bits, so 0x18 behaves like 0x1a here)
        let th0 = veorq_u8(th0, vshrq_n_u8::<5>(hib.1));

        // multiply by polynomial 0x100b
        let red_l = vdupq_n_p8(0x0b);
        let hib1_new = vsliq_n_u8::<4>(th0_hi3, th0);
        let th1p = vreinterpretq_u8_p8(vmulq_p8(vreinterpretq_p8_u8(th1), red_l));
        let hib0_new = vreinterpretq_u8_p8(vmulq_p8(vreinterpretq_p8_u8(th0), red_l));

        let out_high1 = if SHA3 {
            eor3q::<SHA3>(hib1_new, th0_hi1, th1p)
        } else {
            veorq_u8(hib1_new, th1p)
        };
        [lob.0, hib0_new, out_high1, lob1]
    }
}

/// Shared body for the input-batch CLMUL kernels. `SHA3` selects the EOR3
/// reduction/merge flavor; `FUSED` selects Apple's PMULL+EOR-paired
/// accumulation, where merge rotation is disabled and the final destination
/// fold stays a plain EOR pair.
///
/// Takes `(factor, src)` pairs as a cloneable iterator so both the raw and
/// prepared dispatch paths run allocation-free: sources are consumed in
/// fixed groups of [`CLMUL_SRC_GROUP`] through a stack buffer, one full pass
/// over `dst` per group.
///
/// `src_block_stride` is the distance between consecutive
/// [`INPUT_BATCH_BLOCK_BYTES`] blocks *of one source*: exactly
/// [`INPUT_BATCH_BLOCK_BYTES`] for the lane-major layout, where every source
/// is its own contiguous region, and `lanes * INPUT_BATCH_BLOCK_BYTES` for the
/// block-interleaved layout, where a whole group of sources shares one
/// contiguous stream so the pass reads *one* stream instead of `N` of them.
/// The loop pays one extra address increment per block for the general form
/// and nothing else; the arithmetic and its order are untouched.
///
/// # Safety
/// Every yielded pointer must be readable at `block * src_block_stride + k`
/// for every `block` in `0..len.div_ceil(INPUT_BATCH_BLOCK_BYTES)` and every
/// `k` in `0..min(INPUT_BATCH_BLOCK_BYTES, len - block * INPUT_BATCH_BLOCK_BYTES)`,
/// `src_block_stride` must be at least [`INPUT_BATCH_BLOCK_BYTES`], and no
/// source may alias `dst`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn mul_acc_input_batch_clmul_body<const SHA3: bool, const FUSED: bool>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (u16, *const u8)> + Clone,
    src_block_stride: usize,
) {
    let len = dst.len();
    // The public dispatchers assert this; guard direct (test/future) callers
    // too — a short src would send vld2q/tail slicing out of bounds.
    debug_assert!(len.is_multiple_of(2), "region length must be even");
    debug_assert!(
        src_block_stride >= INPUT_BATCH_BLOCK_BYTES,
        "source block stride must cover a whole block"
    );

    // factor==1 is a plain XOR; fold those up front like the other kernels.
    for (factor, src) in inputs.clone() {
        if factor == 1 {
            unsafe { xor_acc_blocked(dst, src, src_block_stride) };
        }
    }

    let vec_len = len & !31;
    let mut it = inputs.filter(|&(factor, _)| factor > 1);
    // Materialize each group into fixed-size arrays before entering the
    // block loop. Unused slots duplicate slot 0 rather than holding `None`:
    // every index the const-width body can name is then in bounds by
    // construction, so the hot loop carries no `Option` discriminant test,
    // no slice-length compare, and no panic edge — and the coefficient
    // registers stay loop-invariant instead of being re-walked out of a
    // wide `Option<(u16, ClmulBatchCoeff, &[u8])>` array each block.
    while let Some((first_factor, first_src)) = it.next() {
        let mut factors = [first_factor; CLMUL_SRC_GROUP_WIDE];
        let mut srcs = [first_src; CLMUL_SRC_GROUP_WIDE];
        let mut coeffs = [unsafe { clmul_batch_coeff(first_factor) }; CLMUL_SRC_GROUP_WIDE];
        let mut n = 1usize;
        for slot in 1..CLMUL_SRC_GROUP_WIDE {
            let Some((factor, src)) = it.next() else {
                break;
            };
            factors[slot] = factor;
            srcs[slot] = src;
            coeffs[slot] = unsafe { clmul_batch_coeff(factor) };
            n += 1;
        }

        // One straight-line body per live width, the shape the reference
        // encoder generates from `gf16_muladd_multi` (`parpar/gf16/
        // gf16_clmul_neon_base.h:54`, CLMUL_NUM_REGIONS 8): the source count is
        // a constant inside the loop, so the whole region sequence unrolls to a
        // single backedge.
        //
        // A full sixteen goes through one wide pass; anything short of that
        // splits into an eight-source pass plus a pass for the remainder, which
        // is exactly the sequence of passes this kernel made before the wide
        // body existed (grouping was by eights, so a twelve-source batch ran an
        // eight then a four). Same passes, same order, same arithmetic.
        unsafe {
            let dst_ptr = dst.as_mut_ptr();
            let stride = src_block_stride;
            if n == CLMUL_SRC_GROUP_WIDE {
                clmul_pass::<SHA3, FUSED, CLMUL_SRC_GROUP_WIDE>(
                    dst_ptr, &srcs, &coeffs, vec_len, stride,
                );
            } else if n > CLMUL_SRC_GROUP {
                clmul_pass::<SHA3, FUSED, CLMUL_SRC_GROUP>(
                    dst_ptr, &srcs, &coeffs, vec_len, stride,
                );
                clmul_pass_narrow::<SHA3, FUSED>(
                    dst_ptr,
                    &srcs[CLMUL_SRC_GROUP..],
                    &coeffs[CLMUL_SRC_GROUP..],
                    n - CLMUL_SRC_GROUP,
                    vec_len,
                    stride,
                );
            } else {
                clmul_pass_narrow::<SHA3, FUSED>(dst_ptr, &srcs, &coeffs, n, vec_len, stride);
            }
        }

        // Scalar tail (< one 32-byte block) for this group's sources. The tail
        // lies inside the last, partial block, which is contiguous in both
        // layouts — `vec_len / BLOCK` whole blocks in, at this source's stride.
        if vec_len < len {
            let tail_len = len - vec_len;
            let tail_offset = (vec_len / INPUT_BATCH_BLOCK_BYTES) * src_block_stride;
            for lane in 0..n {
                let src =
                    unsafe { std::slice::from_raw_parts(srcs[lane].add(tail_offset), tail_len) };
                mul_acc_region_scalar(factors[lane], src, &mut dst[vec_len..]);
            }
        }
    }
}

/// XOR one source region into `dst` when the source's blocks sit
/// `src_block_stride` apart. The factor-1 fold of the input-batch kernels.
///
/// # Safety
/// Same source-readability contract as [`mul_acc_input_batch_clmul_body`].
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn xor_acc_blocked(dst: &mut [u8], src: *const u8, src_block_stride: usize) {
    let len = dst.len();
    if src_block_stride == INPUT_BATCH_BLOCK_BYTES {
        // Lane-major: one contiguous run, which is the shape the loop
        // vectorizer handles best. Kept literally as it was before the
        // interleaved layout existed.
        let src = unsafe { std::slice::from_raw_parts(src, len) };
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
        return;
    }
    let mut offset = 0usize;
    let mut src_offset = 0usize;
    while offset < len {
        let take = INPUT_BATCH_BLOCK_BYTES.min(len - offset);
        let block = unsafe { std::slice::from_raw_parts(src.add(src_offset), take) };
        for (d, s) in dst[offset..offset + take].iter_mut().zip(block.iter()) {
            *d ^= *s;
        }
        offset += take;
        src_offset += src_block_stride;
    }
}

/// One CLMUL pass over `dst` for exactly `N` live sources.
///
/// `N` is a constant so the region sequence below is straight-line code: the
/// index expressions are compile-time, the `if N > k` guards fold away, and the
/// loop keeps one backedge with the coefficients hoisted into registers. That
/// is the structural half of the kernel — the arithmetic is identical to what
/// the iterator-driven shape ran, in the identical order.
///
/// `src_block_stride` advances a source by one 32-byte block: 32 for the
/// lane-major layout, `lanes * 32` for the block-interleaved one, where the
/// `N` sources of this pass are one contiguous stream.
///
/// # Safety
/// `srcs` and `coeffs` must each hold at least `N` entries, `dst` must be valid
/// for `vec_len` bytes, every `srcs[i]` for `i < N` must be valid for reading
/// 32 bytes at `block * src_block_stride` for every `block < vec_len / 32`,
/// `vec_len` must be a multiple of 32, `src_block_stride` must be at least 32,
/// and `dst` must not alias any source.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_pass<const SHA3: bool, const FUSED: bool, const N: usize>(
    dst: *mut u8,
    srcs: &[*const u8],
    coeffs: &[ClmulBatchCoeff],
    vec_len: usize,
    src_block_stride: usize,
) {
    use std::arch::aarch64::*;
    debug_assert!(srcs.len() >= N && coeffs.len() >= N);
    unsafe {
        // Slices rather than fixed-size arrays only so the wide pass and the
        // narrow tail pass can share one body; every index below is a compile-
        // time constant less than `N`, and the caller guarantees the lengths.
        macro_rules! src {
            ($idx:expr) => {
                *srcs.get_unchecked($idx)
            };
        }
        macro_rules! coeff {
            ($idx:expr) => {
                coeffs.get_unchecked($idx)
            };
        }
        // A shared byte offset, not a walking cursor per source: `LD2` has no
        // register-offset addressing mode either way, so both shapes pay one
        // address `add` per source per block, but eight loop-carried cursors
        // cost twelve `mov`s per block in register-copy traffic on the fused
        // flavor (measured 147 -> 160 instructions per block at eight
        // sources). LLVM will not fold the increments into `ld2 {..}, [x], #32`
        // from either spelling, and inline asm cannot express the consecutive
        // register pair `LD2` needs.
        //
        // Two offsets rather than one because the destination advances a block
        // at a time while the sources advance by their layout's block stride;
        // they coincide on the lane-major layout, and the second increment is
        // the whole cost of supporting both.
        let mut offset = 0usize;
        let mut src_offset = 0usize;
        while offset < vec_len {
            macro_rules! prefetch_lane {
                ($idx:expr) => {
                    if N > $idx {
                        prefetch_src_l1(src!($idx).wrapping_add(src_offset + 64));
                    }
                };
            }
            if NEON_SRC_PREFETCH {
                if src_block_stride == INPUT_BATCH_BLOCK_BYTES {
                    prefetch_lane!(0);
                    prefetch_lane!(1);
                    prefetch_lane!(2);
                    prefetch_lane!(3);
                    prefetch_lane!(4);
                    prefetch_lane!(5);
                    prefetch_lane!(6);
                    prefetch_lane!(7);
                    prefetch_lane!(8);
                    prefetch_lane!(9);
                    prefetch_lane!(10);
                    prefetch_lane!(11);
                    prefetch_lane!(12);
                    prefetch_lane!(13);
                    prefetch_lane!(14);
                    prefetch_lane!(15);
                } else {
                    // Interleaved: the `N` sources are one sequential stream,
                    // so the next block group is one hint, not `N` of them —
                    // and a sequential stream is what the hardware prefetcher
                    // is for in the first place.
                    prefetch_src_l1(src!(0).wrapping_add(src_offset + src_block_stride));
                }
            }

            let mut acc = clmul_round1(src!(0).add(src_offset), coeff!(0));
            if SHA3 && !FUSED {
                // Merge pairs through EOR3, with the odd final product taking
                // the single-product path — the same pairing the runtime loop
                // produced, unrolled. `merge_pair!(a, b)` covers the width that
                // ends on `a` too, so an even `N` folds its last source through
                // `merge_pair!(N-1, N)` with no special case.
                macro_rules! merge_pair {
                    ($a:expr, $b:expr) => {
                        if N > $b {
                            let pb = clmul_round1(src!($a).add(src_offset), coeff!($a));
                            let pc = clmul_round1(src!($b).add(src_offset), coeff!($b));
                            clmul_merge2::<SHA3>(&mut acc, pb, pc);
                        } else if N == $a + 1 {
                            let pb = clmul_round1(src!($a).add(src_offset), coeff!($a));
                            clmul_merge1(&mut acc, pb);
                        }
                    };
                }
                merge_pair!(1, 2);
                merge_pair!(3, 4);
                merge_pair!(5, 6);
                merge_pair!(7, 8);
                merge_pair!(9, 10);
                merge_pair!(11, 12);
                merge_pair!(13, 14);
                merge_pair!(15, 16);
            } else {
                macro_rules! accumulate_lane {
                    ($idx:expr) => {
                        if N > $idx {
                            if FUSED {
                                clmul_round_acc_fused(
                                    &mut acc,
                                    src!($idx).add(src_offset),
                                    coeff!($idx),
                                );
                            } else {
                                clmul_round_acc(&mut acc, src!($idx).add(src_offset), coeff!($idx));
                            }
                        }
                    };
                }
                accumulate_lane!(1);
                accumulate_lane!(2);
                accumulate_lane!(3);
                accumulate_lane!(4);
                accumulate_lane!(5);
                accumulate_lane!(6);
                accumulate_lane!(7);
                accumulate_lane!(8);
                accumulate_lane!(9);
                accumulate_lane!(10);
                accumulate_lane!(11);
                accumulate_lane!(12);
                accumulate_lane!(13);
                accumulate_lane!(14);
                accumulate_lane!(15);
            }

            let r = clmul_barrett_reduce::<SHA3>(acc);
            let block = dst.add(offset);
            let mut vb = vld2q_u8(block);
            if SHA3 && !FUSED {
                vb.0 = veor3q_u8(r[0], r[1], vb.0);
                vb.1 = veor3q_u8(r[2], r[3], vb.1);
            } else {
                vb.0 = veorq_u8(veorq_u8(r[0], r[1]), vb.0);
                vb.1 = veorq_u8(veorq_u8(r[2], r[3]), vb.1);
            }
            vst2q_u8(block, vb);

            offset += 32;
            src_offset += src_block_stride;
        }
    }
}

/// One CLMUL pass for a live width of `1..=CLMUL_SRC_GROUP`, picked at runtime.
///
/// The straight-line bodies these arms instantiate are exactly the ones the
/// kernel generated before the wide pass existed; the wide pass adds one more
/// width rather than replacing them, so a partial group still runs the
/// reference encoder's eight-region shape.
///
/// # Safety
/// As [`clmul_pass`], with `n` in `1..=CLMUL_SRC_GROUP` and `srcs`/`coeffs`
/// holding at least `n` entries.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn clmul_pass_narrow<const SHA3: bool, const FUSED: bool>(
    dst: *mut u8,
    srcs: &[*const u8],
    coeffs: &[ClmulBatchCoeff],
    n: usize,
    vec_len: usize,
    src_block_stride: usize,
) {
    let s = src_block_stride;
    unsafe {
        match n {
            1 => clmul_pass::<SHA3, FUSED, 1>(dst, srcs, coeffs, vec_len, s),
            2 => clmul_pass::<SHA3, FUSED, 2>(dst, srcs, coeffs, vec_len, s),
            3 => clmul_pass::<SHA3, FUSED, 3>(dst, srcs, coeffs, vec_len, s),
            4 => clmul_pass::<SHA3, FUSED, 4>(dst, srcs, coeffs, vec_len, s),
            5 => clmul_pass::<SHA3, FUSED, 5>(dst, srcs, coeffs, vec_len, s),
            6 => clmul_pass::<SHA3, FUSED, 6>(dst, srcs, coeffs, vec_len, s),
            7 => clmul_pass::<SHA3, FUSED, 7>(dst, srcs, coeffs, vec_len, s),
            _ => clmul_pass::<SHA3, FUSED, CLMUL_SRC_GROUP>(dst, srcs, coeffs, vec_len, s),
        }
    }
}

/// Input-batch CLMUL, plain-NEON flavor.
#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_clmul(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    unsafe {
        mul_acc_input_batch_clmul_body::<false, false>(
            dst,
            factors_and_srcs
                .iter()
                .map(|fs| (fs.factor, fs.src.as_ptr())),
            INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

/// Input-batch CLMUL, SHA3 flavor: EOR3 merges on non-Apple cores and fused
/// PMULL+EOR pairs on Apple.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_input_batch_clmul_sha3(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    unsafe {
        if CLMUL_APPLE_FUSION && !clmul_apple_fusion_enabled() {
            mul_acc_input_batch_clmul_body::<true, false>(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.factor, fs.src.as_ptr())),
                INPUT_BATCH_BLOCK_BYTES,
            )
        } else {
            mul_acc_input_batch_clmul_body::<true, CLMUL_APPLE_FUSION>(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.factor, fs.src.as_ptr())),
                INPUT_BATCH_BLOCK_BYTES,
            )
        }
    }
}

/// Prepared-path entries: identical kernels fed straight from
/// `PreparedFactorSrc` (CLMUL preparation is six broadcasts — the raw factor
/// is all it needs), avoiding any conversion allocation in the dispatcher.
#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_clmul_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    unsafe {
        mul_acc_input_batch_clmul_body::<false, false>(
            dst,
            factors_and_srcs
                .iter()
                .map(|fs| (fs.prepared.factor, fs.src.as_ptr())),
            INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_input_batch_clmul_sha3_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    unsafe {
        if CLMUL_APPLE_FUSION && !clmul_apple_fusion_enabled() {
            mul_acc_input_batch_clmul_body::<true, false>(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.prepared.factor, fs.src.as_ptr())),
                INPUT_BATCH_BLOCK_BYTES,
            )
        } else {
            mul_acc_input_batch_clmul_body::<true, CLMUL_APPLE_FUSION>(
                dst,
                factors_and_srcs
                    .iter()
                    .map(|fs| (fs.prepared.factor, fs.src.as_ptr())),
                INPUT_BATCH_BLOCK_BYTES,
            )
        }
    }
}

/// Interleaved-layout entries for the two shipping CLMUL flavors: the sources
/// of one staging group share `stream`, lane `i` starting one block in from
/// lane `i - 1`, and every lane advances by `lanes` blocks.
///
/// # Safety
/// `stream` must hold `lanes` interleaved lanes covering `dst.len()` bytes
/// each, and must not alias `dst`.
#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_clmul_interleaved(
    dst: &mut [u8],
    factors: &[PreparedInputFactor],
    stream: &[u8],
    lanes: usize,
) {
    unsafe {
        mul_acc_input_batch_clmul_body::<false, false>(
            dst,
            interleaved_lane_inputs(factors, stream),
            lanes * INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_input_batch_clmul_sha3_interleaved(
    dst: &mut [u8],
    factors: &[PreparedInputFactor],
    stream: &[u8],
    lanes: usize,
) {
    unsafe {
        if CLMUL_APPLE_FUSION && !clmul_apple_fusion_enabled() {
            mul_acc_input_batch_clmul_body::<true, false>(
                dst,
                interleaved_lane_inputs(factors, stream),
                lanes * INPUT_BATCH_BLOCK_BYTES,
            )
        } else {
            mul_acc_input_batch_clmul_body::<true, CLMUL_APPLE_FUSION>(
                dst,
                interleaved_lane_inputs(factors, stream),
                lanes * INPUT_BATCH_BLOCK_BYTES,
            )
        }
    }
}

/// `(factor, first-block pointer)` per lane of a block-interleaved group.
#[cfg(target_arch = "aarch64")]
#[inline]
fn interleaved_lane_inputs<'a>(
    factors: &'a [PreparedInputFactor],
    stream: &'a [u8],
) -> impl Iterator<Item = (u16, *const u8)> + Clone + 'a {
    let base = stream.as_ptr();
    factors.iter().enumerate().map(move |(lane, prepared)| {
        (prepared.factor, unsafe {
            base.add(lane * INPUT_BATCH_BLOCK_BYTES)
        })
    })
}

/// Test-only instantiation of the non-Apple EOR3 merge flavor so that path can
/// be validated on Apple hardware, where FEAT_SHA3 is also available.
#[cfg(all(target_arch = "aarch64", test))]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_input_batch_clmul_sha3_unfused(
    dst: &mut [u8],
    factors_and_srcs: &[FactorSrc<'_>],
) {
    unsafe {
        mul_acc_input_batch_clmul_body::<true, false>(
            dst,
            factors_and_srcs
                .iter()
                .map(|fs| (fs.factor, fs.src.as_ptr())),
            INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

/// Test-only interleaved entry for the same non-Apple EOR3 merge flavor, so
/// the layout can be compared across both layouts on that flavor too rather
/// than only on whichever one the host happens to dispatch to.
///
/// # Safety
/// Same contract as [`mul_acc_input_batch_clmul_interleaved`].
#[cfg(all(target_arch = "aarch64", test))]
#[target_feature(enable = "sha3")]
unsafe fn mul_acc_input_batch_clmul_sha3_unfused_interleaved(
    dst: &mut [u8],
    factors: &[PreparedInputFactor],
    stream: &[u8],
    lanes: usize,
) {
    unsafe {
        mul_acc_input_batch_clmul_body::<true, false>(
            dst,
            interleaved_lane_inputs(factors, stream),
            lanes * INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

// ---------------------------------------------------------------------------
// Multi-region NEON kernel (aarch64)
//
// Reads src once per 32-byte block, applies all factors to all destinations.
// The block's byte planes are deinterleaved once (`vld2q_u8`, full-width like
// the single-region kernel) and the nibble extraction is hoisted, so each
// factor costs just its 8 lookups + XOR fold per 16 words.
//
// Only serves batches with ≤2 non-trivial factors (the dispatcher hands
// larger fan-outs to the CLMUL kernels) — this is the matrix rank-1 update
// path for tiny batches.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_multi_region_neon(factors_and_dsts: &mut [FactorDst<'_>], src: &[u8]) {
    use std::arch::aarch64::*;

    let len = src.len();

    // Precompute shuffle tables for all non-zero/non-one factors.
    let mut all_tables = KernelBatch::<(MulTables, usize)>::new();
    all_tables.fill(
        factors_and_dsts
            .iter()
            .enumerate()
            .filter(|(_, fd)| fd.factor != 0 && fd.factor != 1)
            .map(|(idx, fd)| (precompute_mul_tables(fd.factor), idx)),
    );

    // Handle factor=1 (XOR-only) destinations.
    for fd in factors_and_dsts.iter_mut() {
        if fd.factor == 1 {
            for (d, s) in fd.dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    if all_tables.is_empty() {
        return;
    }

    // Pre-load all table sets into NEON registers.
    struct NeonTableSet {
        t: [uint8x16_t; 8],
        dst_idx: usize,
    }

    let mut table_sets = KernelBatch::<NeonTableSet>::new();
    table_sets.fill(unsafe {
        all_tables.iter().map(|(tables, dst_idx)| NeonTableSet {
            t: [
                vld1q_u8(tables.tables[0].as_ptr()),
                vld1q_u8(tables.tables[1].as_ptr()),
                vld1q_u8(tables.tables[2].as_ptr()),
                vld1q_u8(tables.tables[3].as_ptr()),
                vld1q_u8(tables.tables[4].as_ptr()),
                vld1q_u8(tables.tables[5].as_ptr()),
                vld1q_u8(tables.tables[6].as_ptr()),
                vld1q_u8(tables.tables[7].as_ptr()),
            ],
            dst_idx: *dst_idx,
        })
    });

    unsafe {
        let mask_0f = vdupq_n_u8(0x0F);
        let mut offset = 0usize;

        while offset + 32 <= len {
            // Deinterleave the block once (full-width byte planes), reuse the
            // nibble vectors for all factors.
            let s = vld2q_u8(src.as_ptr().add(offset));
            let lo_n0 = vandq_u8(s.0, mask_0f);
            let lo_n1 = vandq_u8(vshrq_n_u8(s.0, 4), mask_0f);
            let hi_n0 = vandq_u8(s.1, mask_0f);
            let hi_n1 = vandq_u8(vshrq_n_u8(s.1, 4), mask_0f);

            for ts in &table_sets {
                let p0_lo = vqtbl1q_u8(ts.t[0], lo_n0);
                let p0_hi = vqtbl1q_u8(ts.t[1], lo_n0);
                let p1_lo = vqtbl1q_u8(ts.t[2], lo_n1);
                let p1_hi = vqtbl1q_u8(ts.t[3], lo_n1);
                let p2_lo = vqtbl1q_u8(ts.t[4], hi_n0);
                let p2_hi = vqtbl1q_u8(ts.t[5], hi_n0);
                let p3_lo = vqtbl1q_u8(ts.t[6], hi_n1);
                let p3_hi = vqtbl1q_u8(ts.t[7], hi_n1);

                let result_lo = veorq_u8(veorq_u8(p0_lo, p1_lo), veorq_u8(p2_lo, p3_lo));
                let result_hi = veorq_u8(veorq_u8(p0_hi, p1_hi), veorq_u8(p2_hi, p3_hi));

                let dst_ptr = factors_and_dsts[ts.dst_idx].dst.as_mut_ptr().add(offset);
                let mut d = vld2q_u8(dst_ptr as *const u8);
                d.0 = veorq_u8(d.0, result_lo);
                d.1 = veorq_u8(d.1, result_hi);
                vst2q_u8(dst_ptr, d);
            }

            offset += 32;
        }

        // Scalar tail.
        if offset < len {
            for (tables, dst_idx) in &all_tables {
                mul_acc_region_scalar(
                    tables.factor,
                    &src[offset..],
                    &mut factors_and_dsts[*dst_idx].dst[offset..],
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Grouped-input NEON kernel (aarch64)
//
// Keeps the destination strip's byte planes in registers while accumulating
// multiple source regions. This is the ARM counterpart to the GFNI
// grouped-input path and avoids reloading/storing `dst` once per input
// region. Every source folds into the strip in a single destination pass —
// no SRC_STREAM_GROUP-style blocking — which stays within the line-fill
// buffers because dispatch hands batches of more than 3 sources to the CLMUL
// kernels.
// ---------------------------------------------------------------------------

/// The SVE2 grouped-input table kernel over lane-major sources, in groups
/// of [`crate::sve2::GF16_TABLE_BATCH`]. Zero factors are skipped; a
/// prepared factor lends its cached tables. It runs where the dispatch would
/// otherwise take the NEON table kernel: three sources or fewer, or every
/// batch under `RARPAR_GF16_CLMUL_BATCH=0`. Above three sources the NEON
/// CLMUL kernel stays: on Neoverse V2 it beat both this kernel and an SVE2
/// CLMUL port by 13-20%.
///
/// # Safety
/// SVE2 must be available; every source pointer must address `dst.len()`
/// readable bytes that do not overlap `dst`.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
unsafe fn mul_acc_input_batch_sve2<'a>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (u16, Option<&'a PreparedInputFactor>, *const u8)>,
) {
    use crate::sve2::GF16_TABLE_BATCH;
    let mut inputs = inputs.filter(|(factor, _, _)| *factor != 0);
    let mut sources = [std::ptr::null(); GF16_TABLE_BATCH];
    let mut tables = [[[0; 16]; 8]; GF16_TABLE_BATCH];
    loop {
        let mut count = 0;
        for (factor, prepared, source) in inputs.by_ref().take(GF16_TABLE_BATCH) {
            sources[count] = source;
            tables[count] = match prepared {
                Some(prepared) => prepared.arm_tables().tables,
                None => precompute_mul_tables(factor).tables,
            };
            count += 1;
        }
        if count == 0 {
            return;
        }
        // SAFETY: the caller's contract, for `count` sources.
        unsafe {
            crate::sve2::gf16_batch_tables(
                dst.as_mut_ptr(),
                dst.len(),
                &tables[..count],
                &sources[..count],
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_neon(dst: &mut [u8], factors_and_srcs: &[FactorSrc<'_>]) {
    use std::arch::aarch64::*;

    let len = dst.len();

    let mut xor_inputs = KernelBatch::<&[u8]>::new();
    xor_inputs.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor == 1)
            .map(|fs| fs.src),
    );

    let mut all_tables = KernelBatch::<(MulTables, &[u8])>::new();
    all_tables.fill(
        factors_and_srcs
            .iter()
            .filter(|fs| fs.factor != 0 && fs.factor != 1)
            .map(|fs| (precompute_mul_tables(fs.factor), fs.src)),
    );

    if xor_inputs.is_empty() && all_tables.is_empty() {
        return;
    }

    struct NeonInputTableSet<'a> {
        t: [uint8x16_t; 8],
        factor: u16,
        src: &'a [u8],
    }

    let mut table_sets = KernelBatch::<NeonInputTableSet<'_>>::new();
    table_sets.fill(unsafe {
        all_tables.iter().map(|(tables, src)| NeonInputTableSet {
            t: [
                vld1q_u8(tables.tables[0].as_ptr()),
                vld1q_u8(tables.tables[1].as_ptr()),
                vld1q_u8(tables.tables[2].as_ptr()),
                vld1q_u8(tables.tables[3].as_ptr()),
                vld1q_u8(tables.tables[4].as_ptr()),
                vld1q_u8(tables.tables[5].as_ptr()),
                vld1q_u8(tables.tables[6].as_ptr()),
                vld1q_u8(tables.tables[7].as_ptr()),
            ],
            factor: tables.factor,
            src,
        })
    });

    unsafe {
        let mask_0f = vdupq_n_u8(0x0F);
        let mut offset = 0usize;

        // Full-width strips (see `mul_acc_region_neon`): `vld2q_u8` loads a
        // 32-byte block directly as separated even/odd byte planes, so every
        // lane of the eight lookups carries data, and the destination
        // accumulates plane-wise with one interleaving `vst2q_u8` per strip.
        while offset + 32 <= len {
            let mut d = vld2q_u8(dst.as_ptr().add(offset));

            for src in &xor_inputs {
                let s = vld2q_u8(src.as_ptr().add(offset));
                d.0 = veorq_u8(d.0, s.0);
                d.1 = veorq_u8(d.1, s.1);
            }

            for ts in &table_sets {
                // Deinterleaving load: .0 = lo bytes of 16 words, .1 = hi.
                let s = vld2q_u8(ts.src.as_ptr().add(offset));
                let lo_n0 = vandq_u8(s.0, mask_0f);
                let lo_n1 = vandq_u8(vshrq_n_u8(s.0, 4), mask_0f);
                let hi_n0 = vandq_u8(s.1, mask_0f);
                let hi_n1 = vandq_u8(vshrq_n_u8(s.1, 4), mask_0f);

                let p0_lo = vqtbl1q_u8(ts.t[0], lo_n0);
                let p0_hi = vqtbl1q_u8(ts.t[1], lo_n0);
                let p1_lo = vqtbl1q_u8(ts.t[2], lo_n1);
                let p1_hi = vqtbl1q_u8(ts.t[3], lo_n1);
                let p2_lo = vqtbl1q_u8(ts.t[4], hi_n0);
                let p2_hi = vqtbl1q_u8(ts.t[5], hi_n0);
                let p3_lo = vqtbl1q_u8(ts.t[6], hi_n1);
                let p3_hi = vqtbl1q_u8(ts.t[7], hi_n1);

                let result_lo = veorq_u8(veorq_u8(p0_lo, p1_lo), veorq_u8(p2_lo, p3_lo));
                let result_hi = veorq_u8(veorq_u8(p0_hi, p1_hi), veorq_u8(p2_hi, p3_hi));
                d.0 = veorq_u8(d.0, result_lo);
                d.1 = veorq_u8(d.1, result_hi);
            }

            vst2q_u8(dst.as_mut_ptr().add(offset), d);
            offset += 32;
        }

        if offset < len {
            for src in &xor_inputs {
                for (d, s) in dst[offset..].iter_mut().zip(src[offset..].iter()) {
                    *d ^= *s;
                }
            }
            for ts in &table_sets {
                mul_acc_region_scalar(ts.factor, &ts.src[offset..], &mut dst[offset..]);
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_neon_prepared(
    dst: &mut [u8],
    factors_and_srcs: &[PreparedFactorSrc<'_>],
) {
    unsafe {
        mul_acc_input_batch_neon_prepared_blocked(
            dst,
            factors_and_srcs
                .iter()
                .map(|fs| (fs.prepared, fs.src.as_ptr())),
            INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

/// Interleaved-layout entry for the VTBL grouped-input kernel: what the
/// `RARPAR_GF16_CLMUL_BATCH=0` pin and batches of three or fewer live sources
/// run. Its access pattern is the CLMUL one — every source plus the
/// destination at the same block offset — so it wants the same single stream.
///
/// # Safety
/// `stream` must hold `lanes` interleaved lanes covering `dst.len()` bytes
/// each, and must not alias `dst`.
#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_neon_prepared_interleaved(
    dst: &mut [u8],
    factors: &[PreparedInputFactor],
    stream: &[u8],
    lanes: usize,
) {
    let base = stream.as_ptr();
    unsafe {
        mul_acc_input_batch_neon_prepared_blocked(
            dst,
            factors
                .iter()
                .enumerate()
                .map(|(lane, prepared)| (prepared, base.add(lane * INPUT_BATCH_BLOCK_BYTES))),
            lanes * INPUT_BATCH_BLOCK_BYTES,
        )
    }
}

/// Shared body of the VTBL grouped-input kernel over either staging layout.
///
/// # Safety
/// Same source-readability contract as [`mul_acc_input_batch_clmul_body`].
#[cfg(target_arch = "aarch64")]
unsafe fn mul_acc_input_batch_neon_prepared_blocked<'a>(
    dst: &mut [u8],
    inputs: impl Iterator<Item = (&'a PreparedInputFactor, *const u8)>,
    src_block_stride: usize,
) {
    use std::arch::aarch64::*;

    let len = dst.len();
    debug_assert!(
        src_block_stride >= INPUT_BATCH_BLOCK_BYTES,
        "source block stride must cover a whole block"
    );

    struct NeonInputTableSet {
        t: [uint8x16_t; 8],
        factor: u16,
        src: *const u8,
    }

    let mut xor_inputs: KernelBatch<*const u8> = KernelBatch::new();
    let mut table_sets: KernelBatch<NeonInputTableSet> = KernelBatch::new();
    for (prepared, src) in inputs {
        match prepared.factor {
            0 => {}
            1 => xor_inputs.push(src),
            factor => {
                let tables = prepared.arm_tables();
                table_sets.push(NeonInputTableSet {
                    t: unsafe {
                        [
                            vld1q_u8(tables.tables[0].as_ptr()),
                            vld1q_u8(tables.tables[1].as_ptr()),
                            vld1q_u8(tables.tables[2].as_ptr()),
                            vld1q_u8(tables.tables[3].as_ptr()),
                            vld1q_u8(tables.tables[4].as_ptr()),
                            vld1q_u8(tables.tables[5].as_ptr()),
                            vld1q_u8(tables.tables[6].as_ptr()),
                            vld1q_u8(tables.tables[7].as_ptr()),
                        ]
                    },
                    factor,
                    src,
                });
            }
        }
    }

    if xor_inputs.is_empty() && table_sets.is_empty() {
        return;
    }

    unsafe {
        let mask_0f = vdupq_n_u8(0x0F);
        let mut offset = 0usize;
        let mut src_offset = 0usize;

        // Full-width strips (see `mul_acc_region_neon`): `vld2q_u8` loads a
        // 32-byte block directly as separated even/odd byte planes, so every
        // lane of the eight lookups carries data, and the destination
        // accumulates plane-wise with one interleaving `vst2q_u8` per strip.
        while offset + 32 <= len {
            let mut d = vld2q_u8(dst.as_ptr().add(offset));

            for src in &xor_inputs {
                let s = vld2q_u8(src.add(src_offset));
                d.0 = veorq_u8(d.0, s.0);
                d.1 = veorq_u8(d.1, s.1);
            }

            for ts in &table_sets {
                // Deinterleaving load: .0 = lo bytes of 16 words, .1 = hi.
                let s = vld2q_u8(ts.src.add(src_offset));
                let lo_n0 = vandq_u8(s.0, mask_0f);
                let lo_n1 = vandq_u8(vshrq_n_u8(s.0, 4), mask_0f);
                let hi_n0 = vandq_u8(s.1, mask_0f);
                let hi_n1 = vandq_u8(vshrq_n_u8(s.1, 4), mask_0f);

                let p0_lo = vqtbl1q_u8(ts.t[0], lo_n0);
                let p0_hi = vqtbl1q_u8(ts.t[1], lo_n0);
                let p1_lo = vqtbl1q_u8(ts.t[2], lo_n1);
                let p1_hi = vqtbl1q_u8(ts.t[3], lo_n1);
                let p2_lo = vqtbl1q_u8(ts.t[4], hi_n0);
                let p2_hi = vqtbl1q_u8(ts.t[5], hi_n0);
                let p3_lo = vqtbl1q_u8(ts.t[6], hi_n1);
                let p3_hi = vqtbl1q_u8(ts.t[7], hi_n1);

                let result_lo = veorq_u8(veorq_u8(p0_lo, p1_lo), veorq_u8(p2_lo, p3_lo));
                let result_hi = veorq_u8(veorq_u8(p0_hi, p1_hi), veorq_u8(p2_hi, p3_hi));
                d.0 = veorq_u8(d.0, result_lo);
                d.1 = veorq_u8(d.1, result_hi);
            }

            vst2q_u8(dst.as_mut_ptr().add(offset), d);
            offset += 32;
            src_offset += src_block_stride;
        }

        if offset < len {
            // The tail is inside one block, so it is contiguous in either
            // layout; `src_offset` already names that block.
            let tail_len = len - offset;
            for src in &xor_inputs {
                let s = std::slice::from_raw_parts(src.add(src_offset), tail_len);
                for (d, s) in dst[offset..].iter_mut().zip(s.iter()) {
                    *d ^= *s;
                }
            }
            for ts in &table_sets {
                let s = std::slice::from_raw_parts(ts.src.add(src_offset), tail_len);
                mul_acc_region_scalar(ts.factor, s, &mut dst[offset..]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_batch_matches_a_vec_across_the_spill_boundary() {
        use std::rc::Rc;

        let live = Rc::new(());
        for count in [0usize, 1, 31, 32, 33, 100] {
            let mut batch = InlineBatch::<(usize, Rc<()>), 32>::new();
            batch.fill((0..count).map(|i| (i, Rc::clone(&live))));
            let expected: Vec<usize> = (0..count).collect();
            assert_eq!(batch.iter().map(|e| e.0).collect::<Vec<_>>(), expected);
            assert_eq!(batch.len(), count);
            for entry in batch.iter_mut() {
                entry.0 += 1;
            }
            assert_eq!(
                (&batch).into_iter().map(|e| e.0).sum::<usize>(),
                count * (count + 1) / 2
            );
            assert_eq!(Rc::strong_count(&live), count + 1);
            drop(batch);
            assert_eq!(Rc::strong_count(&live), 1, "count {count}");
        }
    }

    /// The AVX512BMM tier is detection-only. Its gate must read `false` on
    /// every machine — including one that advertises the feature — because the
    /// kernel behind it is `unimplemented!()`, and the region ladder must go on
    /// producing field-exact results with the arm present.
    #[test]
    fn avx512bmm_tier_is_never_selected() {
        assert!(
            !avx512bmm_enabled(),
            "AVX512BMM tier must stay unselectable until its kernel exists"
        );
        // Detection is free to answer either way; it must not drag the gate
        // open. Run the ladder to prove nothing routes into the stub.
        let src: Vec<u8> = (0..512u32).map(|b| (b % 251) as u8).collect();
        let mut reference = vec![0x3Cu8; src.len()];
        let mut got = vec![0x3Cu8; src.len()];
        mul_acc_region_scalar(0x2F1D, &src, &mut reference);
        mul_acc_region(0x2F1D, &src, &mut got);
        assert_eq!(got, reference, "region ladder diverged from the field");
        assert!(!avx512bmm_enabled(), "gate opened after detection ran");
    }

    /// Pins the CPUID coordinates AVX512BMM is advertised at: leaf
    /// `0x80000021`, `EAX` bit 23. The par2cmdline-turbo / ParPar reference
    /// reads `EBX` of the same leaf, which holds size fields rather than
    /// feature bits, so this test exists to make an "alignment" edit toward
    /// their version fail loudly.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx512bmm_cpuid_coordinates_are_pinned() {
        assert_eq!(AVX512BMM_CPUID_LEAF, 0x8000_0021);
        assert_eq!(AVX512BMM_CPUID_EAX_BIT, 23);
        assert_eq!(1u32 << AVX512BMM_CPUID_EAX_BIT, 0x0080_0000);
        // Read through a binding rather than asserting on the constant
        // directly: on hardware without BMM the gate reads `false` either way,
        // so only the constant proves the tier is still switched off.
        let implemented = AVX512BMM_TIER_IMPLEMENTED;
        assert!(
            !implemented,
            "flip AVX512BMM_TIER_IMPLEMENTED only once the kernel exists and is validated"
        );
        // Detection is cached and side-effect free.
        assert_eq!(avx512bmm_detected(), avx512bmm_detected());
    }

    /// The nibble scratch is only sound if every coefficient structure is
    /// XOR-linear in the factor. Prove it exhaustively for all 65536 factors
    /// against the from-field builders the scratch itself is made of, so the
    /// hot-path assembly can never silently diverge from field arithmetic.
    #[test]
    fn nibble_scratch_mul_tables_match_field_for_every_factor() {
        for factor in 0..=0xFFFFu16 {
            let assembled = precompute_mul_tables(factor);
            assert_eq!(assembled.factor, factor);
            assert_eq!(
                assembled.tables,
                mul_tables_from_field(factor),
                "mul tables diverge at factor {factor:#06x}"
            );
        }
    }

    #[test]
    fn nibble_scratch_affine_matrices_match_field_for_every_factor() {
        for factor in 0..=0xFFFFu16 {
            let assembled = precompute_affine_matrices(factor);
            let reference = affine_matrices_from_field(factor);
            assert_eq!(assembled.factor, factor);
            assert_eq!(
                [
                    assembled.m_ll,
                    assembled.m_lh,
                    assembled.m_hl,
                    assembled.m_hh
                ],
                reference,
                "affine matrices diverge at factor {factor:#06x}"
            );
        }
    }

    /// `precompute_shuffle2x_tables` is a pure rearrangement of the mul
    /// tables, so covering the assembled source covers it; pin the
    /// rearrangement anyway at the widths the folded kernel feeds.
    #[test]
    fn nibble_scratch_shuffle2x_tables_match_field() {
        for factor in (0..=0xFFFFu16).step_by(97) {
            let t = mul_tables_from_field(factor);
            let assembled = precompute_shuffle2x_tables(factor);
            let cat = |lo: &[u8; 16], hi: &[u8; 16]| {
                let mut o = [0u8; 32];
                o[..16].copy_from_slice(lo);
                o[16..].copy_from_slice(hi);
                o
            };
            assert_eq!(assembled.norm_lo, cat(&t[0], &t[5]));
            assert_eq!(assembled.swap_lo, cat(&t[1], &t[4]));
            assert_eq!(assembled.norm_hi, cat(&t[2], &t[7]));
            assert_eq!(assembled.swap_hi, cat(&t[3], &t[6]));
        }
    }

    #[test]
    fn scalar_matches_gf_mul_add() {
        let factor = 0x1234u16;
        let src: Vec<u8> = (0..64).collect();
        let mut dst_scalar = vec![0xABu8; 64];
        let mut dst_reference = dst_scalar.clone();

        // Reference: manual gf::mul + gf::add
        let word_count = src.len() / 2;
        for w in 0..word_count {
            let s = u16::from_le_bytes([src[w * 2], src[w * 2 + 1]]);
            let d = u16::from_le_bytes([dst_reference[w * 2], dst_reference[w * 2 + 1]]);
            let result = gf::add(d, gf::mul(s, factor));
            let bytes = result.to_le_bytes();
            dst_reference[w * 2] = bytes[0];
            dst_reference[w * 2 + 1] = bytes[1];
        }

        mul_acc_region_scalar(factor, &src, &mut dst_scalar);
        assert_eq!(dst_scalar, dst_reference);
    }

    #[test]
    fn mul_acc_region_factor_zero() {
        let src = vec![0xFF; 32];
        let mut dst = vec![0x42; 32];
        let original = dst.clone();
        mul_acc_region(0, &src, &mut dst);
        assert_eq!(dst, original, "factor=0 should be a no-op");
    }

    #[test]
    fn mul_acc_region_factor_one() {
        let src: Vec<u8> = (0..32).collect();
        let mut dst = vec![0; 32];
        mul_acc_region(1, &src, &mut dst);
        assert_eq!(dst, src, "factor=1 should XOR src into dst");
    }

    #[test]
    fn dispatched_matches_scalar_all_factors() {
        // Test a sweep of factor values, at sizes crossing the full-width
        // 64-byte (AVX2/GFNI-AVX2) and 128-byte (AVX-512) blocks; 130 walks
        // every tail width down to scalar.
        for size in [32usize, 64, 130] {
            let src: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();

            for factor in (0..=0xFFFFu16).step_by(257) {
                let mut dst_dispatched = vec![0xCDu8; size];
                let mut dst_scalar = dst_dispatched.clone();

                mul_acc_region(factor, &src, &mut dst_dispatched);
                if factor == 0 {
                    assert_eq!(dst_dispatched, dst_scalar);
                    continue;
                }
                mul_acc_region_scalar(factor, &src, &mut dst_scalar);
                assert_eq!(
                    dst_dispatched, dst_scalar,
                    "mismatch for factor={factor:#06x} size={size}"
                );
            }
        }
    }

    /// The dispatched tier against the scalar one on pseudo-random bytes at
    /// every even length up to 160 (all tails of the 16-, 32-, 64- and
    /// 128-byte kernels), unaligned starts, and factors 0, 1 and a spread.
    #[test]
    fn dispatched_matches_scalar_at_every_alignment() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let bytes: Vec<u8> = (0..512)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        for factor in [0u16, 1, 2, 3, 0x100, 0x1234, 0x8000, 0xbeef, 0xffff] {
            for offset in [0usize, 1, 3] {
                for size in (0..=160).step_by(2) {
                    let src = &bytes[offset..offset + size];
                    let start = &bytes[200 + offset..200 + offset + size];
                    let (mut dispatched, mut scalar) = (start.to_vec(), start.to_vec());
                    mul_acc_region(factor, src, &mut dispatched);
                    mul_acc_region_scalar(factor, src, &mut scalar);
                    assert_eq!(
                        dispatched, scalar,
                        "factor {factor:#06x}, offset {offset}, size {size}"
                    );
                }
            }
        }
    }

    #[test]
    fn dispatched_matches_scalar_large_buffer() {
        // Test with a buffer large enough to exercise SIMD main loop + tail.
        let factor = 0xBEEFu16;
        let src: Vec<u8> = (0..8192).map(|i| (i % 256) as u8).collect();
        let mut dst_dispatched = vec![0x55u8; 8192];
        let mut dst_scalar = dst_dispatched.clone();

        mul_acc_region(factor, &src, &mut dst_dispatched);
        mul_acc_region_scalar(factor, &src, &mut dst_scalar);
        assert_eq!(dst_dispatched, dst_scalar);
    }

    #[test]
    fn dispatched_matches_scalar_odd_sizes() {
        // Sizes that aren't multiples of 16 or 32, plus the 64- and 128-byte
        // full-width block boundaries and their straddles.
        let factor = 0x4321u16;
        for size in [2, 4, 6, 14, 18, 30, 34, 50, 62, 64, 66, 126, 128, 130] {
            let src: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
            let mut dst_dispatched = vec![0xAAu8; size];
            let mut dst_scalar = dst_dispatched.clone();

            mul_acc_region(factor, &src, &mut dst_dispatched);
            mul_acc_region_scalar(factor, &src, &mut dst_scalar);
            assert_eq!(dst_dispatched, dst_scalar, "mismatch for size={size}");
        }
    }

    #[test]
    fn affine_matrices_match_scalar() {
        // Verify the affine matrix precomputation produces correct results
        // by checking against scalar gf::mul for a range of factors.
        for factor in [2u16, 0x1234, 0xABCD, 0xFFFF, 0x8000, 0x0001] {
            let matrices = precompute_affine_matrices(factor);

            // For each possible input byte pair, verify the matrix multiplication
            // matches the scalar result.
            for input in [0u16, 1, 0xFF, 0x100, 0xFFFF, 0x1234, 0x8000, 0x5555] {
                let expected = gf::mul(factor, input);
                let in_lo = (input & 0xFF) as u8;
                let in_hi = (input >> 8) as u8;

                // Simulate gf2p8affineqb: for each output bit j,
                // output[j] = popcount(row_j AND input_byte) mod 2
                // where row_j is byte (7-j) of the matrix u64.
                // The AND operates on matching bit positions.
                let apply_matrix = |matrix: u64, byte: u8| -> u8 {
                    let mut result: u8 = 0;
                    for j in 0..8u32 {
                        let row_byte = (matrix >> ((7 - j) * 8)) as u8;
                        let dot = (row_byte & byte).count_ones() & 1;
                        result |= (dot as u8) << j;
                    }
                    result
                };

                let result_lo =
                    apply_matrix(matrices.m_ll, in_lo) ^ apply_matrix(matrices.m_lh, in_hi);
                let result_hi =
                    apply_matrix(matrices.m_hl, in_lo) ^ apply_matrix(matrices.m_hh, in_hi);
                let result = result_lo as u16 | ((result_hi as u16) << 8);

                assert_eq!(
                    result, expected,
                    "affine matrix mismatch for factor={factor:#06x}, input={input:#06x}: \
                     got {result:#06x}, expected {expected:#06x}"
                );
            }
        }
    }

    #[test]
    fn precomputed_tables_correct() {
        let factor = 0xABCDu16;
        let tables = precompute_mul_tables(factor);

        // Verify a few table entries manually.
        for nibble_val in 0u16..16 {
            let prod0 = gf::mul(factor, nibble_val);
            assert_eq!(tables.tables[0][nibble_val as usize], prod0 as u8);
            assert_eq!(tables.tables[1][nibble_val as usize], (prod0 >> 8) as u8);

            let prod2 = gf::mul(factor, nibble_val << 8);
            assert_eq!(tables.tables[4][nibble_val as usize], prod2 as u8);
            assert_eq!(tables.tables[5][nibble_val as usize], (prod2 >> 8) as u8);
        }
    }

    #[test]
    fn exhaustive_factor_sweep() {
        // Test every factor on a small buffer to ensure SIMD matches scalar.
        // 64 bytes = exactly one full-width AVX2/GFNI-AVX2 block (two
        // full-width NEON/SSSE3 blocks), so every factor exercises the
        // pair-deinterleave main loop of the dispatched kernel.
        let src: Vec<u8> = (0..64).collect();

        for factor in 2..=0xFFFFu16 {
            let mut dst_dispatched = vec![0u8; 64];
            let mut dst_scalar = vec![0u8; 64];

            mul_acc_region(factor, &src, &mut dst_dispatched);
            mul_acc_region_scalar(factor, &src, &mut dst_scalar);
            assert_eq!(
                dst_dispatched, dst_scalar,
                "mismatch for factor={factor:#06x}"
            );
        }
    }

    #[test]
    fn multi_region_matches_single_region() {
        let src: Vec<u8> = (0..256).map(|i| (i % 256) as u8).collect();
        let factors = [0x1234u16, 0xBEEF, 0x0001, 0x0000, 0xFFFF, 0x8000];

        // Compute reference with single-region calls.
        let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x55u8; 256]).collect();
        for (i, &factor) in factors.iter().enumerate() {
            mul_acc_region(factor, &src, &mut reference[i]);
        }

        // Compute with multi-region.
        let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x55u8; 256]).collect();
        {
            let mut pairs: Vec<FactorDst<'_>> = factors
                .iter()
                .zip(multi.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        }

        for (i, &factor) in factors.iter().enumerate() {
            assert_eq!(
                multi[i], reference[i],
                "multi-region mismatch for factor={factor:#06x}"
            );
        }
    }

    #[test]
    fn multi_region_large_buffer() {
        // Test with larger buffer to exercise SIMD main loop + tail.
        let src: Vec<u8> = (0..8192).map(|i| (i % 256) as u8).collect();
        let factors = [0xABCDu16, 0x1234, 0x5678];

        let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0xAAu8; 8192]).collect();
        for (i, &factor) in factors.iter().enumerate() {
            mul_acc_region(factor, &src, &mut reference[i]);
        }

        let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0xAAu8; 8192]).collect();
        {
            let mut pairs: Vec<FactorDst<'_>> = factors
                .iter()
                .zip(multi.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        }

        for (i, &factor) in factors.iter().enumerate() {
            assert_eq!(
                multi[i], reference[i],
                "multi-region large mismatch for factor={factor:#06x}"
            );
        }
    }

    /// Small-batch multi-region reference: with ≤2 non-trivial factors the
    /// aarch64 dispatcher stays on the VTBL shuffle kernel instead of CLMUL
    /// (the matrix rank-1 path), so this pins that kernel across lengths
    /// straddling its 32-byte block and the 0/1 factor edges.
    #[test]
    fn multi_region_small_batch_matches_scalar() {
        for factors in [
            vec![0x1234u16],
            vec![0x0001, 0xBEEF],
            vec![0x0000, 0x8000, 0x0001],
            vec![0xFFFF, 0x0001, 0x0000, 0x0002],
        ] {
            for &len in &[
                2usize, 16, 30, 32, 34, 62, 64, 66, 126, 128, 130, 4094, 4096,
            ] {
                let src: Vec<u8> = (0..len).map(|i| ((i * 29 + 7) % 253) as u8).collect();

                let mut reference: Vec<Vec<u8>> =
                    factors.iter().map(|_| vec![0x5Au8; len]).collect();
                for (i, &factor) in factors.iter().enumerate() {
                    mul_acc_region_scalar(factor, &src, &mut reference[i]);
                }

                let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x5Au8; len]).collect();
                {
                    let mut pairs: Vec<FactorDst<'_>> = factors
                        .iter()
                        .zip(multi.iter_mut())
                        .map(|(&factor, dst)| FactorDst {
                            factor,
                            dst: dst.as_mut_slice(),
                        })
                        .collect();
                    mul_acc_multi_region(&mut pairs, &src);
                }

                for (i, &factor) in factors.iter().enumerate() {
                    assert_eq!(
                        multi[i], reference[i],
                        "small batch mismatch len={len} factor={factor:#06x}"
                    );
                }
            }
        }
    }

    #[test]
    fn input_batch_matches_repeated_single_region() {
        let factors = [0x0001u16, 0x1234, 0x0000, 0xABCD, 0x8000];
        // Lengths cross the grouped kernels' full-width strips (64-byte
        // GFNI/AVX2, 128-byte AVX-512); 1026 leaves a 2-byte scalar tail.
        for &len in &[62usize, 64, 66, 126, 128, 130, 1026] {
            let inputs: Vec<Vec<u8>> = factors
                .iter()
                .enumerate()
                .map(|(idx, _)| {
                    (0..len)
                        .map(|i| ((i * (idx + 3) + 17) % 256) as u8)
                        .collect()
                })
                .collect();

            let mut reference = vec![0x5Au8; len];
            for (factor, input) in factors.iter().zip(inputs.iter()) {
                mul_acc_region(*factor, input, &mut reference);
            }

            let mut batched = vec![0x5Au8; len];
            let factor_srcs: Vec<FactorSrc<'_>> = factors
                .iter()
                .zip(inputs.iter())
                .map(|(&factor, input)| FactorSrc { factor, src: input })
                .collect();
            mul_acc_input_batch(&mut batched, &factor_srcs);

            assert_eq!(batched, reference, "input batch mismatch len={len}");
        }
    }

    #[test]
    fn prepared_input_batch_matches_repeated_single_region() {
        let factors = [0x0001u16, 0x1234, 0x0000, 0xABCD, 0x8000];
        let prepared: Vec<PreparedInputFactor> = factors
            .iter()
            .map(|&factor| prepare_input_factor(factor))
            .collect();
        // Lengths cross the grouped kernels' full-width strips (64-byte
        // GFNI/AVX2, 128-byte AVX-512); 1026 leaves a 2-byte scalar tail.
        for &len in &[62usize, 64, 66, 126, 128, 130, 1026] {
            let inputs: Vec<Vec<u8>> = factors
                .iter()
                .enumerate()
                .map(|(idx, _)| {
                    (0..len)
                        .map(|i| ((i * (idx + 5) + 29) % 256) as u8)
                        .collect()
                })
                .collect();

            let mut reference = vec![0x3Cu8; len];
            for (factor, input) in factors.iter().zip(inputs.iter()) {
                mul_acc_region(*factor, input, &mut reference);
            }

            let prepared_srcs: Vec<PreparedFactorSrc<'_>> = prepared
                .iter()
                .zip(inputs.iter())
                .map(|(prepared, input)| PreparedFactorSrc {
                    prepared,
                    src: input,
                })
                .collect();

            let mut batched = vec![0x3Cu8; len];
            mul_acc_input_batch_prepared(&mut batched, &prepared_srcs);

            assert_eq!(
                batched, reference,
                "prepared input batch mismatch len={len}"
            );
        }
    }

    /// Dispatch-level reference across a batch WIDER than the stream group (8),
    /// so the group-boundary dst reload is exercised on every arch's grouped
    /// kernel (x86 SRC_STREAM_GROUP paths on x86 CI, CLMUL groups here).
    #[test]
    fn input_batch_multi_group_matches_scalar() {
        let count = 19usize; // 2 full groups + tail group on every path
        let factors: Vec<u16> = (0..count)
            .map(|i| match i {
                0 => 0,
                1 => 1,
                _ => (i * 2749 + 3) as u16,
            })
            .collect();
        let prepared: Vec<PreparedInputFactor> =
            factors.iter().map(|&f| prepare_input_factor(f)).collect();
        // Lengths straddle the 128-byte AVX-512 strip; 4094 leaves a
        // 62-byte multi-width tail after the 64-byte strips.
        for &len in &[126usize, 128, 130, 4094] {
            let srcs: Vec<Vec<u8>> = (0..count)
                .map(|i| (0..len).map(|b| ((b * (i + 5) + 31) % 249) as u8).collect())
                .collect();

            let mut reference = vec![0x33u8; len];
            for (&factor, src) in factors.iter().zip(srcs.iter()) {
                mul_acc_region_scalar(factor, src, &mut reference);
            }

            let pairs: Vec<FactorSrc<'_>> = factors
                .iter()
                .zip(srcs.iter())
                .map(|(&factor, src)| FactorSrc {
                    factor,
                    src: src.as_slice(),
                })
                .collect();
            let mut got = vec![0x33u8; len];
            mul_acc_input_batch(&mut got, &pairs);
            assert_eq!(got, reference, "multi-group batch mismatch len={len}");

            // Prepared path over the same wide batch.
            let prepared_pairs: Vec<PreparedFactorSrc<'_>> = prepared
                .iter()
                .zip(srcs.iter())
                .map(|(prepared, src)| PreparedFactorSrc {
                    prepared,
                    src: src.as_slice(),
                })
                .collect();
            let mut got_prepared = vec![0x33u8; len];
            mul_acc_input_batch_prepared(&mut got_prepared, &prepared_pairs);
            assert_eq!(
                got_prepared, reference,
                "multi-group prepared batch mismatch len={len}"
            );
        }
    }

    /// Direct reference test for the unprepared 512-bit GFNI grouped-input entry
    /// (runs only on GFNI+AVX512 hardware; no-ops elsewhere, including under
    /// Rosetta 2). Lengths cross the full-width 128-byte strip and the
    /// AVX2/scalar tail chain (126/128/130 and 254/256/258 straddles).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn input_batch_gfni_avx512_matches_scalar() {
        if !is_x86_feature_detected!("gfni")
            || !is_x86_feature_detected!("avx512bw")
            || !is_x86_feature_detected!("avx512vl")
        {
            return;
        }
        for &len in &[2usize, 62, 64, 66, 126, 128, 130, 254, 256, 258, 4096, 4094] {
            let factors = [0u16, 1, 2, 0x8000, 0xFFFF, 0x1234, 0x2F1D];
            let srcs: Vec<Vec<u8>> = factors
                .iter()
                .enumerate()
                .map(|(i, _)| (0..len).map(|b| ((b * (i + 3) + 17) % 251) as u8).collect())
                .collect();

            let mut reference = vec![0x6Bu8; len];
            for (&factor, src) in factors.iter().zip(srcs.iter()) {
                mul_acc_region_scalar(factor, src, &mut reference);
            }

            let pairs: Vec<FactorSrc<'_>> = factors
                .iter()
                .zip(srcs.iter())
                .map(|(&factor, src)| FactorSrc {
                    factor,
                    src: src.as_slice(),
                })
                .collect();
            let mut got = vec![0x6Bu8; len];
            unsafe { mul_acc_input_batch_gfni_avx512(&mut got, &pairs) };
            assert_eq!(got, reference, "gfni avx512 batch len={len}");
        }
    }

    /// The planar VBMI kernel and the interleaved kernel it replaces agree
    /// with the scalar reference and with each other (runs only on
    /// GFNI+AVX512+VBMI hardware). Source counts 1, 7 and 19 cover a single
    /// source, one short group, and two SRC_STREAM_GROUP crossings; the
    /// factor mix carries the XOR fold (1), zero, the top bit and the all-ones
    /// word; lengths straddle the 128-byte strip and the AVX2/scalar tail.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn input_batch_gfni_avx512vbmi_matches_scalar_and_interleaved() {
        if !is_x86_feature_detected!("gfni")
            || !is_x86_feature_detected!("avx512bw")
            || !is_x86_feature_detected!("avx512vl")
            || !is_x86_feature_detected!("avx512vbmi")
        {
            return;
        }
        for &count in &[1usize, 7, 19] {
            for &len in &[
                2usize, 62, 64, 66, 126, 128, 130, 254, 256, 258, 4096, 4094, 65_536,
            ] {
                let factors: Vec<u16> = (0..count)
                    .map(|i| match i {
                        0 => 1,
                        1 => 0,
                        2 => 0x8000,
                        3 => 0xFFFF,
                        4 => 2,
                        _ => 0x1234u16.wrapping_mul(i as u16 + 1) | 1,
                    })
                    .collect();
                let srcs: Vec<Vec<u8>> = (0..count)
                    .map(|i| {
                        (0..len)
                            .map(|b| ((b * (i + 3) + 17 * i) % 251) as u8)
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0x6Bu8; len];
                for (&factor, src) in factors.iter().zip(srcs.iter()) {
                    mul_acc_region_scalar(factor, src, &mut reference);
                }

                let prepared: Vec<PreparedInputFactor> = factors
                    .iter()
                    .map(|&f| prepare_input_factor_gfni(f))
                    .collect();
                let pairs: Vec<PreparedFactorSrc<'_>> = prepared
                    .iter()
                    .zip(srcs.iter())
                    .map(|(prepared, src)| PreparedFactorSrc {
                        prepared,
                        src: src.as_slice(),
                    })
                    .collect();
                let mut planar = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_gfni_avx512vbmi_prepared::<0>(&mut planar, &pairs) };
                let mut prefetched = vec![0x6Bu8; len];
                unsafe {
                    mul_acc_input_batch_gfni_avx512vbmi_prepared::<VBMI_PREFETCH_BYTES>(
                        &mut prefetched,
                        &pairs,
                    )
                };
                assert_eq!(
                    prefetched, reference,
                    "gfni avx512vbmi prefetch count={count} len={len}"
                );
                assert_eq!(
                    planar, reference,
                    "gfni avx512vbmi batch count={count} len={len}"
                );
                let mut interleaved = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_gfni_avx512_prepared(&mut interleaved, &pairs) };
                assert_eq!(
                    planar, interleaved,
                    "planar vs interleaved count={count} len={len}"
                );
            }
        }
    }

    /// Direct reference test for the 256-bit GFNI grouped-input entry and its
    /// prepared twin (runs on any GFNI+AVX2 hardware; no-ops elsewhere). Same
    /// source counts and factor mix as the VBMI test; lengths straddle the
    /// 64-byte chunk and the scalar tail.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn input_batch_gfni_avx2_matches_scalar() {
        if !is_x86_feature_detected!("gfni") || !is_x86_feature_detected!("avx2") {
            return;
        }
        for &count in &[1usize, 7, 19] {
            for &len in &[2usize, 30, 62, 64, 66, 126, 128, 130, 4096, 4094, 65_536] {
                let factors: Vec<u16> = (0..count)
                    .map(|i| match i {
                        0 => 1,
                        1 => 0,
                        2 => 0x8000,
                        3 => 0xFFFF,
                        4 => 2,
                        _ => 0x1234u16.wrapping_mul(i as u16 + 1) | 1,
                    })
                    .collect();
                let srcs: Vec<Vec<u8>> = (0..count)
                    .map(|i| {
                        (0..len)
                            .map(|b| ((b * (i + 3) + 17 * i) % 251) as u8)
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0x6Bu8; len];
                for (&factor, src) in factors.iter().zip(srcs.iter()) {
                    mul_acc_region_scalar(factor, src, &mut reference);
                }

                let pairs: Vec<FactorSrc<'_>> = factors
                    .iter()
                    .zip(srcs.iter())
                    .map(|(&factor, src)| FactorSrc {
                        factor,
                        src: src.as_slice(),
                    })
                    .collect();
                let mut got = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_gfni_avx2(&mut got, &pairs) };
                assert_eq!(got, reference, "gfni avx2 batch count={count} len={len}");

                let prepared: Vec<PreparedInputFactor> = factors
                    .iter()
                    .map(|&f| prepare_input_factor_gfni(f))
                    .collect();
                let prepared_pairs: Vec<PreparedFactorSrc<'_>> = prepared
                    .iter()
                    .zip(srcs.iter())
                    .map(|(prepared, src)| PreparedFactorSrc {
                        prepared,
                        src: src.as_slice(),
                    })
                    .collect();
                let mut got = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_gfni_avx2_prepared(&mut got, &prepared_pairs) };
                assert_eq!(
                    got, reference,
                    "gfni avx2 prepared batch count={count} len={len}"
                );
            }
        }
    }

    /// The one-source GF(2^16) region kernels and the non-GFNI AVX2
    /// grouped-input kernels, called directly so a GFNI host also runs them,
    /// against the scalar reference: lengths straddle every block step and the
    /// scalar tail, and the source and destination start at different odd
    /// byte offsets.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn region_and_shuffle_batch_x86_arms_match_scalar() {
        let has_ssse3 = is_x86_feature_detected!("ssse3");
        let has_avx2 = is_x86_feature_detected!("avx2");
        let has_gfni = has_avx2 && is_x86_feature_detected!("gfni");
        if !has_ssse3 {
            eprintln!("SKIP region_and_shuffle_batch_x86_arms_match_scalar: host lacks ssse3");
            return;
        }
        let factors = [2u16, 0x8000, 0xFFFF, 0x1234, 0xABCD];
        for &len in &[2usize, 14, 30, 34, 62, 66, 126, 130, 254, 4094] {
            let src_buf: Vec<u8> = (0..len + 3).map(|b| ((b * 29 + 7) % 251) as u8).collect();
            let seed_buf: Vec<u8> = (0..len + 1).map(|b| ((b * 13 + 5) % 253) as u8).collect();
            let src = &src_buf[3..];
            for &factor in &factors {
                let mut reference = seed_buf.clone();
                mul_acc_region_scalar(factor, src, &mut reference[1..]);
                let tables = precompute_mul_tables(factor);
                let matrices = precompute_affine_matrices(factor);
                let run = |name: &str, kernel: &dyn Fn(&mut [u8])| {
                    let mut got = seed_buf.clone();
                    kernel(&mut got[1..]);
                    assert_eq!(got, reference, "{name} factor={factor:#06x} len={len}");
                };
                // SAFETY (every call): the kernel's features were detected
                // above and the slices have equal, even lengths.
                run("ssse3", &|d| unsafe {
                    mul_acc_region_ssse3(&tables, src, d)
                });
                if has_avx2 {
                    run("avx2", &|d| unsafe { mul_acc_region_avx2(&tables, src, d) });
                }
                if has_gfni {
                    run("gfni avx2", &|d| unsafe {
                        mul_acc_region_gfni_avx2(&matrices, src, d)
                    });
                }
            }
            if !has_avx2 {
                continue;
            }
            for &count in &[1usize, 7, 19] {
                let srcs: Vec<Vec<u8>> = (0..count)
                    .map(|i| {
                        (0..len + 1)
                            .map(|b| ((b * (i + 3) + 17 * i) % 251) as u8)
                            .collect()
                    })
                    .collect();
                let batch_factors: Vec<u16> = (0..count)
                    .map(|i| match i {
                        0 => 1,
                        1 => 0,
                        _ => factors[i % factors.len()].wrapping_add(i as u16),
                    })
                    .collect();
                let mut reference = seed_buf.clone();
                for (&factor, src) in batch_factors.iter().zip(&srcs) {
                    mul_acc_region_scalar(factor, &src[1..], &mut reference[1..]);
                }
                let pairs: Vec<FactorSrc<'_>> = batch_factors
                    .iter()
                    .zip(&srcs)
                    .map(|(&factor, src)| FactorSrc {
                        factor,
                        src: &src[1..],
                    })
                    .collect();
                let mut got = seed_buf.clone();
                // SAFETY: AVX2 was detected; every source has the
                // destination's length.
                unsafe { mul_acc_input_batch_avx2(&mut got[1..], &pairs) };
                assert_eq!(got, reference, "avx2 batch count={count} len={len}");

                let prepared: Vec<PreparedInputFactor> = batch_factors
                    .iter()
                    .map(|&f| prepare_input_factor_shuffle(f))
                    .collect();
                let prepared_pairs: Vec<PreparedFactorSrc<'_>> = prepared
                    .iter()
                    .zip(&srcs)
                    .map(|(prepared, src)| PreparedFactorSrc {
                        prepared,
                        src: &src[1..],
                    })
                    .collect();
                let mut got = seed_buf.clone();
                // SAFETY: as above, with table-flavoured prepared factors.
                unsafe { mul_acc_input_batch_avx2_prepared(&mut got[1..], &prepared_pairs) };
                assert_eq!(
                    got, reference,
                    "avx2 prepared batch count={count} len={len}"
                );
            }
        }
    }

    /// Direct reference test for the non-GFNI 512-bit shuffle grouped-input
    /// entry and its prepared twin (runs on any AVX-512BW/VL hardware — GFNI
    /// or not, since the entry forces the Avx2 table flavor; no-ops
    /// elsewhere, including under Rosetta 2). Lengths straddle the 128-byte
    /// block and the AVX2/scalar tail chain; the 19-source case crosses the
    /// SRC_STREAM_GROUP boundary twice.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn input_batch_avx512_matches_scalar() {
        if !is_x86_feature_detected!("avx512bw") || !is_x86_feature_detected!("avx512vl") {
            return;
        }
        for &count in &[7usize, 19] {
            for &len in &[2usize, 62, 64, 66, 126, 128, 130, 4096, 4094] {
                let factors: Vec<u16> = (0..count)
                    .map(|i| match i {
                        0 => 0,
                        1 => 1,
                        2 => 0x8000,
                        3 => 0xFFFF,
                        _ => (i * 2749 + 3) as u16,
                    })
                    .collect();
                let srcs: Vec<Vec<u8>> = (0..count)
                    .map(|i| (0..len).map(|b| ((b * (i + 3) + 17) % 251) as u8).collect())
                    .collect();

                let mut reference = vec![0x6Bu8; len];
                for (&factor, src) in factors.iter().zip(srcs.iter()) {
                    mul_acc_region_scalar(factor, src, &mut reference);
                }

                let pairs: Vec<FactorSrc<'_>> = factors
                    .iter()
                    .zip(srcs.iter())
                    .map(|(&factor, src)| FactorSrc {
                        factor,
                        src: src.as_slice(),
                    })
                    .collect();
                let mut got = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_avx512(&mut got, &pairs) };
                assert_eq!(
                    got, reference,
                    "avx512 shuffle batch count={count} len={len}"
                );

                // Prepared path: force the Avx2 table flavor so this also
                // runs (and asserts) on GFNI machines.
                let prepared: Vec<PreparedInputFactor> = factors
                    .iter()
                    .map(|&f| prepare_input_factor_shuffle(f))
                    .collect();
                let prepared_pairs: Vec<PreparedFactorSrc<'_>> = prepared
                    .iter()
                    .zip(srcs.iter())
                    .map(|(prepared, src)| PreparedFactorSrc {
                        prepared,
                        src: src.as_slice(),
                    })
                    .collect();
                let mut got_prepared = vec![0x6Bu8; len];
                unsafe { mul_acc_input_batch_avx512_prepared(&mut got_prepared, &prepared_pairs) };
                assert_eq!(
                    got_prepared, reference,
                    "avx512 shuffle batch prepared count={count} len={len}"
                );
            }
        }
    }

    /// Direct reference test for both input-batch CLMUL flavors: source counts
    /// straddle the 8-source group (CLMUL_SRC_GROUP) and lengths straddle the
    /// 32-byte block, with factor edge cases (0, 1, 0x8000, 0xFFFF) mixed in.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn input_batch_clmul_kernels_match_scalar() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        // Every live width 1..=CLMUL_SRC_GROUP reaches its own straight-line
        // `clmul_pass` instantiation, and the counts past 8 exercise the
        // multi-pass group split. Two of the first four factors are 0/1, so a
        // `count` of k lands on a live width of about k-2 — so the counts below
        // walk live widths 1..=18 one at a time plus 22, 24 and 32, which is
        // every narrow width, the wide `CLMUL_SRC_GROUP_WIDE` pass (live 16),
        // each wide+narrow split (live 9..=15 and 17..=24), and a second full
        // wide group (live 32).
        for &count in &[
            1usize, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 24, 26, 34,
        ] {
            for &len in &[2usize, 30, 32, 34, 64, 96, 4094, 4096] {
                let factors: Vec<u16> = (0..count)
                    .map(|i| match i {
                        0 => 1,
                        1 => 0,
                        2 => 0x8000,
                        3 => 0xFFFF,
                        _ => (next() >> 16) as u16,
                    })
                    .collect();
                let inputs: Vec<Vec<u8>> = (0..count)
                    .map(|_| (0..len).map(|_| next() as u8).collect())
                    .collect();
                let srcs: Vec<FactorSrc<'_>> = factors
                    .iter()
                    .zip(inputs.iter())
                    .map(|(&factor, input)| FactorSrc { factor, src: input })
                    .collect();

                let mut reference = vec![0xA7u8; len];
                for (&factor, input) in factors.iter().zip(inputs.iter()) {
                    mul_acc_region_scalar(factor, input, &mut reference);
                }

                let mut plain = vec![0xA7u8; len];
                unsafe { mul_acc_input_batch_clmul(&mut plain, &srcs) };
                assert_eq!(plain, reference, "plain clmul count={count} len={len}");

                if clmul_sha3_available() {
                    let mut sha3 = vec![0xA7u8; len];
                    unsafe { mul_acc_input_batch_clmul_sha3(&mut sha3, &srcs) };
                    assert_eq!(sha3, reference, "sha3 clmul count={count} len={len}");

                    let mut unfused = vec![0xA7u8; len];
                    unsafe { mul_acc_input_batch_clmul_sha3_unfused(&mut unfused, &srcs) };
                    assert_eq!(
                        unfused, reference,
                        "unfused sha3 clmul count={count} len={len}"
                    );
                }

                // The prepared entries are what the create path calls; they
                // share the straight-line body, so cover them at the same
                // widths rather than trusting the raw entries to stand in.
                let prepared_factors: Vec<PreparedInputFactor> =
                    factors.iter().map(|&f| prepare_input_factor(f)).collect();
                let prepared_srcs: Vec<PreparedFactorSrc<'_>> = prepared_factors
                    .iter()
                    .zip(inputs.iter())
                    .map(|(prepared, input)| PreparedFactorSrc {
                        prepared,
                        src: input,
                    })
                    .collect();
                let mut prepared_plain = vec![0xA7u8; len];
                unsafe { mul_acc_input_batch_clmul_prepared(&mut prepared_plain, &prepared_srcs) };
                assert_eq!(
                    prepared_plain, reference,
                    "prepared plain clmul count={count} len={len}"
                );
                if clmul_sha3_available() {
                    let mut prepared_sha3 = vec![0xA7u8; len];
                    unsafe {
                        mul_acc_input_batch_clmul_sha3_prepared(&mut prepared_sha3, &prepared_srcs)
                    };
                    assert_eq!(
                        prepared_sha3, reference,
                        "prepared sha3 clmul count={count} len={len}"
                    );
                }
            }
        }
    }

    /// Lay `lanes` equal-length regions out block-interleaved, the layout
    /// [`mul_acc_input_batch_prepared_interleaved`] reads: lane `l`'s block `b`
    /// at `(b * lanes + l) * INPUT_BATCH_BLOCK_BYTES`. Lanes past `inputs.len()`
    /// are the zero padding a partly-live batch leaves behind, so the tests see
    /// the same bytes the encoder would stage.
    fn interleave_lanes(inputs: &[Vec<u8>], lanes: usize, len: usize) -> Vec<u8> {
        let mut stream = vec![0u8; lanes * len];
        for (lane, input) in inputs.iter().enumerate() {
            assert_eq!(input.len(), len);
            for (block, chunk) in input.chunks(INPUT_BATCH_BLOCK_BYTES).enumerate() {
                let start = (block * lanes + lane) * INPUT_BATCH_BLOCK_BYTES;
                stream[start..start + chunk.len()].copy_from_slice(chunk);
            }
        }
        stream
    }

    /// The block-interleaved layout is a pure relocation of the same bytes: for
    /// every kernel flavor, every live width and both layouts, the accumulated
    /// destination must be identical — and identical to the scalar field
    /// definition, so the test cannot pass by two layouts being wrong together.
    ///
    /// This is the guard on the layout the aarch64 create family stages with.
    /// The three CLMUL flavors are driven directly rather than through the
    /// dispatcher, because a host only ever reaches one of them: Apple cores
    /// run the fused SHA3 flavor, so the plain and the EOR3-merge flavors that
    /// ship on other aarch64 parts would otherwise never be compared across the
    /// two layouts at all.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn interleaved_input_batch_matches_lane_major_in_every_flavor() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        // `lanes` is the layout width; `count` the live sources in it. Widths
        // 8 and 16 are the shipping ones (a full CLMUL pass group and a whole
        // 16-input batch); 5 is a short trailing group. `count < lanes` is the
        // last batch of a job, whose dead lanes still occupy their blocks.
        for &lanes in &[1usize, 2, 4, 5, 8, 16] {
            for &count in &[1usize, 2, 3, 4, 8, 11, 16] {
                if count > lanes {
                    continue;
                }
                // Interleaving is only expressible per whole block; the encoder
                // guarantees it through the family's stride.
                for &len in &[32usize, 64, 96, 2048] {
                    let factors: Vec<u16> = (0..count)
                        .map(|i| match i {
                            0 => 1,
                            1 => 0,
                            2 => 0x8000,
                            3 => 0xFFFF,
                            _ => (next() >> 16) as u16,
                        })
                        .collect();
                    let inputs: Vec<Vec<u8>> = (0..count)
                        .map(|_| (0..len).map(|_| next() as u8).collect())
                        .collect();
                    let prepared: Vec<PreparedInputFactor> =
                        factors.iter().map(|&f| prepare_input_factor(f)).collect();
                    let lane_major: Vec<PreparedFactorSrc<'_>> = prepared
                        .iter()
                        .zip(inputs.iter())
                        .map(|(prepared, input)| PreparedFactorSrc {
                            prepared,
                            src: input,
                        })
                        .collect();
                    let stream = interleave_lanes(&inputs, lanes, len);
                    let case = format!("lanes={lanes} count={count} len={len}");

                    let mut reference = vec![0x3Du8; len];
                    for (&factor, input) in factors.iter().zip(inputs.iter()) {
                        mul_acc_region_scalar(factor, input, &mut reference);
                    }

                    // Plain NEON flavor.
                    let mut lane_out = vec![0x3Du8; len];
                    let mut interleaved_out = vec![0x3Du8; len];
                    unsafe {
                        mul_acc_input_batch_clmul_prepared(&mut lane_out, &lane_major);
                        mul_acc_input_batch_clmul_interleaved(
                            &mut interleaved_out,
                            &prepared,
                            &stream,
                            lanes,
                        );
                    }
                    assert_eq!(lane_out, reference, "plain clmul lane-major {case}");
                    assert_eq!(interleaved_out, reference, "plain clmul interleaved {case}");

                    if clmul_sha3_available() {
                        // Shipping SHA3 flavor for this build (fused on Apple).
                        let mut lane_out = vec![0x3Du8; len];
                        let mut interleaved_out = vec![0x3Du8; len];
                        unsafe {
                            mul_acc_input_batch_clmul_sha3_prepared(&mut lane_out, &lane_major);
                            mul_acc_input_batch_clmul_sha3_interleaved(
                                &mut interleaved_out,
                                &prepared,
                                &stream,
                                lanes,
                            );
                        }
                        assert_eq!(lane_out, reference, "sha3 clmul lane-major {case}");
                        assert_eq!(interleaved_out, reference, "sha3 clmul interleaved {case}");

                        // EOR3-merge flavor: what non-Apple aarch64 ships.
                        let raw: Vec<FactorSrc<'_>> = factors
                            .iter()
                            .zip(inputs.iter())
                            .map(|(&factor, input)| FactorSrc { factor, src: input })
                            .collect();
                        let mut lane_out = vec![0x3Du8; len];
                        let mut interleaved_out = vec![0x3Du8; len];
                        unsafe {
                            mul_acc_input_batch_clmul_sha3_unfused(&mut lane_out, &raw);
                            mul_acc_input_batch_clmul_sha3_unfused_interleaved(
                                &mut interleaved_out,
                                &prepared,
                                &stream,
                                lanes,
                            );
                        }
                        assert_eq!(lane_out, reference, "unfused sha3 lane-major {case}");
                        assert_eq!(
                            interleaved_out, reference,
                            "unfused sha3 interleaved {case}"
                        );
                    }

                    // VTBL: the `RARPAR_GF16_CLMUL_BATCH=0` pin and every batch
                    // of three or fewer live sources.
                    let mut lane_out = vec![0x3Du8; len];
                    let mut interleaved_out = vec![0x3Du8; len];
                    unsafe {
                        mul_acc_input_batch_neon_prepared(&mut lane_out, &lane_major);
                        mul_acc_input_batch_neon_prepared_interleaved(
                            &mut interleaved_out,
                            &prepared,
                            &stream,
                            lanes,
                        );
                    }
                    assert_eq!(lane_out, reference, "vtbl lane-major {case}");
                    assert_eq!(interleaved_out, reference, "vtbl interleaved {case}");

                    // And the public dispatcher, which is what the encoder
                    // calls and which picks a flavor per host.
                    let mut dispatched = vec![0x3Du8; len];
                    mul_acc_input_batch_prepared_interleaved(
                        &mut dispatched,
                        &prepared,
                        &stream,
                        lanes,
                    );
                    assert_eq!(dispatched, reference, "dispatched interleaved {case}");
                }
            }
        }
    }

    /// The same layout guard on every other target, where
    /// [`mul_acc_input_batch_prepared_interleaved`] runs the portable
    /// definition. Keeps the interleaved contract non-vacuous on x86 CI, which
    /// otherwise never executes a line of it.
    #[cfg(not(target_arch = "aarch64"))]
    #[test]
    fn interleaved_input_batch_matches_the_definition() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for &lanes in &[1usize, 2, 4, 5, 8, 16] {
            for &count in &[1usize, 3, 8, 16] {
                if count > lanes {
                    continue;
                }
                for &len in &[32usize, 64, 96, 2048] {
                    let factors: Vec<u16> = (0..count)
                        .map(|i| match i {
                            0 => 1,
                            1 => 0,
                            2 => 0x8000,
                            _ => (next() >> 16) as u16,
                        })
                        .collect();
                    let inputs: Vec<Vec<u8>> = (0..count)
                        .map(|_| (0..len).map(|_| next() as u8).collect())
                        .collect();
                    let prepared: Vec<PreparedInputFactor> =
                        factors.iter().map(|&f| prepare_input_factor(f)).collect();
                    let stream = interleave_lanes(&inputs, lanes, len);

                    let mut reference = vec![0x3Du8; len];
                    for (&factor, input) in factors.iter().zip(inputs.iter()) {
                        mul_acc_region_scalar(factor, input, &mut reference);
                    }
                    let mut got = vec![0x3Du8; len];
                    mul_acc_input_batch_prepared_interleaved(&mut got, &prepared, &stream, lanes);
                    assert_eq!(
                        got, reference,
                        "interleaved lanes={lanes} count={count} len={len}"
                    );
                }
            }
        }
    }

    /// Direct reference test for the grouped-input VTBL NEON entries, raw and
    /// prepared (dispatch only routes batches of at most 3 sources here, so
    /// the wide dispatch-level tests never reach them). Lengths straddle the
    /// 32-byte full-width strip and its scalar tail; the factor rotation
    /// walks the edge cases (0, 1, 0x8000, 0xFFFF) through every source
    /// position with random factors mixed in.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn input_batch_neon_kernels_match_scalar() {
        let mut state = 0xB5AD_4ECE_DA1C_E2A9u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for &count in &[1usize, 2, 3] {
            for &len in &[2usize, 30, 32, 34, 62, 64, 66, 4094] {
                for round in 0..6usize {
                    let factors: Vec<u16> = (0..count)
                        .map(|i| match (round + i) % 6 {
                            0 => 0,
                            1 => 1,
                            2 => 0x8000,
                            3 => 0xFFFF,
                            _ => (next() >> 16) as u16,
                        })
                        .collect();
                    let inputs: Vec<Vec<u8>> = (0..count)
                        .map(|_| (0..len).map(|_| next() as u8).collect())
                        .collect();

                    let mut reference = vec![0x5Du8; len];
                    for (&factor, input) in factors.iter().zip(inputs.iter()) {
                        mul_acc_region_scalar(factor, input, &mut reference);
                    }

                    let srcs: Vec<FactorSrc<'_>> = factors
                        .iter()
                        .zip(inputs.iter())
                        .map(|(&factor, input)| FactorSrc { factor, src: input })
                        .collect();
                    let mut raw = vec![0x5Du8; len];
                    unsafe { mul_acc_input_batch_neon(&mut raw, &srcs) };
                    assert_eq!(
                        raw, reference,
                        "raw neon batch count={count} len={len} round={round}"
                    );

                    let prepared: Vec<PreparedInputFactor> =
                        factors.iter().map(|&f| prepare_input_factor(f)).collect();
                    let prepared_srcs: Vec<PreparedFactorSrc<'_>> = prepared
                        .iter()
                        .zip(inputs.iter())
                        .map(|(prepared, input)| PreparedFactorSrc {
                            prepared,
                            src: input,
                        })
                        .collect();
                    let mut prep = vec![0x5Du8; len];
                    unsafe { mul_acc_input_batch_neon_prepared(&mut prep, &prepared_srcs) };
                    assert_eq!(
                        prep, reference,
                        "prepared neon batch count={count} len={len} round={round}"
                    );
                }
            }
        }
    }

    #[test]
    fn altmap_roundtrip_and_kernel_match() {
        if !altmap_supported() {
            return;
        }
        // Roundtrip across aligned + tail sizes.
        for len in [0usize, 32, 64, 1024, 1026, 4096, 65536, 21826] {
            let original: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
            let mut buf = original.clone();
            altmap_encode(&mut buf);
            if len >= 32 {
                assert_ne!(buf, original, "encode must change aligned data (len {len})");
            }
            altmap_decode(&mut buf);
            assert_eq!(buf, original, "roundtrip mismatch at len {len}");
        }

        // The roundtrip above runs on any AVX2 box; the folded-group kernel
        // below is GFNI-only.
        if !folded_uses_gfni() {
            return;
        }

        // Folded-group kernel differential vs the scalar reference, including
        // zero-factor padding lanes and factor==1.
        let factor_sets: [[u16; FOLDED_GROUP]; 3] = [
            [0x0001, 0x1234, 0x0000, 0xABCD, 0x8000, 0x00FF],
            [0x7F7F, 0x0002, 0xFFFF, 0x0001, 0x4321, 0x0000],
            [0x1111, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000],
        ];
        for factors in factor_sets {
            for len in [32usize, 1024, 21824, 65536] {
                let inputs: Vec<Vec<u8>> = factors
                    .iter()
                    .enumerate()
                    .map(|(idx, _)| {
                        (0..len)
                            .map(|i| ((i * (idx + 7) + 13) % 256) as u8)
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0x5Au8; len];
                for (factor, input) in factors.iter().zip(inputs.iter()) {
                    mul_acc_region(*factor, input, &mut reference);
                }

                let mut staging = vec![0u8; len * FOLDED_GROUP];
                for (lane, input) in inputs.iter().enumerate() {
                    split_encode_scatter(input, &mut staging, lane);
                }
                let matrices: Vec<AffineMulMatrices> = factors
                    .iter()
                    .map(|&f| precompute_affine_matrices(f))
                    .collect();
                let matrix_refs: [&AffineMulMatrices; FOLDED_GROUP] = [
                    &matrices[0],
                    &matrices[1],
                    &matrices[2],
                    &matrices[3],
                    &matrices[4],
                    &matrices[5],
                ];

                let mut dst = vec![0x5Au8; len];
                altmap_encode(&mut dst);
                mul_acc_folded_group(&mut dst, &staging, &matrix_refs);
                altmap_decode(&mut dst);

                assert_eq!(dst, reference, "folded kernel mismatch at len {len}");
            }
        }
    }

    #[test]
    fn folded_batch_kernel_match() {
        if !folded_uses_gfni() {
            return;
        }
        // Odd and even group counts cover the fused-pair path, the odd
        // trailing group, and the single-group case; factors mix zero
        // (padding lanes), one, and arbitrary values.
        for groups in [1usize, 2, 3, 5] {
            // Block counts 1/2/3/5/7 straddle the fused-pair kernel's 64-byte
            // step and its odd trailing 32-byte block; the large sizes cover
            // the steady state at both even and odd block counts.
            for len in [32usize, 64, 96, 160, 224, 4096, 21824, 21856] {
                let factor_sets: Vec<[u16; FOLDED_GROUP]> = (0..groups)
                    .map(|g| {
                        let mut set = [0u16; FOLDED_GROUP];
                        for (l, slot) in set.iter_mut().enumerate() {
                            *slot = match (g + l) % 5 {
                                0 => 0x0000,
                                1 => 0x0001,
                                _ => (0x2F1Du16)
                                    .wrapping_mul((g * FOLDED_GROUP + l + 1) as u16)
                                    .wrapping_add(0x0101),
                            };
                        }
                        set
                    })
                    .collect();
                let inputs: Vec<Vec<Vec<u8>>> = (0..groups)
                    .map(|g| {
                        (0..FOLDED_GROUP)
                            .map(|l| {
                                (0..len)
                                    .map(|i| ((i * (g * 7 + l + 3) + 29) % 256) as u8)
                                    .collect()
                            })
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0xA5u8; len];
                for (set, group_inputs) in factor_sets.iter().zip(inputs.iter()) {
                    for (&factor, input) in set.iter().zip(group_inputs.iter()) {
                        mul_acc_region(factor, input, &mut reference);
                    }
                }

                let stagings: Vec<Vec<u8>> = inputs
                    .iter()
                    .map(|group_inputs| {
                        let mut staging = vec![0u8; len * FOLDED_GROUP];
                        for (lane, input) in group_inputs.iter().enumerate() {
                            split_encode_scatter(input, &mut staging, lane);
                        }
                        staging
                    })
                    .collect();
                let matrices: Vec<Vec<AffineMulMatrices>> = factor_sets
                    .iter()
                    .map(|set| set.iter().map(|&f| precompute_affine_matrices(f)).collect())
                    .collect();
                let matrix_sets: Vec<[&AffineMulMatrices; FOLDED_GROUP]> = matrices
                    .iter()
                    .map(|group| {
                        [
                            &group[0], &group[1], &group[2], &group[3], &group[4], &group[5],
                        ]
                    })
                    .collect();
                let staging_refs: Vec<&[u8]> = stagings.iter().map(|s| s.as_slice()).collect();

                let mut dst_batch = vec![0xA5u8; len];
                altmap_encode(&mut dst_batch);
                mul_acc_folded_batch(&mut dst_batch, &staging_refs, &matrix_sets);
                altmap_decode(&mut dst_batch);
                assert_eq!(
                    dst_batch, reference,
                    "batch kernel mismatch groups={groups} len={len}"
                );

                // The per-group kernel must agree with whatever width the
                // batch dispatch chose.
                let mut dst_seq = vec![0xA5u8; len];
                altmap_encode(&mut dst_seq);
                for (staging, set) in staging_refs.iter().zip(matrix_sets.iter()) {
                    mul_acc_folded_group(&mut dst_seq, staging, set);
                }
                altmap_decode(&mut dst_seq);
                assert_eq!(
                    dst_seq, reference,
                    "sequential kernel mismatch groups={groups} len={len}"
                );
            }
        }
    }

    /// Deterministic xorshift so the randomized sweeps below are reproducible
    /// from the seed printed on failure. Its only callers are x86-gated
    /// sweeps, so non-x86 test builds see it as dead.
    #[cfg(test)]
    #[cfg_attr(
        not(any(target_arch = "x86", target_arch = "x86_64")),
        allow(dead_code)
    )]
    fn test_rng(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed | 1;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    /// Byte-identity test for the fused two-group 512-bit folded kernel
    /// against the scalar reference, driving `mul_acc_folded_pair_gfni_avx512`
    /// directly rather than through the batch dispatcher. Covers the paired
    /// 64-byte fold path and the odd trailing 32-byte block at every small
    /// block count, plus randomized factor/data sweeps at larger sizes.
    ///
    /// Runs only on GFNI + AVX-512BW/VL hardware; skips loudly elsewhere.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn folded_pair_gfni_avx512_matches_scalar() {
        if !is_x86_feature_detected!("gfni")
            || !is_x86_feature_detected!("avx512bw")
            || !is_x86_feature_detected!("avx512vl")
        {
            eprintln!(
                "SKIP folded_pair_gfni_avx512_matches_scalar: host lacks gfni+avx512bw+avx512vl"
            );
            return;
        }
        // The split staging helpers below must be in their 256-bit form for
        // the 512-bit kernel's lane mapping to hold.
        if !altmap_uses_avx2() {
            eprintln!(
                "SKIP folded_pair_gfni_avx512_matches_scalar: split layout pinned to the \
                 128-bit form (RARPAR_GF16_ALTMAP_SSE=1)"
            );
            return;
        }

        let mut rng = test_rng(0x5EED_1234_ABCD_0001);

        // Every block count from 1..=9 walks the pair loop and the odd tail;
        // the large sizes cover the steady state both ways.
        let mut lens: Vec<usize> = (1..=9).map(|b| b * SPLIT_BLOCK_BYTES).collect();
        lens.extend_from_slice(&[4096, 4128, 21824, 21856]);

        for len in lens {
            for trial in 0..3 {
                let factors_a: [u16; FOLDED_GROUP] =
                    std::array::from_fn(|l| match (trial + l) % 6 {
                        0 => 0,
                        1 => 1,
                        _ => rng() as u16,
                    });
                let factors_b: [u16; FOLDED_GROUP] =
                    std::array::from_fn(|l| match (trial + l) % 7 {
                        0 => 0,
                        3 => 1,
                        _ => rng() as u16,
                    });

                let make_inputs = |factors: &[u16; FOLDED_GROUP], rng: &mut dyn FnMut() -> u64| {
                    let _ = factors;
                    (0..FOLDED_GROUP)
                        .map(|_| (0..len).map(|_| (rng() & 0xFF) as u8).collect::<Vec<u8>>())
                        .collect::<Vec<Vec<u8>>>()
                };
                let inputs_a = make_inputs(&factors_a, &mut rng);
                let inputs_b = make_inputs(&factors_b, &mut rng);

                let seed_byte = (rng() & 0xFF) as u8;
                let mut reference = vec![seed_byte; len];
                for (&factor, input) in factors_a.iter().zip(inputs_a.iter()) {
                    mul_acc_region(factor, input, &mut reference);
                }
                for (&factor, input) in factors_b.iter().zip(inputs_b.iter()) {
                    mul_acc_region(factor, input, &mut reference);
                }

                let stage = |inputs: &[Vec<u8>]| {
                    let mut staging = vec![0u8; len * FOLDED_GROUP];
                    for (lane, input) in inputs.iter().enumerate() {
                        split_encode_scatter(input, &mut staging, lane);
                    }
                    staging
                };
                let staging_a = stage(&inputs_a);
                let staging_b = stage(&inputs_b);

                let mats_a: Vec<AffineMulMatrices> = factors_a
                    .iter()
                    .map(|&f| precompute_affine_matrices(f))
                    .collect();
                let mats_b: Vec<AffineMulMatrices> = factors_b
                    .iter()
                    .map(|&f| precompute_affine_matrices(f))
                    .collect();
                let set_a: [&AffineMulMatrices; FOLDED_GROUP] = [
                    &mats_a[0], &mats_a[1], &mats_a[2], &mats_a[3], &mats_a[4], &mats_a[5],
                ];
                let set_b: [&AffineMulMatrices; FOLDED_GROUP] = [
                    &mats_b[0], &mats_b[1], &mats_b[2], &mats_b[3], &mats_b[4], &mats_b[5],
                ];

                let mut got = vec![seed_byte; len];
                altmap_encode(&mut got);
                unsafe {
                    mul_acc_folded_pair_gfni_avx512(
                        &mut got, &staging_a, &staging_b, &set_a, &set_b,
                    )
                };
                altmap_decode(&mut got);
                assert_eq!(got, reference, "folded pair kernel len={len} trial={trial}");

                // The 256-bit per-group kernel must produce the same bytes,
                // so the pair kernel is a drop-in at any band count.
                let mut seq = vec![seed_byte; len];
                altmap_encode(&mut seq);
                unsafe { mul_acc_folded_group_gfni_avx2(&mut seq, &staging_a, &set_a) };
                unsafe { mul_acc_folded_group_gfni_avx2(&mut seq, &staging_b, &set_b) };
                altmap_decode(&mut seq);
                assert_eq!(
                    seq, got,
                    "pair kernel differs from 256-bit twin len={len} trial={trial}"
                );
            }
        }
    }

    /// Byte-identity test for every x86 `mul_acc_multi_region` arm against the
    /// scalar reference. Each arm is invoked directly and gated on its own
    /// features, so a GFNI+AVX-512 host exercises all four and an AVX2-only
    /// host exercises the two it can run. Skips loudly per arm.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn multi_region_x86_arms_match_scalar() {
        let has_avx2 = is_x86_feature_detected!("avx2");
        let has_gfni = is_x86_feature_detected!("gfni");
        let has_avx512 =
            is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512vl");
        if !has_avx2 {
            eprintln!("SKIP multi_region_x86_arms_match_scalar: host lacks avx2");
            return;
        }
        if !has_gfni {
            eprintln!(
                "NOTE multi_region_x86_arms_match_scalar: host lacks gfni, GFNI arms skipped"
            );
        }
        if !has_avx512 {
            eprintln!(
                "NOTE multi_region_x86_arms_match_scalar: host lacks avx512bw+avx512vl, \
                 512-bit arms skipped"
            );
        }

        let mut rng = test_rng(0x5EED_9876_5432_0007);

        // Widths straddle the 64-byte and 128-byte block steps, the 512→256
        // tail delegate, and the scalar remainder.
        for &len in &[
            2usize, 30, 62, 64, 66, 126, 128, 130, 190, 256, 258, 4096, 4094, 8322,
        ] {
            for trial in 0..2 {
                let factors: Vec<u16> = (0..7)
                    .map(|i| match (trial + i) % 5 {
                        0 => 0,
                        1 => 1,
                        _ => rng() as u16,
                    })
                    .collect();
                let src: Vec<u8> = (0..len).map(|_| (rng() & 0xFF) as u8).collect();
                let seeds: Vec<Vec<u8>> = factors
                    .iter()
                    .map(|_| (0..len).map(|_| (rng() & 0xFF) as u8).collect())
                    .collect();

                let mut reference = seeds.clone();
                for (&factor, dst) in factors.iter().zip(reference.iter_mut()) {
                    mul_acc_region_scalar(factor, &src, dst);
                }

                let run = |name: &str, f: &dyn Fn(&mut [FactorDst<'_>], &[u8])| {
                    let mut dsts = seeds.clone();
                    let mut pairs: Vec<FactorDst<'_>> = factors
                        .iter()
                        .zip(dsts.iter_mut())
                        .map(|(&factor, dst)| FactorDst {
                            factor,
                            dst: dst.as_mut_slice(),
                        })
                        .collect();
                    f(&mut pairs, &src);
                    drop(pairs);
                    assert_eq!(dsts, reference, "{name} len={len} trial={trial}");
                };

                if has_gfni {
                    run("gfni_avx2", &|p, s| unsafe {
                        mul_acc_multi_region_gfni_avx2(p, s)
                    });
                }
                #[cfg(target_arch = "x86_64")]
                if has_gfni && has_avx512 {
                    run("gfni_avx512", &|p, s| unsafe {
                        mul_acc_multi_region_gfni_avx512(p, s)
                    });
                }
                run("avx2", &|p, s| unsafe { mul_acc_multi_region_avx2(p, s) });
                #[cfg(target_arch = "x86_64")]
                if has_avx512 {
                    run("avx512", &|p, s| unsafe {
                        mul_acc_multi_region_avx512(p, s)
                    });
                }
                run("dispatched", &|p, s| mul_acc_multi_region(p, s));
            }
        }
    }

    #[test]
    fn shuffle2x_batch_kernel_match() {
        // Non-GFNI AVX2 shuffle2x kernel differential vs the scalar reference,
        // over the same split staging the GFNI folded path uses. Runs on any
        // AVX2 box — including GFNI boxes, where it still exercises the
        // shuffle2x fallback kernel end to end.
        if !altmap_supported() {
            return;
        }
        // Odd and even group counts, and factors mixing zero (padding lanes),
        // one (XOR passthrough), and arbitrary values. Even counts exercise the
        // 512-bit paired arm end to end, odd counts its single-group remainder.
        for groups in [1usize, 2, 3, 4, 5] {
            for len in [32usize, 4096, 21824] {
                let factor_sets: Vec<[u16; FOLDED_GROUP]> = (0..groups)
                    .map(|g| {
                        let mut set = [0u16; FOLDED_GROUP];
                        for (l, slot) in set.iter_mut().enumerate() {
                            *slot = match (g + l) % 5 {
                                0 => 0x0000,
                                1 => 0x0001,
                                _ => (0x2F1Du16)
                                    .wrapping_mul((g * FOLDED_GROUP + l + 1) as u16)
                                    .wrapping_add(0x0101),
                            };
                        }
                        set
                    })
                    .collect();
                let inputs: Vec<Vec<Vec<u8>>> = (0..groups)
                    .map(|g| {
                        (0..FOLDED_GROUP)
                            .map(|l| {
                                (0..len)
                                    .map(|i| ((i * (g * 7 + l + 3) + 29) % 256) as u8)
                                    .collect()
                            })
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0xA5u8; len];
                for (set, group_inputs) in factor_sets.iter().zip(inputs.iter()) {
                    for (&factor, input) in set.iter().zip(group_inputs.iter()) {
                        mul_acc_region(factor, input, &mut reference);
                    }
                }

                let stagings: Vec<Vec<u8>> = inputs
                    .iter()
                    .map(|group_inputs| {
                        let mut staging = vec![0u8; len * FOLDED_GROUP];
                        for (lane, input) in group_inputs.iter().enumerate() {
                            split_encode_scatter(input, &mut staging, lane);
                        }
                        staging
                    })
                    .collect();
                let tables: Vec<Vec<Shuffle2xTables>> = factor_sets
                    .iter()
                    .map(|set| {
                        set.iter()
                            .map(|&f| precompute_shuffle2x_tables(f))
                            .collect()
                    })
                    .collect();
                let table_sets: Vec<[&Shuffle2xTables; FOLDED_GROUP]> = tables
                    .iter()
                    .map(|group| {
                        [
                            &group[0], &group[1], &group[2], &group[3], &group[4], &group[5],
                        ]
                    })
                    .collect();
                let staging_refs: Vec<&[u8]> = stagings.iter().map(|s| s.as_slice()).collect();

                let mut dst = vec![0xA5u8; len];
                altmap_encode(&mut dst);
                mul_acc_shuffle2x_batch(&mut dst, &staging_refs, &table_sets);
                altmap_decode(&mut dst);
                assert_eq!(
                    dst, reference,
                    "shuffle2x batch mismatch groups={groups} len={len}"
                );
            }
        }
    }

    /// Direct 512-vs-256 differential for the widened shuffle2x kernel,
    /// isolating odd-block tails and short regions. NOTE-skips on hardware
    /// without AVX-512; the c5-class fleet leg executes it for real.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn shuffle2x_group_avx512_matches_avx2() {
        if !is_x86_feature_detected!("avx2") {
            eprintln!("SKIP shuffle2x_group_avx512_matches_avx2: host lacks avx2");
            return;
        }
        if !(is_x86_feature_detected!("avx512f")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl"))
        {
            eprintln!(
                "NOTE shuffle2x_group_avx512_matches_avx2: host lacks \
                 avx512f+avx512bw+avx512vl, 512-bit arm skipped"
            );
            return;
        }
        let factors: [u16; FOLDED_GROUP] = [0x0000, 0x0001, 0x2F1D, 0xABCD, 0x0101, 0xFFFF];
        let tables_owned: Vec<Shuffle2xTables> = factors
            .iter()
            .map(|&f| precompute_shuffle2x_tables(f))
            .collect();
        let tables: [&Shuffle2xTables; FOLDED_GROUP] = [
            &tables_owned[0],
            &tables_owned[1],
            &tables_owned[2],
            &tables_owned[3],
            &tables_owned[4],
            &tables_owned[5],
        ];
        // Even block counts, a single-block tail-only region, and odd block
        // counts whose last 32 bytes take the ymm tail arm.
        for len in [32usize, 64, 96, 4096, 4128] {
            let inputs: Vec<Vec<u8>> = (0..FOLDED_GROUP)
                .map(|l| (0..len).map(|i| ((i * (l + 3) + 41) % 256) as u8).collect())
                .collect();
            let mut staging = vec![0u8; len * FOLDED_GROUP];
            for (lane, input) in inputs.iter().enumerate() {
                split_encode_scatter(input, &mut staging, lane);
            }
            let mut narrow = vec![0x5Au8; len];
            altmap_encode(&mut narrow);
            let mut wide = narrow.clone();
            unsafe { mul_acc_shuffle2x_group_avx2(&mut narrow, &staging, &tables) };
            unsafe { mul_acc_shuffle2x_group_avx512(&mut wide, &staging, &tables) };
            assert_eq!(narrow, wide, "shuffle2x width mismatch len={len}");
        }
    }

    /// The layout invariant [`mul_acc_shuffle2x_pair_avx512`] rests on: inside
    /// the interleaved staging stream, lane `2i` and lane `2i+1` of the same
    /// destination block are *adjacent* 32-byte blocks in that order, so the
    /// pair kernel's single 64-byte load is exactly the two blocks the
    /// single-group kernels load separately. Runs on any x86 host — no AVX-512
    /// needed — so a future change to the interleave granularity or lane order
    /// fails here rather than silently corrupting the twelve-source arm on
    /// hardware nobody in the loop owns.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn split_staging_pairs_adjacent_lanes() {
        if !altmap_supported() {
            return;
        }
        for len in [32usize, 64, 4096] {
            let inputs: Vec<Vec<u8>> = (0..FOLDED_GROUP)
                .map(|l| (0..len).map(|i| ((i * (l + 5) + 11) % 256) as u8).collect())
                .collect();
            let mut staging = vec![0u8; len * FOLDED_GROUP];
            for (lane, input) in inputs.iter().enumerate() {
                split_encode_scatter(input, &mut staging, lane);
            }
            // Independent expectation: each lane's own split-layout bytes.
            let encoded: Vec<Vec<u8>> = inputs
                .iter()
                .map(|input| {
                    let mut buf = input.clone();
                    altmap_encode(&mut buf);
                    buf
                })
                .collect();

            for block in 0..len / SPLIT_BLOCK_BYTES {
                for pair in 0..FOLDED_GROUP / 2 {
                    let lane = pair * 2;
                    let wide = (block * FOLDED_GROUP + lane) * SPLIT_BLOCK_BYTES;
                    let block_bytes = block * SPLIT_BLOCK_BYTES..(block + 1) * SPLIT_BLOCK_BYTES;
                    assert_eq!(
                        &staging[wide..wide + SPLIT_BLOCK_BYTES],
                        &encoded[lane][block_bytes.clone()],
                        "low half of the pair load is not lane {lane} \
                         (len={len} block={block})"
                    );
                    assert_eq!(
                        &staging[wide + SPLIT_BLOCK_BYTES..wide + 2 * SPLIT_BLOCK_BYTES],
                        &encoded[lane + 1][block_bytes],
                        "high half of the pair load is not lane {} (len={len} block={block})",
                        lane + 1
                    );
                }
            }
        }
    }

    /// Differential for the twelve-source paired kernel: two groups fused into
    /// one destination pass must be byte-identical both to the 256-bit kernel
    /// run twice (the arithmetic reference) and to the shipped single-group
    /// 512-bit kernel run twice (the tier this replaces). NOTE-skips on
    /// hardware without AVX-512; the c5-class leg executes it for real.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn shuffle2x_pair_avx512_matches_group() {
        if !is_x86_feature_detected!("avx2") {
            eprintln!("SKIP shuffle2x_pair_avx512_matches_group: host lacks avx2");
            return;
        }
        if !(is_x86_feature_detected!("avx512f")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl"))
        {
            eprintln!(
                "NOTE shuffle2x_pair_avx512_matches_group: host lacks \
                 avx512f+avx512bw+avx512vl, paired 512-bit arm skipped"
            );
            return;
        }
        // Zero (padding lanes), one (XOR passthrough) and arbitrary factors,
        // placed so both groups and both halves of a pair see each kind.
        let factors: [u16; 2 * FOLDED_GROUP] = [
            0x0000, 0x0001, 0x2F1D, 0xABCD, 0x0101, 0xFFFF, 0x0001, 0x0000, 0x8000, 0x1234, 0x9E37,
            0x0002,
        ];
        let owned: Vec<Shuffle2xTables> = factors
            .iter()
            .map(|&f| precompute_shuffle2x_tables(f))
            .collect();
        let tables_a: [&Shuffle2xTables; FOLDED_GROUP] = std::array::from_fn(|l| &owned[l]);
        let tables_b: [&Shuffle2xTables; FOLDED_GROUP] =
            std::array::from_fn(|l| &owned[FOLDED_GROUP + l]);

        // Even and odd block counts, a single-block region, and sizes past the
        // 8 KiB create tile.
        for len in [32usize, 64, 96, 4096, 4128, 21824] {
            let stagings: Vec<Vec<u8>> = (0..2)
                .map(|g| {
                    let mut staging = vec![0u8; len * FOLDED_GROUP];
                    for lane in 0..FOLDED_GROUP {
                        let input: Vec<u8> = (0..len)
                            .map(|i| ((i * (g * 6 + lane + 3) + 41) % 256) as u8)
                            .collect();
                        split_encode_scatter(&input, &mut staging, lane);
                    }
                    staging
                })
                .collect();

            let mut narrow = vec![0x5Au8; len];
            altmap_encode(&mut narrow);
            let mut wide = narrow.clone();
            let mut grouped = narrow.clone();
            unsafe {
                mul_acc_shuffle2x_group_avx2(&mut narrow, &stagings[0], &tables_a);
                mul_acc_shuffle2x_group_avx2(&mut narrow, &stagings[1], &tables_b);
                mul_acc_shuffle2x_group_avx512(&mut grouped, &stagings[0], &tables_a);
                mul_acc_shuffle2x_group_avx512(&mut grouped, &stagings[1], &tables_b);
                mul_acc_shuffle2x_pair_avx512(
                    &mut wide,
                    &stagings[0],
                    &stagings[1],
                    &tables_a,
                    &tables_b,
                );
            }
            assert_eq!(narrow, wide, "pair kernel differs from 256-bit len={len}");
            assert_eq!(
                grouped, wide,
                "pair kernel differs from single-group 512 len={len}"
            );
        }
    }

    // The safe scatter checks its lane and staging length before dispatch on
    // every target, so these panic with the check's message everywhere, ahead
    // of the non-x86 `unreachable!`.
    #[test]
    #[should_panic(expected = "is not below FOLDED_GROUP")]
    fn split_encode_scatter_rejects_out_of_group_lane() {
        let src = [0u8; 64];
        let mut staging = vec![0u8; 64 * FOLDED_GROUP];
        split_encode_scatter(&src, &mut staging, FOLDED_GROUP);
    }

    #[test]
    #[should_panic(expected = "split_encode_scatter staging holds")]
    fn split_encode_scatter_rejects_short_staging() {
        let src = [0u8; 64];
        let mut staging = vec![0u8; 64 * FOLDED_GROUP - 1];
        split_encode_scatter(&src, &mut staging, 0);
    }

    #[test]
    fn folded_group_len_is_six_times_the_destination() {
        assert_eq!(folded_group_len(0), 0);
        assert_eq!(folded_group_len(64), 64 * FOLDED_GROUP);
    }

    /// The first destination length whose group no longer fits `usize`: the
    /// unchecked product wraps to a few bytes, which any staging covers.
    #[test]
    #[should_panic(expected = "folded group staging length overflows usize")]
    fn folded_group_len_refuses_a_length_that_wraps() {
        folded_group_len(usize::MAX / FOLDED_GROUP + 1);
    }

    /// `lanes * len` wraps to exactly zero here, the length of the stream.
    #[test]
    #[should_panic(expected = "interleaved stream must hold every lane of the region")]
    fn interleaved_batch_refuses_a_lane_count_that_wraps() {
        let mut dst = vec![0u8; INPUT_BATCH_BLOCK_BYTES];
        let lanes = 1usize << (usize::BITS - INPUT_BATCH_BLOCK_BYTES.trailing_zeros());
        assert_eq!(lanes.wrapping_mul(dst.len()), 0);
        mul_acc_input_batch_prepared_interleaved(&mut dst, &[], &[], lanes);
    }

    /// An exact-size staging area for a large source still passes the check:
    /// it is the length every caller already allocates.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn split_encode_scatter_accepts_exact_staging_for_a_large_source() {
        if !altmap_supported() {
            return;
        }
        let len = 4 << 20;
        let src: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut staging = vec![0u8; len * FOLDED_GROUP];
        split_encode_scatter(&src, &mut staging, FOLDED_GROUP - 1);
    }

    // -----------------------------------------------------------------------
    // SSSE3 altmap tier (ParPar `gf16_shuffle_ssse3` port).
    //
    // These call the 128-bit functions directly behind an
    // `is_x86_feature_detected!("ssse3")` guard, the established
    // force-a-backend idiom in this module, so they exercise the tier on AVX2
    // and GFNI hosts too rather than only on no-AVX silicon.
    // -----------------------------------------------------------------------

    /// The 128-bit split layout must be *byte-identical* to the 256-bit one:
    /// one staging area has to feed either kernel, and the par2 controller
    /// mixes `altmap_encode` with `split_encode_scatter` freely.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn ssse3_split_layout_matches_avx2_bytes() {
        if !is_x86_feature_detected!("ssse3") {
            return;
        }
        for len in [0usize, 32, 64, 1024, 1026, 4096, 21826, 65536] {
            let original: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();

            // Roundtrip through the 128-bit pair.
            let mut sse = original.clone();
            unsafe { split_encode_ssse3(&mut sse) };
            if len >= 32 {
                assert_ne!(sse, original, "encode must change aligned data (len {len})");
            }

            // Byte-identity against the 256-bit encoder on hosts that have it.
            if is_x86_feature_detected!("avx2") {
                let mut avx = original.clone();
                unsafe { split_encode_avx2(&mut avx) };
                assert_eq!(sse, avx, "split encode layout differs at len {len}");
            }

            unsafe { split_decode_ssse3(&mut sse) };
            assert_eq!(sse, original, "roundtrip mismatch at len {len}");
        }

        // Scatter must land blocks at the same offsets with the same bytes.
        for len in [32usize, 4096, 21824] {
            let src: Vec<u8> = (0..len).map(|i| ((i * 17 + 5) % 256) as u8).collect();
            for lane in 0..FOLDED_GROUP {
                let mut sse = vec![0u8; len * FOLDED_GROUP];
                unsafe { split_encode_scatter_ssse3(&src, &mut sse, lane, len) };
                if is_x86_feature_detected!("avx2") {
                    let mut avx = vec![0u8; len * FOLDED_GROUP];
                    unsafe { split_encode_scatter_avx2(&src, &mut avx, lane, len) };
                    assert_eq!(sse, avx, "scatter layout differs len={len} lane={lane}");
                }
            }
        }
    }

    /// The ported kernel against the scalar reference, over the same matrix the
    /// AVX2 shuffle2x kernel is held to.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn ssse3_shuffle_group_matches_scalar() {
        if !is_x86_feature_detected!("ssse3") {
            return;
        }
        let factor_sets: [[u16; FOLDED_GROUP]; 4] = [
            [0x0001, 0x1234, 0x0000, 0xABCD, 0x8000, 0x00FF],
            [0x7F7F, 0x0002, 0xFFFF, 0x0001, 0x4321, 0x0000],
            [0x1111, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000],
            [0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000],
        ];
        for factors in factor_sets {
            for len in [32usize, 1024, 4096, 21824, 65536] {
                let inputs: Vec<Vec<u8>> = (0..FOLDED_GROUP)
                    .map(|idx| {
                        (0..len)
                            .map(|i| ((i * (idx + 7) + 13) % 256) as u8)
                            .collect()
                    })
                    .collect();

                let mut reference = vec![0x5Au8; len];
                for (factor, input) in factors.iter().zip(inputs.iter()) {
                    mul_acc_region(*factor, input, &mut reference);
                }

                let mut staging = vec![0u8; len * FOLDED_GROUP];
                for (lane, input) in inputs.iter().enumerate() {
                    unsafe { split_encode_scatter_ssse3(input, &mut staging, lane, len) };
                }
                let tables: Vec<Shuffle2xTables> = factors
                    .iter()
                    .map(|&f| precompute_shuffle2x_tables(f))
                    .collect();
                let table_refs: [&Shuffle2xTables; FOLDED_GROUP] = [
                    &tables[0], &tables[1], &tables[2], &tables[3], &tables[4], &tables[5],
                ];

                let mut dst = vec![0x5Au8; len];
                unsafe { split_encode_ssse3(&mut dst) };
                unsafe { mul_acc_shuffle_group_ssse3(&mut dst, &staging, &table_refs) };
                unsafe { split_decode_ssse3(&mut dst) };

                assert_eq!(dst, reference, "ssse3 kernel mismatch at len {len}");
            }
        }
    }

    /// Byte-identity against the AVX2 shuffle2x kernel it stands in for: same
    /// staging, same tables, same destination — the two must agree bit for bit,
    /// not merely both agree with scalar.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn ssse3_shuffle_group_matches_avx2_kernel() {
        if !is_x86_feature_detected!("ssse3") || !is_x86_feature_detected!("avx2") {
            return;
        }
        for groups in [1usize, 2, 3, 5] {
            for len in [32usize, 4096, 21824] {
                let factor_sets: Vec<[u16; FOLDED_GROUP]> = (0..groups)
                    .map(|g| {
                        let mut set = [0u16; FOLDED_GROUP];
                        for (l, slot) in set.iter_mut().enumerate() {
                            *slot = match (g + l) % 5 {
                                0 => 0x0000,
                                1 => 0x0001,
                                _ => (0x2F1Du16)
                                    .wrapping_mul((g * FOLDED_GROUP + l + 1) as u16)
                                    .wrapping_add(0x0101),
                            };
                        }
                        set
                    })
                    .collect();

                let stagings: Vec<Vec<u8>> = (0..groups)
                    .map(|g| {
                        let mut staging = vec![0u8; len * FOLDED_GROUP];
                        for l in 0..FOLDED_GROUP {
                            let input: Vec<u8> = (0..len)
                                .map(|i| ((i * (g * 7 + l + 3) + 29) % 256) as u8)
                                .collect();
                            unsafe { split_encode_scatter_ssse3(&input, &mut staging, l, len) };
                        }
                        staging
                    })
                    .collect();
                let tables: Vec<Vec<Shuffle2xTables>> = factor_sets
                    .iter()
                    .map(|set| {
                        set.iter()
                            .map(|&f| precompute_shuffle2x_tables(f))
                            .collect()
                    })
                    .collect();

                let mut sse = vec![0xA5u8; len];
                let mut avx = vec![0xA5u8; len];
                unsafe { split_encode_ssse3(&mut sse) };
                unsafe { split_encode_avx2(&mut avx) };
                for group in 0..groups {
                    let refs: [&Shuffle2xTables; FOLDED_GROUP] = [
                        &tables[group][0],
                        &tables[group][1],
                        &tables[group][2],
                        &tables[group][3],
                        &tables[group][4],
                        &tables[group][5],
                    ];
                    unsafe { mul_acc_shuffle_group_ssse3(&mut sse, &stagings[group], &refs) };
                    unsafe { mul_acc_shuffle2x_group_avx2(&mut avx, &stagings[group], &refs) };
                }
                assert_eq!(
                    sse, avx,
                    "ssse3 vs avx2 kernel differ groups={groups} len={len}"
                );
            }
        }
    }

    /// The eight tables the 128-bit kernel reads back out of `Shuffle2xTables`
    /// must be exactly `precompute_mul_tables`' `t[0..8]`.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn ssse3_table_recovery_matches_nibble_tables() {
        if !is_x86_feature_detected!("ssse3") {
            return;
        }
        for factor in (0..=0xFFFFu32).step_by(1021).map(|f| f as u16) {
            let expected = precompute_mul_tables(factor).tables;
            let packed = precompute_shuffle2x_tables(factor);
            let loaded = unsafe { load_shuffle_tables_128(&packed) };
            for (idx, want) in expected.iter().enumerate() {
                let mut got = [0u8; 16];
                unsafe {
                    crate::x86_arch::_mm_storeu_si128(
                        got.as_mut_ptr() as *mut crate::x86_arch::__m128i,
                        loaded.t[idx],
                    )
                };
                assert_eq!(&got, want, "table {idx} mismatch for factor {factor:#06x}");
            }
        }
    }

    /// Test the CLMUL dispatch path specifically (>2 non-zero factors).
    #[test]
    fn multi_region_clmul_path() {
        // 8 factors ensures CLMUL is selected on aarch64 (threshold is >2).
        let src: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        let factors = [
            0x1234u16, 0x5678, 0x9ABC, 0xDEF0, 0x1111, 0x2222, 0x3333, 0x4444,
        ];

        let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 4096]).collect();
        for (i, &factor) in factors.iter().enumerate() {
            mul_acc_region(factor, &src, &mut reference[i]);
        }

        let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 4096]).collect();
        {
            let mut pairs: Vec<FactorDst<'_>> = factors
                .iter()
                .zip(multi.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        }

        for (i, &factor) in factors.iter().enumerate() {
            assert_eq!(
                multi[i], reference[i],
                "CLMUL path mismatch for factor={factor:#06x}"
            );
        }
    }

    /// Test CLMUL with all possible factor edge cases mixed in.
    #[test]
    fn multi_region_clmul_with_edge_factors() {
        let src: Vec<u8> = (0..256).map(|i| (i % 256) as u8).collect();
        // Mix of: zero (skip), one (XOR), normal, and high-bit factors.
        let factors = [0x0000u16, 0x0001, 0xFFFF, 0x8000, 0x0002, 0x7FFF];

        let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x55u8; 256]).collect();
        for (i, &factor) in factors.iter().enumerate() {
            mul_acc_region(factor, &src, &mut reference[i]);
        }

        let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x55u8; 256]).collect();
        {
            let mut pairs: Vec<FactorDst<'_>> = factors
                .iter()
                .zip(multi.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        }

        for (i, &factor) in factors.iter().enumerate() {
            assert_eq!(
                multi[i], reference[i],
                "CLMUL edge mismatch for factor={factor:#06x}"
            );
        }
    }

    /// Direct reference test for both multi-region CLMUL flavors (plain and
    /// EOR3-reduction), across block-tail straddles and 0/1 factor edges.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn multi_region_clmul_flavors_match_scalar() {
        for &len in &[32usize, 94, 4096, 4094] {
            let src: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let factors = [0u16, 1, 2, 0x8000, 0xFFFF, 0x1234];

            let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x5Au8; len]).collect();
            for (i, &factor) in factors.iter().enumerate() {
                mul_acc_region_scalar(factor, &src, &mut reference[i]);
            }

            for sha3 in [false, true] {
                if sha3 && !clmul_sha3_available() {
                    continue;
                }
                let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0x5Au8; len]).collect();
                {
                    let mut pairs: Vec<FactorDst<'_>> = factors
                        .iter()
                        .zip(multi.iter_mut())
                        .map(|(&factor, dst)| FactorDst {
                            factor,
                            dst: dst.as_mut_slice(),
                        })
                        .collect();
                    if sha3 {
                        unsafe { mul_acc_multi_region_clmul_sha3(&mut pairs, &src) };
                    } else {
                        unsafe { mul_acc_multi_region_clmul(&mut pairs, &src) };
                    }
                }
                for (i, &factor) in factors.iter().enumerate() {
                    assert_eq!(
                        multi[i], reference[i],
                        "flavor sha3={sha3} len={len} factor={factor:#06x}"
                    );
                }
            }
        }
    }

    /// Exhaustive factor sweep for the CLMUL multi-region path.
    #[test]
    fn multi_region_clmul_factor_sweep() {
        let src: Vec<u8> = (0..32).collect();

        // Test groups of 4 factors at a time across the full range.
        for base in (2..=0xFFFCu16).step_by(1024) {
            let factors = [base, base + 1, base + 2, base + 3];

            let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 32]).collect();
            for (i, &factor) in factors.iter().enumerate() {
                mul_acc_region(factor, &src, &mut reference[i]);
            }

            let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 32]).collect();
            {
                let mut pairs: Vec<FactorDst<'_>> = factors
                    .iter()
                    .zip(multi.iter_mut())
                    .map(|(&factor, dst)| FactorDst {
                        factor,
                        dst: dst.as_mut_slice(),
                    })
                    .collect();
                mul_acc_multi_region(&mut pairs, &src);
            }

            for (i, &factor) in factors.iter().enumerate() {
                assert_eq!(
                    multi[i], reference[i],
                    "CLMUL sweep mismatch for factor={factor:#06x}"
                );
            }
        }
    }

    /// Verify the SSSE3 kernel in isolation by testing buffer sizes that are
    /// exactly 16 bytes (one SSSE3 iteration) and 16+tail. On x86 with AVX2,
    /// mul_acc_region dispatches to AVX2 which falls through to SSSE3 for
    /// the 16-byte remainder, so we test the SSSE3 path via the tail.
    #[test]
    fn ssse3_tail_matches_scalar() {
        // 48 bytes = one AVX2 iteration (32) + one SSSE3 iteration (16)
        // The SSSE3 path processes the remaining 16 bytes after AVX2.
        for size in [16, 48, 80] {
            for factor in [2u16, 0x1234, 0xABCD, 0xFFFF, 0x8000] {
                let src: Vec<u8> = (0..size).map(|i| (i * 13 % 256) as u8).collect();
                let mut dst_dispatched = vec![0x77u8; size];
                let mut dst_scalar = dst_dispatched.clone();

                mul_acc_region(factor, &src, &mut dst_dispatched);
                mul_acc_region_scalar(factor, &src, &mut dst_scalar);
                assert_eq!(
                    dst_dispatched, dst_scalar,
                    "SSSE3 tail mismatch for factor={factor:#06x}, size={size}"
                );
            }
        }
    }

    /// Large-buffer factor sweep: ensures SIMD main loop + tail handling
    /// is correct across many factors with a buffer large enough to exercise
    /// multiple SIMD iterations. 4094 bytes deliberately misses every block
    /// size, so each factor walks the full delegation chain (e.g. on x86:
    /// 128-byte AVX-512 blocks → one 64-byte AVX2 block → one 32-byte SSSE3
    /// block → scalar words; on aarch64: 32-byte NEON blocks → scalar).
    #[test]
    fn large_buffer_factor_sweep() {
        let src: Vec<u8> = (0..4094).map(|i| (i % 256) as u8).collect();

        for factor in (2..=0xFFFFu16).step_by(127) {
            let mut dst_dispatched = vec![0x33u8; 4094];
            let mut dst_scalar = dst_dispatched.clone();

            mul_acc_region(factor, &src, &mut dst_dispatched);
            mul_acc_region_scalar(factor, &src, &mut dst_scalar);
            assert_eq!(
                dst_dispatched, dst_scalar,
                "large buffer mismatch for factor={factor:#06x}"
            );
        }
    }

    /// Multi-region with many factors and large buffers — exercises the
    /// multi-region SIMD kernel's main loop across all dispatch paths.
    #[test]
    fn multi_region_large_factor_sweep() {
        let src: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();

        for base in (2..=0xFFF0u16).step_by(4096) {
            let factors = [base, base + 1, base + 2, base + 3, base + 4, base + 5];

            let mut reference: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 4096]).collect();
            for (i, &factor) in factors.iter().enumerate() {
                mul_acc_region(factor, &src, &mut reference[i]);
            }

            let mut multi: Vec<Vec<u8>> = factors.iter().map(|_| vec![0u8; 4096]).collect();
            {
                let mut pairs: Vec<FactorDst<'_>> = factors
                    .iter()
                    .zip(multi.iter_mut())
                    .map(|(&factor, dst)| FactorDst {
                        factor,
                        dst: dst.as_mut_slice(),
                    })
                    .collect();
                mul_acc_multi_region(&mut pairs, &src);
            }

            for (i, &factor) in factors.iter().enumerate() {
                assert_eq!(
                    multi[i], reference[i],
                    "multi-region large sweep mismatch for factor={factor:#06x}"
                );
            }
        }
    }

    /// Verify dispatch with non-power-of-2 buffer sizes that stress tail
    /// handling across all SIMD widths (scalar remainder after 128/64/32-byte
    /// SIMD blocks).
    #[test]
    fn non_aligned_sizes_stress() {
        let factor = 0xCAFEu16;
        // Sizes straddling every kernel's block size (NEON/SSSE3 32, AVX2 64,
        // AVX-512 128) plus in-between remainders: 30/32/34 cross the 32-byte
        // block, 62/64/66 the 64-byte block, 126/128/130 the 128-byte block,
        // and 94/96/158/194/226/258 leave mixed multi-width tails.
        for size in [
            2, 6, 10, 14, 18, 22, 30, 32, 34, 46, 50, 62, 64, 66, 94, 96, 98, 126, 128, 130, 158,
            194, 226, 258,
        ] {
            let src: Vec<u8> = (0..size).map(|i| ((i * 31) % 256) as u8).collect();
            let mut dst_dispatched = vec![0xBBu8; size];
            let mut dst_scalar = dst_dispatched.clone();

            mul_acc_region(factor, &src, &mut dst_dispatched);
            mul_acc_region_scalar(factor, &src, &mut dst_scalar);
            assert_eq!(
                dst_dispatched, dst_scalar,
                "non-aligned size mismatch for size={size}"
            );
        }
    }
}

/// Every 32-bit ARM routine against the scalar field definition: lengths
/// through two blocks past each loop boundary, every source and destination
/// alignment 0..15, factors 0, 1, generator powers, edges and random words.
#[cfg(all(test, target_arch = "arm", target_endian = "little"))]
pub(crate) mod arm_tests {
    use super::*;
    use crate::gf;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.next() as u8).collect()
        }
    }

    /// Factors: the trivial ones, generator powers, edge words and random.
    fn factors(rng: &mut Rng) -> Vec<u16> {
        let mut out = vec![0, 1, 2, 3, 0x8000, 0xFFFF, 0x100B];
        out.extend([7u32, 15, 16, 100, 1000, 65534].map(|e| gf::pow(2, e)));
        out.extend((0..3).map(|_| rng.next() as u16));
        out
    }

    /// (length, source alignment, destination alignment) cases: every even
    /// length up to 7 blocks at four alignment pairs, and the lengths around
    /// each block boundary at all 256 pairs.
    fn cases() -> Vec<(usize, usize, usize)> {
        let mut out = Vec::new();
        for len in (0..=224).step_by(2) {
            for (s, d) in [(0, 0), (1, 2), (15, 15), (7, 0)] {
                out.push((len, s, d));
            }
        }
        for len in [0usize, 2, 30, 32, 34, 62, 64, 66, 96, 130] {
            for s in 0..16 {
                for d in 0..16 {
                    out.push((len, s, d));
                }
            }
        }
        out
    }

    /// `len` bytes at `align` past a 16-byte boundary, inside a padded
    /// buffer whose padding is checked by [`Placed::check`].
    struct Placed {
        buf: Vec<u8>,
        at: usize,
        len: usize,
    }

    const PAD: u8 = 0xC3;

    impl Placed {
        fn new(data: &[u8], align: usize) -> Self {
            let mut buf = vec![PAD; data.len() + 64];
            let base = buf.as_ptr() as usize;
            let at = (16 - base % 16) % 16 + align;
            buf[at..at + data.len()].copy_from_slice(data);
            Self {
                buf,
                at,
                len: data.len(),
            }
        }

        fn get(&self) -> &[u8] {
            &self.buf[self.at..self.at + self.len]
        }

        fn get_mut(&mut self) -> &mut [u8] {
            &mut self.buf[self.at..self.at + self.len]
        }

        /// The padding around the region is untouched.
        fn check(&self, what: &str) {
            let outside = self.buf[..self.at]
                .iter()
                .chain(&self.buf[self.at + self.len..]);
            assert!(
                outside.into_iter().all(|&b| b == PAD),
                "{what}: wrote outside"
            );
        }
    }

    fn word(bytes: &[u8], i: usize) -> u16 {
        u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]])
    }

    /// `f * x` over the whole blocks of `x` (the routines' reach); the tail
    /// is left as it was.
    fn scaled_blocks(f: u16, x: &[u8]) -> Vec<u8> {
        let mut out = x.to_vec();
        for i in 0..x.len() / 32 * 16 {
            out[2 * i..2 * i + 2].copy_from_slice(&gf::mul(f, word(x, i)).to_le_bytes());
        }
        out
    }

    fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b).map(|(x, y)| x ^ y).collect()
    }

    /// Only whole blocks of `full` replace `base`.
    fn blocks_of(base: &[u8], full: &[u8]) -> Vec<u8> {
        let end = base.len() / 32 * 32;
        let mut out = base.to_vec();
        out[..end].copy_from_slice(&full[..end]);
        out
    }

    #[test]
    fn arm_host_runs_the_neon_routines() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        if crate::arm::pinned_off() {
            assert!(!crate::arm::neon());
            assert_eq!(LinearBackend::Auto.kernel(), LinearKernel::Scalar);
            assert_ne!(crate::gf8::kernel_name(), "neon");
            assert_eq!(input_batch_width(), 1);
            eprintln!(
                "arm: NEON pinned off, scalar selected (gf8 {})",
                crate::gf8::kernel_name()
            );
        } else {
            assert_eq!(LinearBackend::Auto.kernel(), LinearKernel::Neon);
            assert_eq!(crate::gf8::kernel_name(), "neon");
            eprintln!("arm: NEON routines selected");
        }
    }

    #[test]
    fn arm_mul_acc_region_matches_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for f in factors(&mut rng) {
            let tables = precompute_mul_tables(f);
            for (len, sa, da) in cases() {
                let src = rng.bytes(len);
                let dst = rng.bytes(len);
                let mut want = dst.clone();
                mul_acc_region_scalar(f, &src, &mut want);
                let s = Placed::new(&src, sa);
                let mut d = Placed::new(&dst, da);
                unsafe { mul_acc_region_arm(&tables, s.get(), d.get_mut()) };
                assert_eq!(d.get(), &want[..], "f={f:#x} len={len} sa={sa} da={da}");
                d.check("mul_acc");
                // The public entry, factor 1 through the XOR routine.
                let mut d = Placed::new(&dst, da);
                mul_acc_region(f, s.get(), d.get_mut());
                assert_eq!(d.get(), &want[..], "dispatch f={f:#x} len={len}");
                d.check("mul_acc_region");
            }
        }
    }

    #[test]
    fn arm_map_matches_scalar_in_place_and_apart() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0xB5AD_4ECE_DA1C_E2A9);
        for f in factors(&mut rng) {
            let tables = precompute_mul_tables(f);
            for (len, sa, da) in cases() {
                let src = rng.bytes(len);
                let dst = rng.bytes(len);
                let blocks = len / 32;
                let want = blocks_of(&dst, &scaled_blocks(f, &src));
                let s = Placed::new(&src, sa);
                let mut d = Placed::new(&dst, da);
                let t = tables.tables.as_ptr().cast();
                unsafe {
                    crate::arm::gf16_map(t, s.get().as_ptr(), d.get_mut().as_mut_ptr(), blocks)
                };
                assert_eq!(d.get(), &want[..], "map f={f:#x} len={len} sa={sa} da={da}");
                d.check("map");
                let mut row = Placed::new(&src, sa);
                let p = row.get_mut().as_mut_ptr();
                unsafe { crate::arm::gf16_map(t, p, p, blocks) };
                assert_eq!(row.get(), &blocks_of(&src, &scaled_blocks(f, &src))[..]);
                row.check("map in place");
            }
        }
    }

    #[test]
    fn arm_butterflies_match_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for f in factors(&mut rng) {
            let tables = precompute_mul_tables(f);
            let t = tables.tables.as_ptr().cast();
            for (len, la, ra) in cases() {
                let left = rng.bytes(len);
                let right = rng.bytes(len);
                let blocks = len / 32;
                // Forward: l ^= f*r; r ^= l.
                let l1 = blocks_of(&left, &xor(&left, &scaled_blocks(f, &right)));
                let r1 = blocks_of(&right, &xor(&right, &l1));
                let mut l = Placed::new(&left, la);
                let mut r = Placed::new(&right, ra);
                unsafe {
                    crate::arm::gf16_butterfly_fwd(
                        t,
                        l.get_mut().as_mut_ptr(),
                        r.get_mut().as_mut_ptr(),
                        blocks,
                    )
                };
                assert_eq!(
                    (l.get(), r.get()),
                    (&l1[..], &r1[..]),
                    "fwd f={f:#x} len={len}"
                );
                l.check("fwd l");
                r.check("fwd r");
                // Inverse undoes it.
                unsafe {
                    crate::arm::gf16_butterfly_inv(
                        t,
                        l.get_mut().as_mut_ptr(),
                        r.get_mut().as_mut_ptr(),
                        blocks,
                    )
                };
                assert_eq!(
                    (l.get(), r.get()),
                    (&left[..], &right[..]),
                    "inv f={f:#x} len={len}"
                );
                l.check("inv l");
                r.check("inv r");
            }
        }
    }

    #[test]
    fn arm_radix4_matches_two_butterfly_stages() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0x0123_4567_89AB_CDEF);
        let fs = factors(&mut rng);
        for (round, (len, sa, da)) in cases().into_iter().enumerate().step_by(3) {
            let [fo, fa, fb] = [0, 1, 2].map(|k| fs[(round + 5 * k) % fs.len()]);
            let tables = [fo, fa, fb].map(precompute_mul_tables);
            let rows: [Vec<u8>; 4] = std::array::from_fn(|_| rng.bytes(len));
            let fwd = |l: &mut Vec<u8>, r: &mut Vec<u8>, f: u16| {
                *l = blocks_of(l, &xor(l, &scaled_blocks(f, r)));
                *r = blocks_of(r, &xor(r, l));
            };
            let [mut a, mut b, mut c, mut d] = rows.clone();
            fwd(&mut a, &mut c, fo);
            fwd(&mut b, &mut d, fo);
            fwd(&mut a, &mut b, fa);
            fwd(&mut c, &mut d, fb);
            let aligns = [sa, da, (sa + 5) % 16, (da + 9) % 16];
            let mut placed: [Placed; 4] = std::array::from_fn(|k| Placed::new(&rows[k], aligns[k]));
            let [pa, pb, pc, pd] = &mut placed;
            let mut args = crate::arm::Radix4Args {
                tables: tables.each_ref().map(|t| t.tables.as_ptr().cast()),
                rows: [pa.get_mut(), pb.get_mut(), pc.get_mut(), pd.get_mut()]
                    .map(<[u8]>::as_mut_ptr),
                blocks: len / 32,
            };
            unsafe { crate::arm::gf16_radix4_fwd(&args) };
            for (k, want) in [&a, &b, &c, &d].into_iter().enumerate() {
                assert_eq!(placed[k].get(), &want[..], "radix4 fwd row {k} len={len}");
                placed[k].check("radix4 fwd");
            }
            let [pa, pb, pc, pd] = &mut placed;
            args.rows =
                [pa.get_mut(), pb.get_mut(), pc.get_mut(), pd.get_mut()].map(<[u8]>::as_mut_ptr);
            unsafe { crate::arm::gf16_radix4_inv(&args) };
            for (k, want) in rows.iter().enumerate() {
                assert_eq!(placed[k].get(), &want[..], "radix4 inv row {k} len={len}");
                placed[k].check("radix4 inv");
            }
        }
    }

    #[test]
    fn arm_accumulate_pair_matches_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let fs = factors(&mut rng);
        for (round, (len, sa, da)) in cases().into_iter().enumerate() {
            let (fa, fb) = (fs[round % fs.len()], fs[(round / 3 + 4) % fs.len()]);
            let tables = [fa, fb].map(precompute_mul_tables);
            let (x, y, dst) = (rng.bytes(len), rng.bytes(len), rng.bytes(len));
            let want = blocks_of(
                &dst,
                &xor(&xor(&dst, &scaled_blocks(fa, &x)), &scaled_blocks(fb, &y)),
            );
            let (px, py) = (Placed::new(&x, sa), Placed::new(&y, (sa + 3) % 16));
            let mut pd = Placed::new(&dst, da);
            let args = crate::arm::PairArgs {
                tables: tables.each_ref().map(|t| t.tables.as_ptr().cast()),
                src: [px.get().as_ptr(), py.get().as_ptr()],
                dst: pd.get_mut().as_mut_ptr(),
                blocks: len / 32,
            };
            unsafe { crate::arm::gf16_accumulate_pair(&args) };
            assert_eq!(pd.get(), &want[..], "pair fa={fa:#x} fb={fb:#x} len={len}");
            pd.check("pair");
        }
    }

    #[test]
    fn arm_xor_blocks_matches_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0x94D0_49BB_1331_11EB);
        for (len, sa, da) in cases() {
            let (src, dst) = (rng.bytes(len), rng.bytes(len));
            let want = xor(&dst, &src);
            let s = Placed::new(&src, sa);
            let mut d = Placed::new(&dst, da);
            unsafe { xor_acc_blocked_arm(d.get_mut(), s.get().as_ptr(), INPUT_BATCH_BLOCK_BYTES) };
            assert_eq!(d.get(), &want[..], "xor len={len} sa={sa} da={da}");
            d.check("xor");
        }
    }

    /// Source counts that walk every narrow CLMUL width, the wide pass, each
    /// wide-plus-narrow split and a second wide group.
    const COUNTS: [usize; 23] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 24, 26, 34,
    ];
    const BATCH_LENS: [usize; 9] = [0, 2, 30, 32, 34, 64, 98, 130, 4094];

    #[test]
    fn arm_multi_region_matches_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0xBF58_476D_1CE4_E5B9);
        let fs = factors(&mut rng);
        for clmul in [false, true] {
            for count in COUNTS {
                for (round, len) in BATCH_LENS.into_iter().enumerate() {
                    let src = rng.bytes(len);
                    let factor_of = |k: usize| fs[(round + 7 * k) % fs.len()];
                    let dsts: Vec<Vec<u8>> = (0..count).map(|_| rng.bytes(len)).collect();
                    let mut placed: Vec<Placed> = dsts
                        .iter()
                        .enumerate()
                        .map(|(k, d)| Placed::new(d, (k * 5 + round) % 16))
                        .collect();
                    let s = Placed::new(&src, round % 16);
                    let mut pairs: Vec<FactorDst<'_>> = placed
                        .iter_mut()
                        .enumerate()
                        .map(|(k, p)| FactorDst {
                            factor: factor_of(k),
                            dst: p.get_mut(),
                        })
                        .collect();
                    unsafe { mul_acc_multi_region_arm(&mut pairs, s.get(), clmul) };
                    drop(pairs);
                    for (k, (p, d)) in placed.iter().zip(&dsts).enumerate() {
                        let mut want = d.clone();
                        mul_acc_region_scalar(factor_of(k), &src, &mut want);
                        assert_eq!(
                            p.get(),
                            &want[..],
                            "multi clmul={clmul} count={count} len={len} k={k}"
                        );
                        p.check("multi");
                    }
                }
            }
        }
    }

    /// This thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`), so time the
    /// scheduler gives other threads is not counted.
    pub(crate) fn thread_cpu() -> std::time::Duration {
        #[repr(C)]
        struct Timespec {
            sec: core::ffi::c_long,
            nsec: core::ffi::c_long,
        }
        unsafe extern "C" {
            fn clock_gettime(clock: core::ffi::c_int, ts: *mut Timespec) -> core::ffi::c_int;
        }
        const CLOCK_THREAD_CPUTIME_ID: core::ffi::c_int = 3;
        let mut ts = Timespec { sec: 0, nsec: 0 };
        // SAFETY: `ts` is a valid, writable timespec for the call.
        let rc = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
        std::time::Duration::new(ts.sec as u64, ts.nsec as u32)
    }

    /// Rounds of the NEON/scalar alternation in [`pair`].
    const ROUNDS: usize = 6;

    /// NEON (`call(true)`) and scalar (`call(false)`) rates in MB/s (10^6
    /// bytes of `bytes` per call) by thread CPU time. Each side is calibrated
    /// to at least 50 ms a run; the rounds then alternate NEON and scalar and
    /// keep each side's fastest run. Also returns the lowest CPU/wall share
    /// seen, as a check on how loaded the host was.
    pub(crate) fn pair(bytes: usize, mut call: impl FnMut(bool)) -> (f64, f64, f64) {
        use std::time::{Duration, Instant};
        let calls = [true, false].map(|neon| {
            call(neon);
            let mut calls = 1usize;
            loop {
                let start = thread_cpu();
                for _ in 0..calls {
                    call(neon);
                }
                if thread_cpu() - start >= Duration::from_millis(50) {
                    break calls;
                }
                calls *= 2;
            }
        });
        let mut best = [Duration::MAX; 2];
        let mut share = 1.0f64;
        for _ in 0..ROUNDS {
            for (side, neon) in [true, false].into_iter().enumerate() {
                let wall = Instant::now();
                let start = thread_cpu();
                for _ in 0..calls[side] {
                    call(neon);
                }
                let cpu = thread_cpu() - start;
                share = share.min(cpu.as_secs_f64() / wall.elapsed().as_secs_f64());
                best[side] = best[side].min(cpu);
            }
        }
        let rate = |side: usize| bytes as f64 * calls[side] as f64 / best[side].as_secs_f64() / 1e6;
        (rate(0), rate(1), share)
    }

    pub(crate) fn report(family: &str, name: &str, (neon, scalar, share): (f64, f64, f64)) {
        eprintln!(
            "arm {family} {name:<34} neon {neon:>9.1} MB/s  scalar {scalar:>8.1} MB/s  x{:>5.2}  cpu/wall {:.0}%",
            neon / scalar,
            share * 100.0
        );
    }

    /// One line per GF(2^16) routine: NEON against the scalar path it
    /// replaces, 1 MiB regions, one thread, thread CPU time. Run in release
    /// with `--ignored --nocapture`; it asserts nothing about time.
    #[test]
    #[ignore = "throughput measurement"]
    fn arm_gf16_throughput_vs_scalar() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        use std::hint::black_box;
        const LEN: usize = 1 << 20;
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);
        let srcs: Vec<Vec<u8>> = (0..16).map(|_| rng.bytes(LEN)).collect();
        let mut dsts: Vec<Vec<u8>> = (0..16).map(|_| rng.bytes(LEN)).collect();
        let factor = |k: usize| 0x1234u16.wrapping_add(0x0f1d * k as u16) | 2;
        let tables = precompute_mul_tables(factor(0));
        let line = |name: &str, rates| report("gf16", name, rates);
        {
            let (src, dst) = (&srcs[0], &mut dsts[0]);
            line(
                "mul_acc_region",
                pair(LEN, |neon| unsafe {
                    if neon {
                        mul_acc_region_arm(&tables, black_box(src), dst)
                    } else {
                        mul_acc_region_scalar(factor(0), black_box(src), dst)
                    }
                }),
            );
            line(
                "xor (factor 1)",
                pair(LEN, |neon| unsafe {
                    if neon {
                        xor_acc_blocked_arm(dst, black_box(src).as_ptr(), 32)
                    } else {
                        for (d, x) in dst.iter_mut().zip(black_box(src)) {
                            *d ^= x;
                        }
                    }
                }),
            );
        }

        // LinearMap16 rows: Auto selects the NEON routines, Scalar the
        // portable loops.
        let basis: [u16; 16] = std::array::from_fn(|bit| gf::mul(1 << bit, 0x1234));
        let basis2: [u16; 16] = std::array::from_fn(|bit| gf::mul(1 << bit, 0x0f1d));
        let maps = |backend| [basis, basis2, basis, basis2].map(|b| LinearMap16::new(b, backend));
        let both = [maps(LinearBackend::Auto), maps(LinearBackend::Scalar)];
        let words = |b: &[u8]| -> Vec<u16> {
            b.chunks(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect()
        };
        let mut rows: Vec<Vec<u16>> = (0..4).map(|k| words(&srcs[k])).collect();
        let (a, b, c) = (rows[1].clone(), rows[2].clone(), rows[3].clone());
        for (name, bytes, run) in [
            ("map", LEN, 0),
            ("butterfly fwd", 2 * LEN, 1),
            ("radix4 fwd", 4 * LEN, 2),
            ("accumulate_four", 4 * LEN, 3),
        ] {
            let [r0, r1, r2, r3] = &mut rows[..] else {
                unreachable!()
            };
            line(
                name,
                pair(bytes, |neon| {
                    let m = &both[usize::from(!neon)];
                    match run {
                        0 => m[0].map_in_place(black_box(&mut r0[..])),
                        1 => m[0].butterfly(&mut r0[..], &mut r1[..], false),
                        2 => LinearMap16::radix4(
                            &m[0],
                            [&m[1], &m[0]],
                            [&mut r0[..], &mut r1[..], &mut r2[..], &mut r3[..]],
                            false,
                        ),
                        _ => LinearMap16::accumulate_four(m, [&a, &b, &c, &a], &mut r0[..]),
                    }
                }),
            );
        }

        // Grouped kernels: 16 destinations, 3 and 16 sources, both layouts.
        for clmul in [false, true] {
            let name = if clmul {
                "multi_region clmul 1->16"
            } else {
                "multi_region tables 1->16"
            };
            line(
                name,
                pair(16 * LEN, |neon| {
                    if neon {
                        let mut fan: Vec<FactorDst<'_>> = dsts
                            .iter_mut()
                            .enumerate()
                            .map(|(k, d)| FactorDst {
                                factor: factor(k),
                                dst: d,
                            })
                            .collect();
                        unsafe { mul_acc_multi_region_arm(&mut fan, black_box(&srcs[0]), clmul) };
                    } else {
                        for (k, d) in dsts.iter_mut().enumerate() {
                            mul_acc_region_scalar(factor(k), black_box(&srcs[0]), d);
                        }
                    }
                }),
            );
        }
        let prepared: Vec<PreparedInputFactor> =
            (0..16).map(|k| prepare_input_factor(factor(k))).collect();
        let stream = interleave(&srcs, 16, LEN);
        for (count, clmul, interleaved) in [
            (3usize, false, false),
            (16, false, false),
            (3, true, false),
            (16, true, false),
            (16, true, true),
        ] {
            let list: Vec<(u16, Option<&PreparedInputFactor>, *const u8)> = (0..count)
                .map(|k| {
                    let src = if interleaved {
                        stream[k * 32..].as_ptr()
                    } else {
                        srcs[k].as_ptr()
                    };
                    (factor(k), Some(&prepared[k]), src)
                })
                .collect();
            let stride = if interleaved { 16 * 32 } else { 32 };
            let dst = &mut dsts[0];
            let name = format!(
                "input_batch {} x{count}{}",
                if clmul { "clmul" } else { "tables" },
                if interleaved { " interleaved" } else { "" }
            );
            line(
                &name,
                pair(count * LEN, |neon| unsafe {
                    if !neon {
                        for (k, src) in srcs.iter().enumerate().take(count) {
                            mul_acc_region_scalar(factor(k), black_box(src), dst);
                        }
                    } else if clmul {
                        mul_acc_input_batch_clmul_arm(dst, list.iter().copied(), stride)
                    } else {
                        mul_acc_input_batch_tables_arm(dst, list.iter().copied(), stride)
                    }
                }),
            );
        }
    }

    /// Lane `l`'s block `b` at `(b * lanes + l) * INPUT_BATCH_BLOCK_BYTES`,
    /// the last block short when `len` is not a whole number of blocks.
    fn interleave(inputs: &[Vec<u8>], lanes: usize, len: usize) -> Vec<u8> {
        let mut stream =
            vec![0u8; len.div_ceil(INPUT_BATCH_BLOCK_BYTES) * lanes * INPUT_BATCH_BLOCK_BYTES];
        for (lane, input) in inputs.iter().enumerate() {
            for (block, chunk) in input.chunks(INPUT_BATCH_BLOCK_BYTES).enumerate() {
                let start = (block * lanes + lane) * INPUT_BATCH_BLOCK_BYTES;
                stream[start..start + chunk.len()].copy_from_slice(chunk);
            }
        }
        stream
    }

    #[test]
    fn arm_input_batch_matches_scalar_in_both_layouts() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut rng = Rng(0x6A09_E667_F3BC_C908);
        let fs = factors(&mut rng);
        for clmul in [false, true] {
            for count in COUNTS {
                for (round, len) in BATCH_LENS.into_iter().enumerate() {
                    let factor: Vec<u16> =
                        (0..count).map(|k| fs[(round + 3 * k) % fs.len()]).collect();
                    let inputs: Vec<Vec<u8>> = (0..count).map(|_| rng.bytes(len)).collect();
                    let dst = rng.bytes(len);
                    let mut want = dst.clone();
                    for (f, x) in factor.iter().zip(&inputs) {
                        mul_acc_region_scalar(*f, x, &mut want);
                    }
                    let prepared: Vec<PreparedInputFactor> =
                        factor.iter().map(|&f| prepare_input_factor(f)).collect();
                    let run = |d: &mut [u8],
                               inputs: Vec<(u16, Option<&PreparedInputFactor>, *const u8)>,
                               stride: usize| unsafe {
                        if clmul {
                            mul_acc_input_batch_clmul_arm(d, inputs.into_iter(), stride)
                        } else {
                            mul_acc_input_batch_tables_arm(d, inputs.into_iter(), stride)
                        }
                    };
                    // Lane-major, every source at its own alignment, raw and
                    // prepared factors alternating.
                    let placed: Vec<Placed> = inputs
                        .iter()
                        .enumerate()
                        .map(|(k, x)| Placed::new(x, (k * 7 + round) % 16))
                        .collect();
                    let mut pd = Placed::new(&dst, (round * 3) % 16);
                    let list = placed
                        .iter()
                        .enumerate()
                        .map(|(k, p)| {
                            (
                                factor[k],
                                (k % 2 == 1).then(|| &prepared[k]),
                                p.get().as_ptr(),
                            )
                        })
                        .collect();
                    run(pd.get_mut(), list, INPUT_BATCH_BLOCK_BYTES);
                    assert_eq!(
                        pd.get(),
                        &want[..],
                        "lane-major clmul={clmul} count={count} len={len}"
                    );
                    pd.check("lane-major");
                    // Block-interleaved, `lanes` at least the source count.
                    let lanes = count.max(INPUT_BATCH_INTERLEAVE_LANES);
                    let stream = Placed::new(&interleave(&inputs, lanes, len), round % 16);
                    let mut pd = Placed::new(&dst, (round * 5) % 16);
                    let base = stream.get().as_ptr();
                    let list = (0..count)
                        .map(|k| {
                            (
                                factor[k],
                                Some(&prepared[k]),
                                base.wrapping_add(k * INPUT_BATCH_BLOCK_BYTES),
                            )
                        })
                        .collect();
                    run(pd.get_mut(), list, lanes * INPUT_BATCH_BLOCK_BYTES);
                    assert_eq!(
                        pd.get(),
                        &want[..],
                        "interleaved clmul={clmul} count={count} len={len}"
                    );
                    pd.check("interleaved");
                }
            }
        }
    }
}
