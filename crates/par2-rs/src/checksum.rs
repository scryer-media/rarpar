#[cfg(par2_md5_asm)]
use crate::md5_asm::Md5 as NativeMd5;
use crc_turbo::{CrcAlgorithm, Digest as CrcDigest};
#[cfg(par2_md5_rustcrypto)]
use md5::{Digest as Md5Digest, Md5 as RustCryptoMd5};

const ZERO_PAD_CHUNK: [u8; 8192] = [0u8; 8192];

/// Bytes one digest takes before the next digest takes the same bytes. The
/// digests of a slice that share a thread (CRC-32, the MD5 chains and
/// whatever the caller's `each` computes) advance in chunks this size, so the
/// bytes pass through the first-level cache once instead of once per digest.
const FOLD_CHUNK: usize = 16 * 1024;

/// Streaming CRC-32/ISO-HDLC.
///
/// Wraps [`crc_turbo::Digest`], whose runtime dispatch picks the widest fold the
/// CPU supports, including the 256-bit VPCLMULQDQ tier for x86-64 parts without
/// AVX-512.
#[derive(Clone)]
pub(crate) struct Crc32Hasher {
    inner: CrcDigest,
}

impl Crc32Hasher {
    pub(crate) fn new() -> Self {
        Self {
            inner: CrcDigest::new(CrcAlgorithm::Crc32IsoHdlc),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize(self) -> u32 {
        self.inner.finalize() as u32
    }
}

// MD5 backends. The assembly one (`md5_asm`) exists because RustCrypto `md-5`
// dropped its assembly after 0.10.0 and the pure-Rust code is too slow for
// PAR2's serial hashing on x86-64, while linking `aws-lc-sys` for one block
// function was too heavy and split consumers' dependency graphs; see
// `md5_asm.rs` for the full reasoning.
//
// With both backends compiled, only the assembly one is ever selected outside
// the tests, so the RustCrypto arm is dead in a non-test build of that
// configuration.
#[cfg_attr(all(par2_md5_asm, par2_md5_rustcrypto), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Par2Md5Backend {
    #[cfg(par2_md5_rustcrypto)]
    RustCrypto,
    #[cfg(par2_md5_asm)]
    Native,
}

const fn default_md5_backend() -> Par2Md5Backend {
    #[cfg(par2_md5_asm)]
    {
        Par2Md5Backend::Native
    }
    #[cfg(not(par2_md5_asm))]
    {
        Par2Md5Backend::RustCrypto
    }
}

#[derive(Clone)]
enum Md5StateInner {
    #[cfg(par2_md5_rustcrypto)]
    RustCrypto(RustCryptoMd5),
    #[cfg(par2_md5_asm)]
    Native(NativeMd5),
}

#[cfg(test)]
static PAIRED_UPDATES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Clone)]
pub(crate) struct Md5State {
    inner: Md5StateInner,
}

impl Md5State {
    pub(crate) fn new() -> Self {
        Self::new_with_backend(default_md5_backend())
    }

    fn new_with_backend(backend: Par2Md5Backend) -> Self {
        let inner = match backend {
            #[cfg(par2_md5_rustcrypto)]
            Par2Md5Backend::RustCrypto => Md5StateInner::RustCrypto(RustCryptoMd5::new()),
            #[cfg(par2_md5_asm)]
            Par2Md5Backend::Native => Md5StateInner::Native(NativeMd5::new()),
        };
        Self { inner }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match &mut self.inner {
            #[cfg(par2_md5_rustcrypto)]
            Md5StateInner::RustCrypto(state) => state.update(data),
            #[cfg(par2_md5_asm)]
            Md5StateInner::Native(state) => state.update(data),
        }
    }

    /// Advance two independent digests over two inputs, on the paired kernel
    /// when both are at the same block offset and the inputs are equally long.
    #[allow(irrefutable_let_patterns)]
    pub(crate) fn update_two(&mut self, other: &mut Self, x: &[u8], y: &[u8]) {
        #[cfg(par2_md5_asm)]
        if let (Md5StateInner::Native(left), Md5StateInner::Native(right)) =
            (&mut self.inner, &mut other.inner)
        {
            left.update_two(right, x, y);
            return;
        }
        self.update(x);
        other.update(y);
    }

    /// Chunks the paired MD5 kernel has taken since the process started.
    #[cfg(test)]
    pub(crate) fn paired_updates() -> usize {
        PAIRED_UPDATES.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[allow(irrefutable_let_patterns)]
    fn update_pair(&mut self, other: &mut Self, data: &[u8]) {
        #[cfg(par2_md5_asm)]
        if let (Md5StateInner::Native(left), Md5StateInner::Native(right)) =
            (&mut self.inner, &mut other.inner)
        {
            #[cfg(test)]
            PAIRED_UPDATES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            left.update_pair(right, data);
            return;
        }
        self.update(data);
        other.update(data);
    }

    pub(crate) fn finalize(self) -> [u8; 16] {
        match self.inner {
            #[cfg(par2_md5_rustcrypto)]
            Md5StateInner::RustCrypto(state) => state.finalize().into(),
            #[cfg(par2_md5_asm)]
            Md5StateInner::Native(state) => state.finalize(),
        }
    }
}

fn md5_with_backend(backend: Par2Md5Backend, data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5State::new_with_backend(backend);
    hasher.update(data);
    hasher.finalize()
}

/// Streaming CRC32 + MD5 checksum state for a single file slice.
///
/// Feeds data incrementally and produces the final (CRC32, MD5) pair that can
/// be compared against PAR2 IFSC checksum entries.
///
/// For the last slice of a file (which may be shorter than slice_size), the
/// PAR2 spec requires the remaining bytes to be zero-padded for checksum
/// computation. Call [`finalize`](SliceChecksumState::finalize) with the
/// `pad_to` parameter to handle this.
#[derive(Clone)]
pub struct SliceChecksumState {
    crc32: Crc32Hasher,
    md5: Md5State,
    bytes_fed: u64,
}

impl SliceChecksumState {
    /// Create a new checksum state.
    pub fn new() -> Self {
        Self {
            crc32: Crc32Hasher::new(),
            md5: Md5State::new(),
            bytes_fed: 0,
        }
    }

    /// Feed data into the checksum accumulators.
    pub fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(FOLD_CHUNK) {
            self.crc32.update(chunk);
            self.md5.update(chunk);
        }
        self.bytes_fed += data.len() as u64;
    }

    /// Feed the same bytes to the independent file and slice MD5 chains,
    /// interleaving their rounds where the native backend permits it.
    ///
    /// `each` sees every chunk, with its offset in `data`, between the CRC
    /// and the MD5 pass over it.
    pub(crate) fn update_with_file_hash<E>(
        &mut self,
        file: &mut FileHashState,
        data: &[u8],
        mut each: impl FnMut(usize, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        for (index, chunk) in data.chunks(FOLD_CHUNK).enumerate() {
            self.crc32.update(chunk);
            each(index * FOLD_CHUNK, chunk)?;
            self.md5.update_pair(&mut file.md5, chunk);
            self.bytes_fed += chunk.len() as u64;
            file.bytes_fed += chunk.len() as u64;
        }
        Ok(())
    }

    /// How many bytes have been fed so far.
    pub fn bytes_fed(&self) -> u64 {
        self.bytes_fed
    }

    /// Finalize and return (CRC32, MD5).
    ///
    /// If `pad_to` is specified and greater than `bytes_fed`, zero bytes are
    /// fed to reach that length (for the last slice of a file).
    pub fn finalize(mut self, pad_to: Option<u64>) -> (u32, [u8; 16]) {
        if let Some(target) = pad_to
            && target > self.bytes_fed
        {
            let mut remaining = target - self.bytes_fed;
            while remaining > 0 {
                let take = remaining.min(ZERO_PAD_CHUNK.len() as u64) as usize;
                self.crc32.update(&ZERO_PAD_CHUNK[..take]);
                self.md5.update(&ZERO_PAD_CHUNK[..take]);
                remaining -= take as u64;
            }
        }
        let crc = self.crc32.finalize();
        let md5 = self.md5.finalize();
        (crc, md5)
    }
}

impl Default for SliceChecksumState {
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming full-file MD5 hash state.
#[derive(Clone)]
pub struct FileHashState {
    md5: Md5State,
    bytes_fed: u64,
}

impl FileHashState {
    pub fn new() -> Self {
        Self {
            md5: Md5State::new(),
            bytes_fed: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.bytes_fed += data.len() as u64;
    }

    pub fn bytes_fed(&self) -> u64 {
        self.bytes_fed
    }

    pub fn finalize(self) -> [u8; 16] {
        self.md5.finalize()
    }

    /// Feed one whole slice to this file chain and return the slice's CRC-32
    /// and MD5, both zero-padded to `pad_to` when the slice is shorter. The
    /// two MD5 chains share one pass through the paired kernel where the
    /// native backend permits it, and the CRC advances with them. `each` sees
    /// every chunk, with its offset in the slice, between the two.
    pub(crate) fn update_with_slice_checksum<E>(
        &mut self,
        data: &[u8],
        pad_to: u64,
        mut each: impl FnMut(usize, &[u8]) -> Result<(), E>,
    ) -> Result<(u32, [u8; 16]), E> {
        let mut crc = Crc32Hasher::new();
        let mut slice = Md5State::new();
        for (index, chunk) in data.chunks(FOLD_CHUNK).enumerate() {
            crc.update(chunk);
            each(index * FOLD_CHUNK, chunk)?;
            slice.update_pair(&mut self.md5, chunk);
            self.bytes_fed += chunk.len() as u64;
        }
        let mut remaining = pad_to.saturating_sub(data.len() as u64);
        while remaining > 0 {
            let take = remaining.min(ZERO_PAD_CHUNK.len() as u64) as usize;
            crc.update(&ZERO_PAD_CHUNK[..take]);
            slice.update(&ZERO_PAD_CHUNK[..take]);
            remaining -= take as u64;
        }
        Ok((crc.finalize(), slice.finalize()))
    }

    /// Feed one whole slice to this file chain and return the slice's CRC-32,
    /// zero-padded to `pad_to` when the slice is shorter. `each` is as in
    /// [`Self::update_with_slice_checksum`].
    pub(crate) fn update_with_slice_crc<E>(
        &mut self,
        data: &[u8],
        pad_to: u64,
        mut each: impl FnMut(usize, &[u8]) -> Result<(), E>,
    ) -> Result<u32, E> {
        let mut crc = Crc32Hasher::new();
        for (index, chunk) in data.chunks(FOLD_CHUNK).enumerate() {
            crc.update(chunk);
            each(index * FOLD_CHUNK, chunk)?;
            self.md5.update(chunk);
            self.bytes_fed += chunk.len() as u64;
        }
        let mut remaining = pad_to.saturating_sub(data.len() as u64);
        while remaining > 0 {
            let take = remaining.min(ZERO_PAD_CHUNK.len() as u64) as usize;
            crc.update(&ZERO_PAD_CHUNK[..take]);
            remaining -= take as u64;
        }
        Ok(crc.finalize())
    }
}

/// Whether [`FileHashState::update_with_slice_checksum`] runs both chains through
/// the paired kernel for slices of `block_size` bytes. It needs the native
/// backend and slices that keep the file chain on a 64-byte block boundary;
/// otherwise the multi-buffer slice kernel is the cheaper arrangement.
pub(crate) const fn paired_slice_md5(block_size: u64) -> bool {
    cfg!(par2_md5_asm) && block_size > 0 && block_size.is_multiple_of(64)
}

impl Default for FileHashState {
    fn default() -> Self {
        Self::new()
    }
}

/// Combine two CRC32 values as if the underlying data were concatenated.
const CRC32_COMBINE_POLY: u32 = 0xEDB8_8320;

#[derive(Debug, Clone)]
pub struct Crc32CombineOp {
    op: Option<[u32; 32]>,
}

impl Crc32CombineOp {
    pub fn new(len2: u64) -> Self {
        if len2 == 0 {
            return Self { op: None };
        }

        let mut op = [0u32; 32];
        op[0] = CRC32_COMBINE_POLY;
        for (n, item) in op.iter_mut().enumerate().skip(1) {
            *item = 1 << (n - 1);
        }

        let mut tmp = [0u32; 32];
        for _ in 0..3 {
            crc32_mat_square(&mut tmp, &op);
            op = tmp;
        }

        let mut remaining = len2;
        let mut combined = [0u32; 32];
        for (n, item) in combined.iter_mut().enumerate() {
            *item = 1 << n;
        }
        while remaining > 0 {
            if remaining & 1 != 0 {
                let previous = combined;
                for n in 0..32 {
                    combined[n] = crc32_mat_vec(&op, previous[n]);
                }
            }
            remaining >>= 1;
            if remaining > 0 {
                crc32_mat_square(&mut tmp, &op);
                op = tmp;
            }
        }

        Self { op: Some(combined) }
    }

    pub fn combine(&self, crc1: u32, crc2: u32) -> u32 {
        match &self.op {
            Some(op) => crc32_mat_vec(op, crc1) ^ crc2,
            None => crc1,
        }
    }
}

/// Reverses a CRC32 concatenation operation for a fixed suffix length.
///
/// Given the CRC32 of `prefix || suffix` and the CRC32 of `suffix`, this
/// operator recovers the CRC32 of `prefix`. This is useful for PAR2's final
/// input slice, whose IFSC CRC includes zero-padding that is not part of the
/// file itself.
#[derive(Debug, Clone)]
pub struct Crc32UncombineOp {
    inverse: Option<[u32; 32]>,
}

impl Crc32UncombineOp {
    /// Create an inverse operator for a suffix with `len2` bytes.
    pub fn new(len2: u64) -> Self {
        let inverse = Crc32CombineOp::new(len2)
            .op
            .as_ref()
            .and_then(crc32_mat_invert);
        Self { inverse }
    }

    /// Recover the CRC32 before a suffix from the concatenated CRC32.
    ///
    /// `combined` must be the CRC32 of the concatenated data and `crc2` the
    /// CRC32 of its `len2`-byte suffix. For a zero-byte suffix this returns
    /// `combined` unchanged.
    pub fn uncombine(&self, combined: u32, crc2: u32) -> u32 {
        match &self.inverse {
            Some(inverse) => crc32_mat_vec(inverse, combined ^ crc2),
            None => combined,
        }
    }
}

#[inline]
fn crc32_mat_vec(mat: &[u32; 32], vec: u32) -> u32 {
    let mut result = 0u32;
    let mut v = vec;
    let mut i = 0;
    while v != 0 {
        if v & 1 != 0 {
            result ^= mat[i];
        }
        v >>= 1;
        i += 1;
    }
    result
}

fn crc32_mat_square(square: &mut [u32; 32], mat: &[u32; 32]) {
    for n in 0..32 {
        square[n] = crc32_mat_vec(mat, mat[n]);
    }
}

/// Invert a GF(2) matrix stored as the output vector for each input bit.
fn crc32_mat_invert(mat: &[u32; 32]) -> Option<[u32; 32]> {
    // Gaussian elimination is more convenient on rows, while the CRC helper
    // above stores columns. Transpose into rows first.
    let mut left = [0u32; 32];
    for (column, &column_bits) in mat.iter().enumerate() {
        for (row, row_bits) in left.iter_mut().enumerate() {
            if column_bits & (1 << row) != 0 {
                *row_bits |= 1 << column;
            }
        }
    }
    let mut right = [0u32; 32];
    for (row, item) in right.iter_mut().enumerate() {
        *item = 1 << row;
    }

    for column in 0..32 {
        let pivot = (column..32).find(|&row| left[row] & (1 << column) != 0)?;
        left.swap(column, pivot);
        right.swap(column, pivot);

        for row in 0..32 {
            if row != column && left[row] & (1 << column) != 0 {
                left[row] ^= left[column];
                right[row] ^= right[column];
            }
        }
    }

    debug_assert!(left.iter().enumerate().all(|(row, &bits)| bits == 1 << row));

    // Transpose the inverse back to the CRC helper's column representation.
    let mut inverse = [0u32; 32];
    for (input, inverse_column) in inverse.iter_mut().enumerate() {
        for (output, &row_bits) in right.iter().enumerate() {
            if row_bits & (1 << input) != 0 {
                *inverse_column |= 1 << output;
            }
        }
    }
    Some(inverse)
}

pub fn crc32_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    Crc32CombineOp::new(len2).combine(crc1, crc2)
}

/// Undo [`crc32_combine`] for a known suffix CRC and length.
pub fn crc32_uncombine(combined: u32, crc2: u32, len2: u64) -> u32 {
    Crc32UncombineOp::new(len2).uncombine(combined, crc2)
}

/// Compute CRC32 of a byte slice.
pub fn crc32(data: &[u8]) -> u32 {
    crc_turbo::crc32_iso_hdlc(data)
}

/// Zeros that [`crc32_zeros`] runs through the hasher; more are combined.
const ZERO_CRC_UNIT: u64 = 1 << 20;

/// CRC32 of `len` zero bytes. Past [`ZERO_CRC_UNIT`] the cost grows with the
/// logarithm of `len`, so a declared length never sets the work.
pub(crate) fn crc32_zeros(len: u64) -> u32 {
    let fed = |mut remaining: u64| {
        let mut hasher = Crc32Hasher::new();
        while remaining > 0 {
            let chunk = remaining.min(ZERO_PAD_CHUNK.len() as u64) as usize;
            hasher.update(&ZERO_PAD_CHUNK[..chunk]);
            remaining -= chunk as u64;
        }
        hasher.finalize()
    };
    let units = len / ZERO_CRC_UNIT;
    let rest = fed(len % ZERO_CRC_UNIT);
    if units == 0 {
        return rest;
    }
    let unit = fed(ZERO_CRC_UNIT);
    let mut crc = unit;
    let mut done = 1u64;
    for bit in (0..units.ilog2()).rev() {
        crc = crc32_combine(crc, crc, done * ZERO_CRC_UNIT);
        done *= 2;
        if units >> bit & 1 != 0 {
            crc = crc32_combine(crc, unit, ZERO_CRC_UNIT);
            done += 1;
        }
    }
    crc32_combine(crc, rest, len % ZERO_CRC_UNIT)
}

/// Compute CRC32 of a byte slice, zero-padding to `pad_to` bytes.
pub(crate) fn crc32_padded(data: &[u8], pad_to: u64) -> u32 {
    let mut remaining = pad_to.saturating_sub(data.len() as u64);
    if remaining > ZERO_CRC_UNIT {
        return crc32_combine(crc32(data), crc32_zeros(remaining), remaining);
    }
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    while remaining > 0 {
        let chunk = remaining.min(ZERO_PAD_CHUNK.len() as u64) as usize;
        hasher.update(&ZERO_PAD_CHUNK[..chunk]);
        remaining -= chunk as u64;
    }
    hasher.finalize()
}

/// Compute MD5 of a byte slice.
pub fn md5(data: &[u8]) -> [u8; 16] {
    md5_with_backend(default_md5_backend(), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn update_two_matches_separate_digests() {
        let bytes: Vec<u8> = (0..4096u32).map(|i| (i * 31 + 7) as u8).collect();
        // Prefixes put the chains mid-block, as a packet header does; chunk
        // lengths cover a partial block, whole blocks and a ragged tail.
        for prefix in [0usize, 36, 63, 64] {
            for chunks in [&[1usize, 27, 64, 500][..], &[1024, 1000, 3]] {
                let (mut left, mut right) = (Md5State::new(), Md5State::new());
                left.update(&bytes[..prefix]);
                right.update(&bytes[..prefix]);
                let (mut x, mut y) = (bytes[..prefix].to_vec(), bytes[..prefix].to_vec());
                let mut at = 0;
                for &len in chunks {
                    let (a, b) = (&bytes[at..at + len], &bytes[2000 + at..2000 + at + len]);
                    left.update_two(&mut right, a, b);
                    x.extend_from_slice(a);
                    y.extend_from_slice(b);
                    at += len;
                }
                assert_eq!(left.finalize(), md5(&x));
                assert_eq!(right.finalize(), md5(&y));
            }
        }
        // Chains at different offsets, or unequal inputs, still hash correctly.
        let (mut left, mut right) = (Md5State::new(), Md5State::new());
        left.update(&bytes[..5]);
        left.update_two(&mut right, &bytes[5..300], &bytes[..100]);
        assert_eq!(left.finalize(), md5(&bytes[..300]));
        assert_eq!(right.finalize(), md5(&bytes[..100]));
    }

    #[cfg(all(par2_md5_rustcrypto, not(par2_md5_asm)))]
    #[test]
    fn rust_only_md5_keeps_safe_streaming_pair_fallback() {
        use md5::Digest as _;
        assert_eq!(default_md5_backend(), Par2Md5Backend::RustCrypto);
        let data: Vec<u8> = (0..70000).map(|i| (i * 37 + 11) as u8).collect();
        for (prefix, other_prefix) in [(0, 0), (1, 63), (64, 64), (65, 129)] {
            for len in [0, 1, 55, 56, 63, 64, 65, 4097, 65536] {
                let (mut a, mut b) = (Md5State::new(), Md5State::new());
                let (mut ra, mut rb) = (md5::Md5::new(), md5::Md5::new());
                a.update(&data[..prefix]);
                ra.update(&data[..prefix]);
                b.update(&data[129..129 + other_prefix]);
                rb.update(&data[129..129 + other_prefix]);
                for chunk in data[256..256 + len].chunks(137) {
                    a.update_pair(&mut b, chunk);
                    ra.update(chunk);
                    rb.update(chunk);
                }
                assert_eq!(a.finalize(), <[u8; 16]>::from(ra.finalize()));
                assert_eq!(b.finalize(), <[u8; 16]>::from(rb.finalize()));
            }
        }
    }

    #[cfg(par2_md5_asm)]
    #[test]
    fn paired_assembly_matches_scalar_states_and_rust_pairs() {
        let before = crate::md5_pair_asm::executions();
        let mut seed = 0xf0c3_19b8_8457_2d61;
        let mut x = vec![0; 1024 + 64];
        let mut y = vec![0; 1024 + 64];
        for byte in x.iter_mut().chain(&mut y) {
            *byte = (next_pseudorandom(&mut seed) >> 32) as u8;
        }
        for offset in 0..64 {
            for other_offset in 0..64 {
                for len in [0, 64, 128, 192, 1024] {
                    let left = std::array::from_fn(|_| (next_pseudorandom(&mut seed) >> 16) as u32);
                    let right =
                        std::array::from_fn(|_| (next_pseudorandom(&mut seed) >> 16) as u32);
                    let x = &x[offset..offset + len];
                    let y = &y[other_offset..other_offset + len];
                    let (mut scalar_left, mut scalar_right) = (left, right);
                    crate::md5_simd::compress_scalar_state(&mut scalar_left, x);
                    crate::md5_simd::compress_scalar_state(&mut scalar_right, y);
                    let (mut rust_left, mut rust_right) = (left, right);
                    crate::md5_simd::compress_pair(&mut rust_left, &mut rust_right, x, y);
                    assert_eq!((rust_left, rust_right), (scalar_left, scalar_right));
                    let (mut actual_left, mut actual_right) = (left, right);
                    crate::md5_pair_asm::compress_pair(&mut actual_left, &mut actual_right, x, y);
                    assert_eq!(
                        (actual_left, actual_right),
                        (scalar_left, scalar_right),
                        "alignment {offset}/{other_offset}, len {len}"
                    );
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    {
                        let (mut actual_left, mut actual_right) = (left, right);
                        crate::md5_pair_asm::compress_baseline(
                            &mut actual_left,
                            &mut actual_right,
                            x,
                            y,
                        );
                        assert_eq!((actual_left, actual_right), (scalar_left, scalar_right));
                    }
                }
            }
        }
        assert_assembly_executions(before, true);
    }

    #[cfg(par2_md5_asm)]
    #[test]
    fn paired_native_streaming_uses_selected_assembly() {
        assert_eq!(default_md5_backend(), Par2Md5Backend::Native);
        let before = crate::md5_pair_asm::executions();
        let (mut left, mut right) = (Md5State::new(), Md5State::new());
        left.update_pair(&mut right, &[0x5a; 129]);
        let after = crate::md5_pair_asm::executions();
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        let backend = 0;
        #[cfg(target_arch = "x86")]
        let backend = 4;
        #[cfg(target_arch = "x86_64")]
        let backend = if crate::md5_pair_asm::avx512vl_selected() {
            3
        } else if std::is_x86_feature_detected!("bmi1") {
            2
        } else if !std::is_x86_feature_detected!("avx") {
            4
        } else {
            1
        };
        assert!(after[backend] > before[backend]);
        let memcheck = {
            #[cfg(target_os = "linux")]
            {
                std::fs::read_to_string("/proc/self/maps")
                    .expect("read own mappings for CI instrumentation evidence")
                    .contains("vgpreload_memcheck")
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        };
        match std::env::var("PAR2_CI_MD5_RUN").as_deref() {
            Ok("native") => assert!(!memcheck, "native dispatch pass must be uninstrumented"),
            Ok("memcheck") => assert!(memcheck, "Memcheck runner did not instrument the test"),
            Err(std::env::VarError::NotPresent) => {}
            other => panic!("unsupported MD5 CI instrumentation mode: {other:?}"),
        }
        #[cfg(target_arch = "aarch64")]
        let selected = "aarch64-baseline";
        #[cfg(target_arch = "arm")]
        let selected = "arm-baseline";
        #[cfg(target_arch = "x86")]
        let selected = "x86-sse2";
        #[cfg(target_arch = "x86_64")]
        let selected = match backend {
            3 => "x86-avx512vl",
            2 => "x86-bmi1",
            4 => "x86-sse2",
            _ => "x86-baseline",
        };
        eprintln!(
            "MD5 assembly execution: arch={}, selected={selected}, counts={after:?}, memcheck={memcheck}",
            std::env::consts::ARCH
        );
        assert_eq!(left.finalize(), right.finalize());
    }

    #[cfg(par2_md5_asm)]
    #[test]
    fn paired_streams_random_chunks_match_rustcrypto() {
        use md5::Digest as _;
        let mut seed = 0x9568_ae75_e59c_24bd;
        for case in 0..256 {
            let offset = (next_pseudorandom(&mut seed) >> 32) as usize % 64;
            let len = (next_pseudorandom(&mut seed) >> 32) as usize % 131073;
            let mut data = vec![0; len + offset + 512];
            for byte in &mut data {
                *byte = (next_pseudorandom(&mut seed) >> 32) as u8;
            }
            let first_prefix = (next_pseudorandom(&mut seed) >> 32) as usize % 256;
            let second_prefix = if case % 2 == 0 {
                first_prefix
            } else {
                (next_pseudorandom(&mut seed) >> 32) as usize % 256
            };
            let (mut left, mut right) = (Md5State::new(), Md5State::new());
            let (mut ref_left, mut ref_right) = (md5::Md5::new(), md5::Md5::new());
            left.update(&data[..first_prefix]);
            ref_left.update(&data[..first_prefix]);
            right.update(&data[256..256 + second_prefix]);
            ref_right.update(&data[256..256 + second_prefix]);
            let mut rest = &data[offset..offset + len];
            while !rest.is_empty() {
                let chunk =
                    ((next_pseudorandom(&mut seed) >> 32) as usize % 8192 + 1).min(rest.len());
                left.update_pair(&mut right, &rest[..chunk]);
                ref_left.update(&rest[..chunk]);
                ref_right.update(&rest[..chunk]);
                rest = &rest[chunk..];
            }
            assert_eq!(
                left.finalize(),
                <[u8; 16]>::from(ref_left.finalize()),
                "case {case}"
            );
            assert_eq!(
                right.finalize(),
                <[u8; 16]>::from(ref_right.finalize()),
                "case {case}"
            );
        }
    }

    /// Heap redzones give Memcheck byte-exact upper bounds even when an
    /// unaligned complete-block stream cannot end at a page boundary.
    #[cfg(par2_md5_asm)]
    #[test]
    fn paired_assembly_respects_exact_allocations() {
        let before = crate::md5_pair_asm::executions();
        let before_single = single_executions();
        for offset in 0..64 {
            for len in [64, 128, 4096] {
                let other_offset = 63 - offset;
                let x = vec![0x39; offset + len].into_boxed_slice();
                let y = vec![0xa7; other_offset + len].into_boxed_slice();
                let (x, y) = (&x[offset..], &y[other_offset..]);
                let (mut left, mut right) = ([0x12345678; 4], [0xfedcba98; 4]);
                let (mut expected_left, mut expected_right) = (left, right);
                crate::md5_simd::compress_scalar_state(&mut expected_left, x);
                crate::md5_simd::compress_scalar_state(&mut expected_right, y);
                crate::md5_pair_asm::compress_pair(&mut left, &mut right, x, y);
                assert_eq!((left, right), (expected_left, expected_right));
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                {
                    let (mut left, mut right) = ([0x12345678; 4], [0xfedcba98; 4]);
                    crate::md5_pair_asm::compress_baseline(&mut left, &mut right, x, y);
                    assert_eq!((left, right), (expected_left, expected_right));
                }
                assert_single_matches([0x12345678; 4], x, expected_left);
                assert_single_matches([0xfedcba98; 4], y, expected_right);
            }
        }
        assert_assembly_executions(before, true);
        assert_single_executions(before_single);
    }

    /// Single-stream MD5 through the scalar assembly, through dispatch and,
    /// where the CPU supports it, through the AVX-512VL routine directly.
    #[cfg(par2_md5_asm)]
    fn assert_single_matches(initial: [u32; 4], data: &[u8], expected: [u32; 4]) {
        let mut scalar = initial;
        crate::md5_asm::blocks_scalar(&mut scalar, data);
        assert_eq!(scalar, expected, "scalar assembly, len {}", data.len());
        let mut dispatched = initial;
        crate::md5_asm::blocks(&mut dispatched, data);
        assert_eq!(
            dispatched,
            expected,
            "dispatched assembly, len {}",
            data.len()
        );
        #[cfg(target_arch = "x86_64")]
        {
            let mut vector = initial;
            if crate::md5_avx512_asm::blocks_if_supported(&mut vector, data) {
                assert_eq!(vector, expected, "AVX-512VL assembly, len {}", data.len());
            }
        }
    }

    #[cfg(par2_md5_asm)]
    fn single_executions() -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            crate::md5_avx512_asm::executions()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }

    #[cfg(par2_md5_asm)]
    fn assert_single_executions(before: usize) {
        let after = single_executions();
        #[cfg(target_arch = "x86_64")]
        if crate::md5_pair_asm::avx512vl_supported() {
            assert!(
                after > before,
                "advertised AVX-512VL single-stream assembly must execute"
            );
        } else {
            assert_eq!(
                after, before,
                "AVX-512VL single-stream assembly must not execute without detection"
            );
        }
        eprintln!("MD5 single-stream AVX-512VL executions: before={before}, after={after}");
    }

    #[cfg(par2_md5_asm)]
    #[test]
    fn single_assembly_matches_scalar_states() {
        let before = single_executions();
        let mut seed = 0x3c5e_81a7_d204_9b6f;
        let mut data = vec![0; 4096 + 64];
        fill_pseudorandom(&mut data, &mut seed);
        for offset in 0..64 {
            for len in [0, 64, 128, 192, 1024, 4096] {
                let initial = std::array::from_fn(|_| (next_pseudorandom(&mut seed) >> 16) as u32);
                let input = &data[offset..offset + len];
                let mut expected = initial;
                crate::md5_simd::compress_scalar_state(&mut expected, input);
                assert_single_matches(initial, input, expected);
            }
        }
        assert_single_executions(before);
    }

    /// Dispatch runs the AVX-512VL single-stream routine exactly where it
    /// selects the AVX-512VL pair routine, and never elsewhere.
    #[cfg(par2_md5_asm)]
    #[test]
    fn single_native_streaming_uses_selected_assembly() {
        use md5::Digest as _;
        let before = single_executions();
        let data = [0x5a; 1000];
        let mut state = Md5State::new_with_backend(Par2Md5Backend::Native);
        state.update(&data);
        assert_eq!(state.finalize(), <[u8; 16]>::from(md5::Md5::digest(data)));
        let after = single_executions();
        #[cfg(target_arch = "x86_64")]
        if crate::md5_pair_asm::avx512vl_selected() {
            assert!(after > before, "selected AVX-512VL assembly must execute");
        } else {
            assert_eq!(
                after, before,
                "unselected AVX-512VL assembly must not execute"
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(after, before);
    }

    /// The public streaming states and the one-shot digest, fed irregular
    /// chunks, reach the selected single-stream routine.
    #[cfg(par2_md5_asm)]
    #[test]
    fn public_streaming_states_use_selected_single_stream_assembly() {
        use md5::Digest as _;
        let chunks = [1, 63, 64, 65, 4096, 700_000, 1, 64, 127];
        let mut data = vec![0; chunks.iter().sum()];
        fill_pseudorandom(&mut data, &mut 0x5e_ed0f_c4a2_17b3);
        let expected = <[u8; 16]>::from(md5::Md5::digest(&data));
        let before = single_executions();
        let (mut file, mut slice) = (FileHashState::new(), SliceChecksumState::new());
        let mut at = 0;
        for len in chunks {
            file.update(&data[at..at + len]);
            slice.update(&data[at..at + len]);
            at += len;
        }
        assert_eq!(file.bytes_fed(), data.len() as u64);
        assert_eq!(file.finalize(), expected);
        assert_eq!(slice.finalize(None), (crc32(&data), expected));
        assert_eq!(md5(&data), expected);
        let after = single_executions();
        #[cfg(target_arch = "x86_64")]
        if crate::md5_pair_asm::avx512vl_selected() {
            assert!(after > before, "selected AVX-512VL assembly must execute");
        } else {
            assert_eq!(
                after, before,
                "unselected AVX-512VL assembly must not execute"
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(after, before);
        eprintln!(
            "MD5 public streaming states: single-stream AVX-512VL executions {before} -> {after}"
        );
    }

    #[cfg(par2_md5_asm)]
    fn assert_assembly_executions(before: [usize; 5], baseline: bool) {
        let after = crate::md5_pair_asm::executions();
        #[cfg(target_arch = "aarch64")]
        assert!(after[0] > before[0], "AArch64 assembly must execute");
        #[cfg(target_arch = "arm")]
        assert!(after[0] > before[0], "ARM assembly must execute");
        #[cfg(target_arch = "x86_64")]
        {
            if baseline {
                assert!(after[1] > before[1], "baseline x86 assembly must execute");
                assert!(after[4] > before[4], "SSE2 x86 assembly must execute");
            }
            if std::is_x86_feature_detected!("bmi1") {
                assert!(
                    after[2] > before[2],
                    "advertised BMI1 assembly must execute"
                );
            } else {
                assert_eq!(
                    after[2], before[2],
                    "BMI1 must not execute without detection"
                );
            }
            if crate::md5_pair_asm::avx512vl_supported() {
                assert!(
                    after[3] > before[3],
                    "advertised AVX-512VL assembly must execute"
                );
            } else {
                assert_eq!(
                    after[3], before[3],
                    "AVX-512VL must not execute without detection"
                );
            }
        }
        #[cfg(target_arch = "x86")]
        if baseline {
            assert!(after[4] > before[4], "SSE2 x86 assembly must execute");
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        let _ = baseline;
        eprintln!("MD5 assembly differential/bounds execution: before={before:?}, after={after:?}");
    }

    #[cfg(all(par2_md5_asm, unix))]
    #[test]
    fn paired_assembly_stops_at_guard_page() {
        struct Guard {
            address: *mut libc::c_void,
            page: usize,
        }
        impl Guard {
            fn new(value: u8) -> Self {
                // SAFETY: query-only sysconf, followed by a private mapping.
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                assert!(page >= 128);
                let page = page as usize;
                // SAFETY: allocate three anonymous pages; replace no mapping.
                let address = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        page * 3,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE | libc::MAP_ANON,
                        -1,
                        0,
                    )
                };
                assert_ne!(address, libc::MAP_FAILED);
                let guard = Self { address, page };
                // SAFETY: only the middle page is made writable and initialized;
                // inaccessible pages on both sides catch under/over-reads.
                unsafe {
                    let middle = address.cast::<u8>().add(page);
                    assert_eq!(
                        libc::mprotect(middle.cast(), page, libc::PROT_READ | libc::PROT_WRITE),
                        0
                    );
                    std::ptr::write_bytes(middle, value, page);
                }
                guard
            }
            fn blocks(&self, len: usize, offset: usize, at_end: bool) -> &[u8] {
                assert!(len + offset <= self.page);
                let start = if at_end {
                    self.page * 2 - len - offset
                } else {
                    self.page + offset
                };
                // SAFETY: this initialized range lies entirely in the middle
                // page, and the mapping outlives the returned borrow.
                unsafe { std::slice::from_raw_parts(self.address.cast::<u8>().add(start), len) }
            }
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                // SAFETY: this object uniquely owns all three pages.
                unsafe {
                    libc::munmap(self.address, self.page * 3);
                }
            }
        }
        let before = crate::md5_pair_asm::executions();
        let before_single = single_executions();
        let (x, y) = (Guard::new(0x39), Guard::new(0xa7));
        for at_end in [false, true] {
            for offset in 0..64 {
                for len in [64, 128, x.page - 64] {
                    let (x, y) = (
                        x.blocks(len, offset, at_end),
                        y.blocks(len, 63 - offset, !at_end),
                    );
                    let (mut left, mut right) = ([0x12345678; 4], [0xfedcba98; 4]);
                    let (mut expected_left, mut expected_right) = (left, right);
                    crate::md5_simd::compress_scalar_state(&mut expected_left, x);
                    crate::md5_simd::compress_scalar_state(&mut expected_right, y);
                    crate::md5_pair_asm::compress_pair(&mut left, &mut right, x, y);
                    assert_eq!((left, right), (expected_left, expected_right));
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    {
                        let (mut left, mut right) = ([0x12345678; 4], [0xfedcba98; 4]);
                        crate::md5_pair_asm::compress_baseline(&mut left, &mut right, x, y);
                        assert_eq!((left, right), (expected_left, expected_right));
                    }
                    assert_single_matches([0x12345678; 4], x, expected_left);
                    assert_single_matches([0xfedcba98; 4], y, expected_right);
                }
            }
        }
        assert_assembly_executions(before, true);
        assert_single_executions(before_single);
    }

    /// Single and paired block routines against the Rust oracle at every
    /// block count 0 to 9, every start alignment 0 to 15 of each stream, on
    /// random, all-zero and all-ones data.
    #[cfg(par2_md5_asm)]
    #[test]
    fn block_routines_match_scalar_at_every_count_and_alignment() {
        let before = crate::md5_pair_asm::executions();
        let mut seed = 0x0a7f_3c1d_9e42_6b58;
        let mut random = vec![0; 9 * 64 + 16];
        fill_pseudorandom(&mut random, &mut seed);
        let patterns = [random, vec![0; 9 * 64 + 16], vec![0xff; 9 * 64 + 16]];
        for (p, data) in patterns.iter().enumerate() {
            for other in &patterns {
                for blocks in 0..=9 {
                    let len = blocks * 64;
                    for offset in 0..16 {
                        for other_offset in 0..16 {
                            let x = &data[offset..offset + len];
                            let y = &other[other_offset..other_offset + len];
                            let left = std::array::from_fn(|_| next_pseudorandom(&mut seed) as u32);
                            let right =
                                std::array::from_fn(|_| next_pseudorandom(&mut seed) as u32);
                            let (mut expected_left, mut expected_right) = (left, right);
                            crate::md5_simd::compress_scalar_state(&mut expected_left, x);
                            crate::md5_simd::compress_scalar_state(&mut expected_right, y);
                            let (mut actual_left, mut actual_right) = (left, right);
                            crate::md5_pair_asm::compress_pair(
                                &mut actual_left,
                                &mut actual_right,
                                x,
                                y,
                            );
                            assert_eq!(
                                (actual_left, actual_right),
                                (expected_left, expected_right),
                                "pattern {p}, blocks {blocks}, alignment {offset}/{other_offset}"
                            );
                            if other_offset == 0 {
                                assert_single_matches(left, x, expected_left);
                            }
                        }
                    }
                }
            }
        }
        // The dispatch runs one routine per CPU: only the ARM build has a
        // single routine whose count must rise here.
        if cfg!(target_arch = "arm") {
            assert_assembly_executions(before, true);
        }
    }

    /// Block-routine throughput over 4 MiB buffers against the Rust oracle
    /// and RustCrypto, by thread CPU time, the routines alternating within
    /// each of six rounds. Run with `--ignored --nocapture` on a release
    /// build.
    #[cfg(all(
        par2_md5_asm,
        target_arch = "arm",
        any(target_os = "linux", target_os = "android")
    ))]
    #[test]
    #[ignore = "benchmark"]
    fn arm_block_routine_throughput() {
        use md5::Digest as _;
        const LEN: usize = 4 << 20;
        const ROUNDS: usize = 6;
        let mut seed = 0x7e57_0a2d_0004_0001;
        let mut x = vec![0; LEN];
        let mut y = vec![0; LEN];
        fill_pseudorandom(&mut x, &mut seed);
        fill_pseudorandom(&mut y, &mut seed);
        let thread_cpu = || {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid out-pointer.
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
        };
        let routines: [(&str, usize, &dyn Fn()); 6] = [
            ("single asm", LEN, &|| {
                let mut state = [1, 2, 3, 4];
                crate::md5_asm::blocks_scalar(&mut state, &x);
                std::hint::black_box(state);
            }),
            ("single rust oracle", LEN, &|| {
                let mut state = [1, 2, 3, 4];
                crate::md5_simd::compress_scalar_state(&mut state, &x);
                std::hint::black_box(state);
            }),
            ("single rustcrypto", LEN, &|| {
                std::hint::black_box(md5::Md5::digest(&x));
            }),
            ("pair asm", 2 * LEN, &|| {
                let (mut left, mut right) = ([1, 2, 3, 4], [5, 6, 7, 8]);
                crate::md5_pair_asm::compress_pair(&mut left, &mut right, &x, &y);
                std::hint::black_box((left, right));
            }),
            ("pair as two singles", 2 * LEN, &|| {
                let (mut left, mut right) = ([1, 2, 3, 4], [5, 6, 7, 8]);
                crate::md5_asm::blocks_scalar(&mut left, &x);
                crate::md5_asm::blocks_scalar(&mut right, &y);
                std::hint::black_box((left, right));
            }),
            ("pair rust oracle", 2 * LEN, &|| {
                let (mut left, mut right) = ([1, 2, 3, 4], [5, 6, 7, 8]);
                crate::md5_simd::compress_pair(&mut left, &mut right, &x, &y);
                std::hint::black_box((left, right));
            }),
        ];
        let mut times = vec![Vec::with_capacity(ROUNDS); routines.len()];
        for _ in 0..ROUNDS {
            for ((_, _, run), samples) in routines.iter().zip(times.iter_mut()) {
                let start = thread_cpu();
                run();
                samples.push(thread_cpu() - start);
            }
        }
        for ((name, bytes, _), samples) in routines.iter().zip(times.iter_mut()) {
            samples.sort_by(f64::total_cmp);
            let rate = |secs: f64| *bytes as f64 / secs / 1e6;
            eprintln!(
                "md5 arm {name:>22}: best {:.0} median {:.0} MB/s (cpu)",
                rate(samples[0]),
                rate(samples[ROUNDS / 2])
            );
        }
    }

    #[cfg(par2_md5_asm)]
    #[test]
    fn stitched_md5_matches_independent_states_at_every_offset() {
        use md5::Digest as _;
        let data: Vec<u8> = (0..70000).map(|i| (i * 37 + 11) as u8).collect();
        for prefix in 0..128 {
            for other_prefix in [0, prefix, 63, 64, 65] {
                for len in [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 4097, 65536] {
                    let mut a = Md5State::new();
                    let mut b = Md5State::new();
                    a.update(&data[..prefix]);
                    b.update(&data[129..129 + other_prefix]);
                    let mut ra = md5::Md5::new();
                    let mut rb = md5::Md5::new();
                    ra.update(&data[..prefix]);
                    rb.update(&data[129..129 + other_prefix]);
                    // Chunking crosses buffer-fill and block boundaries.
                    for chunk in data[256..256 + len].chunks(137) {
                        a.update_pair(&mut b, chunk);
                        ra.update(chunk);
                        rb.update(chunk);
                    }
                    assert_eq!(a.finalize(), <[u8; 16]>::from(ra.finalize()));
                    assert_eq!(b.finalize(), <[u8; 16]>::from(rb.finalize()));
                }
            }
        }
    }

    #[test]
    fn md5_default_backend_matches_reference_vector() {
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    /// The assembly backend against an MD5 the build did not select: the
    /// reference comes from the dev-dependency, so this runs on a default
    /// build that links no RustCrypto backend at all.
    #[cfg(par2_md5_asm)]
    #[test]
    fn md5_native_backend_matches_independent_reference() {
        use md5::Digest as _;
        let sample = b"par2-md5-native-vs-reference";
        let native = md5_with_backend(Par2Md5Backend::Native, sample);
        let reference: [u8; 16] = md5::Md5::digest(sample).into();
        assert_eq!(native, reference);
    }

    /// Every length through five blocks (each padding case, one- and
    /// two-block tails), fed whole and in random pieces, plus multi-block
    /// updates that start part-way into a buffered block.
    #[cfg(par2_md5_asm)]
    #[test]
    fn md5_native_backend_matches_reference_at_every_length_and_split() {
        use md5::Digest as _;
        let mut seed = 0x6d64_355f_6173_6d21u64;
        let mut data = vec![0u8; 70_000];
        fill_pseudorandom(&mut data, &mut seed);
        let lengths = (0..=320).chain([4095, 4096, 4097, 65_535, 65_536, 70_000]);
        for len in lengths {
            let sample = &data[..len];
            let reference: [u8; 16] = md5::Md5::digest(sample).into();
            assert_eq!(
                md5_with_backend(Par2Md5Backend::Native, sample),
                reference,
                "len={len}"
            );
            for _ in 0..4 {
                let mut state = Md5State::new_with_backend(Par2Md5Backend::Native);
                let mut offset = 0;
                while offset < len {
                    let take =
                        1 + (next_pseudorandom(&mut seed) as usize % (len - offset).min(200));
                    state.update(&sample[offset..offset + take]);
                    offset += take;
                }
                assert_eq!(state.finalize(), reference, "len={len} split");
            }
        }
    }

    #[cfg(all(par2_md5_asm, par2_md5_rustcrypto))]
    #[test]
    fn md5_native_backend_matches_rustcrypto_backend() {
        let sample = b"par2-md5-native-vs-rustcrypto";
        let rustcrypto = md5_with_backend(Par2Md5Backend::RustCrypto, sample);
        let native = md5_with_backend(Par2Md5Backend::Native, sample);
        assert_eq!(native, rustcrypto);
    }

    #[test]
    fn file_hash_state_matches_one_shot_md5() {
        let mut state = FileHashState::new();
        state.update(b"par2");
        state.update(b"-state");
        assert_eq!(state.finalize(), md5(b"par2-state"));
    }

    #[test]
    fn crc32_combine_op_matches_one_shot_combine() {
        let first = crc32(b"short-tail");
        let padding = [0u8; 17];
        let second = crc32(&padding);
        let mut concatenated = b"short-tail".to_vec();
        concatenated.extend_from_slice(&padding);

        let op = Crc32CombineOp::new(padding.len() as u64);
        assert_eq!(op.combine(first, second), crc32_combine(first, second, 17));
        assert_eq!(op.combine(first, second), crc32(&concatenated));
    }

    #[test]
    fn crc32_uncombine_recovers_randomized_prefixes() {
        let mut seed = 0x5eed_cafe_dead_beefu64;

        for _ in 0..128 {
            let prefix_len = (next_pseudorandom(&mut seed) % 513) as usize;
            let suffix_len = (next_pseudorandom(&mut seed) % 513) as usize;
            let mut prefix = vec![0u8; prefix_len];
            let mut suffix = vec![0u8; suffix_len];
            fill_pseudorandom(&mut prefix, &mut seed);
            fill_pseudorandom(&mut suffix, &mut seed);

            let mut joined = prefix.clone();
            joined.extend_from_slice(&suffix);

            let prefix_crc = crc32(&prefix);
            let suffix_crc = crc32(&suffix);
            let joined_crc = crc32(&joined);
            let uncombine = Crc32UncombineOp::new(suffix_len as u64);

            assert_eq!(uncombine.uncombine(joined_crc, suffix_crc), prefix_crc);
            assert_eq!(
                crc32_uncombine(joined_crc, suffix_crc, suffix_len as u64),
                prefix_crc
            );
        }
    }

    #[test]
    fn crc32_uncombine_removes_randomized_zero_padding() {
        let mut seed = 0x8bad_f00d_0123_4567u64;

        for _ in 0..128 {
            let data_len = (next_pseudorandom(&mut seed) % 1025) as usize;
            let padding_len = (next_pseudorandom(&mut seed) % 1025) as usize;
            let mut data = vec![0u8; data_len];
            fill_pseudorandom(&mut data, &mut seed);

            let mut padded = data.clone();
            padded.resize(data_len + padding_len, 0);

            assert_eq!(
                crc32_uncombine(
                    crc32(&padded),
                    crc32(&vec![0u8; padding_len]),
                    padding_len as u64,
                ),
                crc32(&data)
            );
        }
    }

    // =======================================================================
    // The streaming CRC seam. Every assertion below uses
    // `crc_turbo::crc32_iso_hdlc` as the oracle rather than this module's own
    // `crc32`, so the seam is pinned against the one-shot implementation and
    // never against itself.
    // =======================================================================

    /// A randomized sequence of chunk sizes (each >= 1) summing to `total`,
    /// stressing the seam's update chaining across many boundaries.
    fn random_splits(total: usize, seed: &mut u64) -> Vec<usize> {
        let mut remaining = total;
        let mut sizes = Vec::new();
        while remaining > 0 {
            let take = 1 + (next_pseudorandom(seed) % remaining.min(4096) as u64) as usize;
            sizes.push(take);
            remaining -= take;
        }
        sizes
    }

    /// Feed `data` through [`Crc32Hasher`] in the given `splits`.
    fn hasher_over_splits(data: &[u8], splits: &[usize]) -> u32 {
        let mut hasher = Crc32Hasher::new();
        let mut offset = 0usize;
        for &size in splits {
            hasher.update(&data[offset..offset + size]);
            offset += size;
        }
        assert_eq!(offset, data.len(), "splits must cover the whole buffer");
        hasher.finalize()
    }

    /// The hasher over randomized chunk splits (and the all-1-byte and
    /// whole-buffer extremes) must equal the one-shot checksum at every length.
    #[test]
    fn crc32_hasher_matches_one_shot_over_random_splits() {
        let mut seed = 0x00C3_2000_ABCD_EF01u64;
        let mut cases = 0usize;

        for &len in &[
            0usize, 1, 2, 15, 16, 17, 63, 64, 255, 256, 1023, 1024, 4095, 4096, 4097, 65_535,
            65_536, 65_537, 1_000_003,
        ] {
            let mut data = vec![0u8; len];
            fill_pseudorandom(&mut data, &mut seed);
            let reference = crc_turbo::crc32_iso_hdlc(&data);

            let all_1: Vec<usize> = vec![1usize; len];
            let random = random_splits(len, &mut seed);
            let whole = if len == 0 { vec![] } else { vec![len] };

            for (label, splits) in [("all-1", &all_1), ("random", &random), ("whole", &whole)] {
                assert_eq!(
                    hasher_over_splits(&data, splits),
                    reference,
                    "Crc32Hasher diverged from one-shot CRC: len={len}, split={label}"
                );
            }

            cases += 1;
        }

        assert!(cases >= 10, "expected >= 10 CRC cases, ran {cases}");
    }

    /// The zero-padding loops in [`crc32_padded`] and
    /// [`SliceChecksumState::finalize`] feed 8 KiB chunks. Both must match the
    /// CRC of an explicitly padded buffer, across short and long data portions.
    #[test]
    fn padded_crc_paths_fold_zero_padding() {
        let mut seed = 0x00C3_2000_5111_D003u64;

        let mut cases = 0usize;
        for data_len in [0u64, 1, 255, 256, 257, 4096, 20_000] {
            for pad_to in [data_len, data_len + 1, data_len + 8192, data_len + 20_001] {
                let mut data = vec![0u8; data_len as usize];
                fill_pseudorandom(&mut data, &mut seed);

                let mut expanded = data.clone();
                expanded.resize(pad_to as usize, 0);
                let reference = crc_turbo::crc32_iso_hdlc(&expanded);

                assert_eq!(
                    crc32_padded(&data, pad_to),
                    reference,
                    "crc32_padded: data_len {data_len} pad_to {pad_to}"
                );

                // The same padding, reached through the streaming state, fed in
                // mixed short and long chunks.
                let mut state = SliceChecksumState::new();
                let mut offset = 0usize;
                for chunk in [1usize, 300, 7, 4096] {
                    let take = chunk.min(data.len() - offset);
                    state.update(&data[offset..offset + take]);
                    offset += take;
                }
                state.update(&data[offset..]);
                let (crc, md5_digest) = state.finalize(Some(pad_to));
                assert_eq!(
                    crc, reference,
                    "SliceChecksumState: data_len {data_len} pad_to {pad_to}"
                );
                assert_eq!(
                    md5_digest,
                    md5(&expanded),
                    "SliceChecksumState MD5: data_len {data_len} pad_to {pad_to}"
                );

                cases += 1;
            }
        }

        assert!(cases >= 28, "expected >= 28 padding cases, ran {cases}");
    }

    #[test]
    fn combined_zero_padding_matches_the_padded_bytes() {
        let data = b"a short last slice";
        for zeros in [
            0,
            1,
            ZERO_CRC_UNIT - 1,
            ZERO_CRC_UNIT,
            ZERO_CRC_UNIT + 1,
            2 * ZERO_CRC_UNIT,
            5 * ZERO_CRC_UNIT + 12_345,
        ] {
            let mut padded = data.to_vec();
            padded.resize(data.len() + zeros as usize, 0);
            assert_eq!(crc32_zeros(zeros), crc32(&padded[data.len()..]), "{zeros}");
            assert_eq!(
                crc32_padded(data, padded.len() as u64),
                crc32(&padded),
                "{zeros}"
            );
        }
        // A length no loop could cover still returns.
        crc32_zeros(u64::MAX);
    }

    fn next_pseudorandom(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *seed
    }

    fn fill_pseudorandom(bytes: &mut [u8], seed: &mut u64) {
        for byte in bytes {
            *byte = next_pseudorandom(seed) as u8;
        }
    }
}
