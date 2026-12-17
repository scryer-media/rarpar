use super::*;
use rayon::prelude::*;
use reedsolomon_rs::gf_simd::{LinearMap8, LinearMap16};

pub(super) trait MatrixLane: Lane {
    type Map: Send + Sync;
    fn map(f: &TransformField, a: u16, backend: LinearBackend) -> Self::Map;
    fn accumulate(map: &Self::Map, src: &[Self], dst: &mut [Self]);
    fn four(maps: &[Self::Map; 4], src: [&[Self]; 4], dst: &mut [Self]) {
        for (m, s) in maps.iter().zip(src) {
            Self::accumulate(m, s, dst)
        }
    }
}

impl MatrixLane for u8 {
    type Map = LinearMap8;
    fn map(f: &TransformField, a: u16, b: LinearBackend) -> Self::Map {
        LinearMap8::new(std::array::from_fn(|i| f.mul(1 << i, a) as u8), b)
    }
    fn accumulate(map: &Self::Map, src: &[Self], dst: &mut [Self]) {
        map.accumulate(src, dst)
    }
}

impl MatrixLane for u16 {
    type Map = LinearMap16;
    fn four(maps: &[Self::Map; 4], src: [&[Self]; 4], dst: &mut [Self]) {
        LinearMap16::accumulate_four(maps, src, dst);
    }
    fn map(f: &TransformField, a: u16, b: LinearBackend) -> Self::Map {
        LinearMap16::new(std::array::from_fn(|i| f.mul(1 << i, a)), b)
    }
    fn accumulate(map: &Self::Map, src: &[Self], dst: &mut [Self]) {
        map.accumulate(src, dst)
    }
}

// The encoder interpolates each capacity-wide input coset at the same
// recovery points and adds the results. Its Lagrange coefficient at r for
// input x is S(x)/(x+r), where S is the capacity subspace polynomial.
// In this Cantor basis S' = 1 and S(x) is constant within a coset.
fn subspace(f: &TransformField, capacity: usize, mut x: u16) -> u16 {
    for _ in 0..capacity.trailing_zeros() {
        x = f.mul(x, x) ^ x;
    }
    x
}

fn product(f: &TransformField, x: u16, points: &[u16]) -> u16 {
    points
        .iter()
        .filter(|&&p| p != x)
        .fold(1, |v, &p| f.mul(v, x ^ p))
}

struct WeightedInput {
    row: FftInput,
    point: u16,
    weight: u16,
}

const MAP_LIMIT: usize = 8 << 20;

fn maps_fit(bytes: usize, available: usize) -> bool {
    bytes <= MAP_LIMIT && bytes <= available / 4
}

fn grouped_x86() -> bool {
    cfg!(any(target_arch = "x86", target_arch = "x86_64"))
        && reedsolomon_rs::gf_simd::input_batch_width() > 1
}

fn input_batch(inputs: usize, losses: usize, row_bytes: usize, grouped_x86: bool) -> usize {
    // On GFNI, keep enough input streams to amortize each worker handoff.
    const MAX: usize = 16;
    let min = if grouped_x86 {
        losses.next_power_of_two().min(MAX)
    } else {
        1
    };
    inputs.min(((4 << 20) / row_bytes.max(1)).clamp(min, MAX))
}

/// The loss count from which a light cohort whose maps exceed [`MAP_LIMIT`]
/// takes full FFT at any stripe width. Below it, only a wide GF16 stripe
/// does.
pub(super) const SPILL_LOSSES: usize = 16;

impl FftCodec {
    /// Whether a light decode takes full FFT instead of the matrix. It does
    /// when the matrix maps would exceed [`MAP_LIMIT`], so the matrix would
    /// rebuild them for every stripe, and either the cohort has lost at least
    /// [`SPILL_LOSSES`] rows or its GF16 stripe is wider than 64 KiB. A wide
    /// GF16 stripe also takes full FFT when the maps fit 8 MiB but not the
    /// memory beside the matrix banks. Either way both full FFT banks must
    /// fit at the full effective stripe beside the caller's proof.
    pub(super) fn prefer_full_fft(
        &self,
        block: u64,
        losses: usize,
        recovery: usize,
        hold: Option<&dyn StripeHold>,
    ) -> bool {
        let g = self.geometry;
        if recovery > g.capacity {
            return false;
        }
        let stripe = block.min(self.options.stripe_bytes as u64) as usize / 2 * 2;
        let wide = g.bits == 16 && stripe > 64 << 10;
        let inputs = g.inputs + recovery - losses;
        let map = if g.bits == 16 {
            size_of::<LinearMap16>()
        } else {
            size_of::<LinearMap8>()
        };
        let maps = inputs.saturating_mul(losses).saturating_mul(map);
        let spilled = losses >= SPILL_LOSSES && maps > MAP_LIMIT;
        if !wide && !spilled {
            return false;
        }
        let available = self.options.memory.available();
        // Encoding and full decoding charge the same two capacity-wide banks.
        let fft_bytes = self
            .encode_stripe_bytes(block)
            .saturating_add(g.domain * 32);
        if fft_bytes > available {
            return false;
        }
        // Wide stripes aren't grouped. If the matrix can retain its maps in
        // the space the FFT itself requires, skip the caller's frontier walk.
        // A spilled cohort never retains them, so only the FFT banks count.
        let matrix = if maps <= MAP_LIMIT {
            let batch = input_batch(inputs, losses, stripe, grouped_x86());
            let Ok((per_byte, overhead)) = self.bank_charge::<u16>(2 * batch + losses, stripe, 0)
            else {
                return false;
            };
            let bytes = stripe
                .saturating_mul(per_byte)
                .saturating_add(overhead)
                .saturating_add(g.domain * 64 + reedsolomon_rs::fft::RowBank::<u16>::ALIGN);
            if maps_fit(maps, fft_bytes.saturating_sub(bytes)) {
                return false;
            }
            bytes
        } else {
            0
        };
        let Some(spare) = hold.map_or(Some(0), |hold| hold.bytes(stripe)) else {
            return false;
        };
        let room = available.saturating_sub(spare);
        fft_bytes <= room && !maps_fit(maps, room.saturating_sub(matrix))
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decode_matrix<L: MatrixLane>(
        &self,
        block_size: u64,
        lost: &[usize],
        recovery: &[usize],
        mut read: impl FnMut(FftInput, u64, &mut [u8]) -> EngineResult<()>,
        consume: Option<&FftConsumer<'_>>,
        mut write: impl FnMut(usize, u64, &[u8]) -> EngineResult<()>,
        hold: Option<&dyn StripeHold>,
    ) -> EngineResult<()> {
        let g = self.geometry;
        let f = self.field.as_ref().expect("nontrivial FFT");
        let unit = g.field_bytes();
        let _plan = self.options.memory.reserve_as(
            MemoryCategory::CodecScratch,
            g.domain * 64 + reedsolomon_rs::fft::RowBank::<L>::ALIGN,
        )?;
        let mut used = vec![false; g.capacity + g.inputs];
        for &r in recovery {
            if r >= g.capacity || std::mem::replace(&mut used[r], true) {
                return Err(EngineError::InvalidState(
                    "invalid or duplicate FFT recovery index",
                ));
            }
        }
        for &i in lost {
            if i >= g.inputs || std::mem::replace(&mut used[g.capacity + i], true) {
                return Err(EngineError::InvalidState("invalid or duplicate FFT loss"));
            }
        }
        let missing: Vec<_> = lost.iter().map(|&i| (g.capacity + i) as u16).collect();
        let supplied: Vec<_> = (0..g.capacity)
            .filter(|&i| used[i])
            .map(|i| i as u16)
            .collect();
        let parity = &supplied[..lost.len()];
        let divide = |a, b| f.mul(a, f.inverse(b).expect("distinct evaluation points"));
        // Closed-form inverse of the lost-by-recovery Cauchy system. Each
        // inverse/known-source coefficient separates into a destination weight,
        // a source weight and 1/(source + destination). No dense k*e table.
        let dest_weights: Vec<_> = missing
            .iter()
            .map(|&m| {
                divide(
                    product(f, m, parity),
                    f.mul(subspace(f, g.capacity, m), product(f, m, &missing)),
                )
            })
            .collect();
        let mut inputs = Vec::with_capacity(g.inputs + supplied.len() - lost.len());
        for &r in parity {
            inputs.push(WeightedInput {
                row: FftInput::Recovery(r.into()),
                point: r,
                weight: divide(product(f, r, &missing), product(f, r, parity)),
            });
        }
        for i in 0..g.inputs {
            if used[g.capacity + i] {
                continue;
            }
            let x = (g.capacity + i) as u16;
            inputs.push(WeightedInput {
                row: FftInput::Original(i),
                point: x,
                weight: f.mul(
                    subspace(f, g.capacity, x),
                    divide(product(f, x, &missing), product(f, x, parity)),
                ),
            });
        }
        // The caller still reads and consumes surplus recovery rows. They
        // come last and carry no weight, so no map is built for them.
        let weighted = inputs.len();
        for &r in &supplied[parity.len()..] {
            inputs.push(WeightedInput {
                row: FftInput::Recovery(r.into()),
                point: r,
                weight: 0,
            });
        }
        // The repair adapter reads a group of adjacent stripes at once and
        // splits assembled extents as necessary. Public readers, consumers
        // and writers still receive at most one stripe per callback.
        // A few recovered rows leave space to walk longer contiguous spans
        // without growing the destination bank beyond a few MiB.
        let grouped_x86 = grouped_x86();
        // With multiple GFNI output rows, keep more input streams per bank.
        // Longer reads displaced too many inputs at the same working set.
        let span_limit = if grouped_x86 && lost.len() > 1 { 4 } else { 16 };
        let group_limit =
            ((4usize << 20) / lost.len() / self.options.stripe_bytes).clamp(4, span_limit);
        let natural_group = block_size
            .div_ceil(self.options.stripe_bytes as u64)
            .min(1 << group_limit.ilog2()) as usize;
        let stripes_per_group = if L::is_direct(unit)
            && hold.is_some()
            && self.options.stripe_bytes <= 64 << 10
            && self.options.memory.available() / 256 >= self.options.stripe_bytes
        {
            natural_group.max(1)
        } else {
            1
        };
        // Limit each read-ahead bank's working set when stripes are wide.
        let row_bytes =
            block_size.min(self.options.stripe_bytes as u64) as usize * stripes_per_group;
        let batch = input_batch(inputs.len(), lost.len(), row_bytes, grouped_x86);
        let rows = (2 * batch + lost.len()) * stripes_per_group;
        let mut admitted = self.buffers::<L>(block_size, rows)?;
        if let Some(hold) = hold
            && !hold.reserve(admitted.0)
            && let Some(spare) = hold.bytes(unit)
        {
            drop(admitted);
            admitted = match self.buffers_leaving::<L>(block_size, rows, spare) {
                Ok(narrower) => narrower,
                Err(EngineError::ResourceLimit(_)) => self.buffers::<L>(block_size, rows)?,
                Err(e) => return Err(e),
            };
            hold.reserve(admitted.0);
        }
        let (stripe, _charge) = admitted;
        let map_for = |j: usize, input: &WeightedInput| {
            let a = divide(
                f.mul(dest_weights[j], input.weight),
                missing[j] ^ input.point,
            );
            L::map(f, a, self.options.fft_backend)
        };
        // The same linear maps apply to every stripe and every cache-sized
        // tile. Retain them only when the admitted decode has room to spare.
        let map_count = weighted * lost.len();
        let map_bytes = map_count.saturating_mul(size_of::<L::Map>());
        let map_charge = maps_fit(map_bytes, self.options.memory.available())
            .then(|| {
                self.options
                    .memory
                    .reserve_as(MemoryCategory::CodecScratch, map_bytes)
                    .ok()
            })
            .flatten();
        let maps = map_charge.as_ref().map(|_| {
            (0..map_count)
                .map(|n| map_for(n / weighted, &inputs[n % weighted]))
                .collect::<Vec<_>>()
        });
        let band = stripe * stripes_per_group;
        // Non-native symbols use the conversion stripe charged by buffers().
        let mut conversion = vec![0; if L::is_direct(unit) { 0 } else { stripe }];
        let parallel_consume = self.workers.is_some() && L::is_direct(unit);
        let mut src = bank::<L>(batch, band / unit)?;
        let mut next = bank::<L>(batch, band / unit)?;
        let mut dst = bank::<L>(lost.len(), band / unit)?;
        let (mut src, mut dst) = (src.rows_mut(), dst.rows_mut());
        let mut next = next.rows_mut();
        let mut offset = 0;
        while offset < block_size {
            let take = (block_size - offset).min(band as u64) as usize;
            let width = take / unit;
            for row in &mut dst {
                row[..width].fill(L::default());
            }
            let mut fill = |chunk: &[WeightedInput], rows: &mut [&mut [L]]| -> EngineResult<()> {
                self.options.cancel.check()?;
                for (input, row) in chunk.iter().zip(rows) {
                    let bytes = if let Some(bytes) = L::direct(unit, row) {
                        let bytes = &mut bytes[..take];
                        read(input.row, offset, bytes)?;
                        bytes
                    } else {
                        let bytes = &mut conversion[..take];
                        read(input.row, offset, bytes)?;
                        L::unpack(unit, bytes, &mut row[..width]);
                        bytes
                    };
                    if !parallel_consume && let Some(consume) = consume {
                        for (i, stripe_bytes) in bytes.chunks(stripe).enumerate() {
                            consume(input.row, offset + (i * stripe) as u64, stripe_bytes)?;
                        }
                    }
                }
                Ok(())
            };
            let mut process =
                |(group, chunk): (usize, &[WeightedInput]), src: &[&mut [L]]| -> EngineResult<()> {
                    let consume_one = |(i, input): (usize, &WeightedInput)| -> EngineResult<()> {
                        if let Some(consume) = consume {
                            let bytes = &L::direct_ref(unit, src[i]).expect("native lane")[..take];
                            for (s, stripe_bytes) in bytes.chunks(stripe).enumerate() {
                                consume(input.row, offset + (s * stripe) as u64, stripe_bytes)?;
                            }
                        }
                        Ok(())
                    };
                    let tile = (32 << 10) / unit;
                    let first = group * batch;
                    let accumulate = |j: usize, start: usize, out: &mut [L]| {
                        let end = start + out.len();
                        if let Some(maps) = &maps {
                            // Surplus recovery rows at the end have no map.
                            let mapped = chunk.len().min(weighted.saturating_sub(first));
                            let base = j * weighted + first.min(weighted);
                            let (groups, tail) = maps[base..base + mapped].as_chunks::<4>();
                            for (k, group) in groups.iter().enumerate() {
                                let sources = std::array::from_fn(|i| &src[k * 4 + i][start..end]);
                                L::four(group, sources, out);
                            }
                            for (m, row) in tail.iter().zip(&src[groups.len() * 4..]) {
                                L::accumulate(m, &row[start..end], out);
                            }
                            return;
                        }
                        for (i, input) in chunk.iter().enumerate() {
                            if input.weight == 0 {
                                continue;
                            }
                            L::accumulate(&map_for(j, input), &src[i][start..end], out);
                        }
                    };
                    if self.workers.is_some() {
                        let mut fold = || {
                            dst.par_iter_mut().enumerate().for_each(|(j, row)| {
                                row[..width]
                                    .par_chunks_mut(tile)
                                    .enumerate()
                                    .for_each(|(n, out)| accumulate(j, n * tile, out));
                            })
                        };
                        if parallel_consume && consume.is_some() {
                            rayon::join(
                                || chunk.par_iter().enumerate().try_for_each(consume_one),
                                fold,
                            )
                            .0?;
                        } else {
                            fold();
                        }
                    } else {
                        dst.iter_mut()
                            .enumerate()
                            .for_each(|(j, row)| accumulate(j, 0, &mut row[..width]));
                    }
                    Ok(())
                };
            let mut batches = inputs.chunks(batch).enumerate();
            let mut pending = batches.next().expect("nonempty geometry");
            fill(pending.1, &mut src)?;
            for chunk in batches {
                if let Some(workers) = &self.workers {
                    let (mut mapped, mut loaded) = (Ok(()), Ok(()));
                    workers.pool().in_place_scope(|s| {
                        s.spawn(|_| mapped = process(pending, &src));
                        loaded = fill(chunk.1, &mut next);
                    });
                    mapped?;
                    loaded?;
                } else {
                    process(pending, &src)?;
                    fill(chunk.1, &mut next)?;
                }
                std::mem::swap(&mut src, &mut next);
                pending = chunk;
            }
            if let Some(workers) = &self.workers {
                workers.pool().install(|| process(pending, &src))?;
            } else {
                process(pending, &src)?;
            }
            for (&index, row) in lost.iter().zip(&dst) {
                let bytes = if let Some(bytes) = L::direct_ref(unit, row) {
                    &bytes[..take]
                } else {
                    L::pack(unit, &row[..width], &mut conversion[..take]);
                    &conversion[..take]
                };
                for (i, stripe_bytes) in bytes.chunks(stripe).enumerate() {
                    write(index, offset + (i * stripe) as u64, stripe_bytes)?;
                }
            }
            offset += take as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_generator_coefficient_matches_fft_impulses() {
        for (k, log) in [(3, 4), (37, 3), (219, 6), (1024, 7)] {
            let g = FftGeometry::new(k, log).unwrap();
            let codec = FftCodec::new(g, ExecutionOptions::default()).unwrap();
            let f = codec.field.as_ref().unwrap();
            let unit = g.field_bytes();
            // Symbol i of every row is a separate impulse experiment: set
            // original i to one and inspect every recovery point at once.
            codec
                .encode(
                    k * unit as u64,
                    0,
                    g.capacity,
                    |source, offset, out| {
                        out.fill(0);
                        let at = source * unit;
                        if (offset as usize..offset as usize + out.len()).contains(&at) {
                            out[at - offset as usize] = 1;
                        }
                        Ok(())
                    },
                    |r, offset, bytes| {
                        for (j, symbol) in bytes.chunks_exact(unit).enumerate() {
                            let x = (g.capacity + offset as usize / unit + j) as u16;
                            let expected =
                                f.mul(subspace(f, g.capacity, x), f.inverse(x ^ r as u16).unwrap());
                            let actual = u16::from_le_bytes([
                                symbol[0],
                                symbol.get(1).copied().unwrap_or(0),
                            ]);
                            assert_eq!(
                                actual, expected,
                                "k={k} capacity={} r={r} x={x}",
                                g.capacity
                            );
                        }
                        Ok(())
                    },
                )
                .unwrap();
        }
    }
}
