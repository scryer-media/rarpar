use super::*;
use crate::runtime::MemoryBudget;
use std::cell::Cell;
use std::sync::Mutex;

// The matrix decides whether to retain maps after admitting its banks and
// calling reserve(), but before the first read. Observe the actual charge.
struct Hold<'a> {
    memory: &'a MemoryBudget,
    before_maps: Cell<usize>,
}

impl StripeHold for Hold<'_> {
    fn bytes(&self, _: usize) -> Option<usize> {
        Some(0)
    }

    fn reserve(&self, _: usize) -> bool {
        self.before_maps.set(self.memory.used());
        true
    }
}

fn sample(rng: &mut blake3::OutputReader, domain: usize, count: usize) -> Vec<usize> {
    let mut indices: Vec<_> = (0..domain).collect();
    for i in 0..count {
        let mut bytes = [0; 4];
        rng.fill(&mut bytes);
        let other = i + u32::from_le_bytes(bytes) as usize % (domain - i);
        indices.swap(i, other);
    }
    indices.truncate(count);
    indices
}

fn compare<L: matrix::MatrixLane>(
    inputs: usize,
    losses: usize,
    workers: usize,
    budget: usize,
    retain: bool,
    fft_decoder: FftDecoder,
) {
    const BLOCK: usize = 1154;
    const STRIPE: usize = 128;
    let geometry = FftGeometry::new(inputs as u64, 5).unwrap();
    assert_eq!(geometry.field_bytes(), size_of::<L>());
    let codec = FftCodec::new(
        geometry,
        ExecutionOptions {
            workers,
            stripe_bytes: STRIPE,
            memory: MemoryBudget::new(budget),
            fft_decoder,
            ..ExecutionOptions::default()
        },
    )
    .unwrap();
    let mut rng = blake3::Hasher::new()
        .update(b"FFT repair differential")
        .finalize_xof();
    let mut data = vec![0; inputs * BLOCK];
    rng.fill(&mut data);
    let mut parity = vec![0; geometry.capacity() * BLOCK];
    codec
        .encode(
            BLOCK as u64,
            0,
            geometry.capacity(),
            |i, offset, out| {
                let at = i * BLOCK + offset as usize;
                out.copy_from_slice(&data[at..at + out.len()]);
                Ok(())
            },
            |i, offset, bytes| {
                let at = i * BLOCK + offset as usize;
                parity[at..at + bytes.len()].copy_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
    for _ in 0..3 {
        let lost = sample(&mut rng, inputs, losses);
        let recovery = sample(&mut rng, geometry.capacity(), losses + 2);
        let input = |row| match row {
            FftInput::Original(i) => (i, &data[i * BLOCK..(i + 1) * BLOCK]),
            FftInput::Recovery(i) => (inputs + i, &parity[i * BLOCK..(i + 1) * BLOCK]),
        };
        let run = |matrix: bool| {
            let hold = Hold {
                memory: &codec.options.memory,
                before_maps: Cell::new(0),
            };
            let mut max_read = 0;
            let mut map_charge = None;
            let read = |row, offset: u64, out: &mut [u8]| {
                if matrix && map_charge.is_none() {
                    map_charge = Some(hold.memory.used() - hold.before_maps.get());
                }
                max_read = max_read.max(out.len());
                let at = offset as usize;
                out.copy_from_slice(&input(row).1[at..at + out.len()]);
                Ok(())
            };
            let consumed = Mutex::new(vec![0; inputs + geometry.capacity()]);
            let consume = |row, offset: u64, bytes: &[u8]| {
                let (i, original) = input(row);
                let mut progress = consumed.lock().unwrap();
                assert_eq!(
                    offset as usize, progress[i],
                    "gap or duplicate in input {i}"
                );
                assert!(bytes.len() <= STRIPE);
                assert_eq!(bytes, &original[progress[i]..progress[i] + bytes.len()]);
                progress[i] += bytes.len();
                Ok(())
            };
            let mut output = vec![Vec::new(); inputs];
            let write = |i: usize, offset: u64, bytes: &[u8]| {
                assert_eq!(output[i].len(), offset as usize);
                output[i].extend_from_slice(bytes);
                Ok(())
            };
            if matrix {
                codec
                    .decode_held(
                        BLOCK as u64,
                        &lost,
                        &recovery,
                        read,
                        Some(&consume),
                        write,
                        Some(&hold),
                    )
                    .unwrap();
                // Surplus recovery rows carry no weight and get no map.
                let maps = inputs * losses * size_of::<L::Map>();
                assert_eq!(map_charge, Some(if retain { maps } else { 0 }));
                assert_eq!(max_read > STRIPE, L::is_direct(geometry.field_bytes()));
            } else {
                codec
                    .decode_rows::<L>(
                        BLOCK as u64,
                        &lost,
                        &recovery,
                        read,
                        Some(&consume),
                        write,
                        None,
                    )
                    .unwrap();
            }
            for (i, count) in consumed.into_inner().unwrap().into_iter().enumerate() {
                let supplied = if i < inputs {
                    !lost.contains(&i)
                } else {
                    recovery.contains(&(i - inputs))
                };
                assert_eq!(count, if supplied { BLOCK } else { 0 });
            }
            for &i in &lost {
                assert_eq!(output[i], data[i * BLOCK..(i + 1) * BLOCK]);
            }
            output
        };
        assert_eq!(run(true), run(false));
    }
}

#[test]
fn light_decoders_agree_on_random_losses_and_consume_every_stripe_once() {
    let ample = 256 << 20;
    let auto = FftDecoder::Auto;
    compare::<u8>(128, 1, 1, ample, true, auto);
    compare::<u8>(192, 24, 4, ample, true, auto);
    // These maps fit under 8 MiB but exceed a quarter of this budget.
    compare::<u8>(192, 24, 1, 384 << 10, false, auto);
    compare::<u16>(384, 7, 4, ample, true, auto);
    // The maps alone exceed 8 MiB even with ample free memory. Below 16
    // losses the matrix still runs; from 16 only a forced one does.
    let spilled = (8 << 20) / size_of::<reedsolomon_rs::gf_simd::LinearMap16>() / 15 + 1;
    compare::<u16>(spilled, 15, 4, ample, false, auto);
    compare::<u16>(3072, 24, 4, ample, false, FftDecoder::Matrix);
}
