use std::collections::BTreeSet;
use std::path::PathBuf;

use super::*;
use crate::checksum::md5;
use crate::create::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount, VolumeScheme};

const SHAPES: [u64; 3] = [4096, 768_000, 1 << 20];
const CHUNKS: [usize; 7] = [1, 63, 64, 65, 4096, 700_000, usize::MAX];

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E3779B9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn prefix(data: &[u8]) -> [u8; 16] {
    md5(&data[..data.len().min(16 * 1024)])
}

fn file_id(name: &str, data: &[u8]) -> [u8; 16] {
    let mut body = prefix(data).to_vec();
    body.extend_from_slice(&(data.len() as u64).to_le_bytes());
    body.extend_from_slice(name.as_bytes());
    md5(&body)
}

/// Split a packet stream on its own length fields.
fn split(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        let length = u64::from_le_bytes(stream[at + 8..at + 16].try_into().unwrap()) as usize;
        packets.push(stream[at..at + length].to_vec());
        at += length;
    }
    assert_eq!(at, stream.len(), "packets tile the stream");
    packets
}

/// The distinct packets `Par2Creator` writes for `files`.
fn creator_packets(
    files: &[(&str, &[u8])],
    slice_size: u64,
    recovery: u32,
    blake3: bool,
) -> BTreeSet<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let source_dir = dir.path().join("src");
    std::fs::create_dir(&source_dir).unwrap();
    let mut inputs = Vec::new();
    for (name, data) in files {
        let path = source_dir.join(name);
        std::fs::write(&path, data).unwrap();
        inputs.push(path);
    }
    let out_dir = dir.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    let mut options =
        Par2CreatorOptions::with_output(out_dir.join("set.par2"), Some(source_dir), inputs);
    options.block_sizing = BlockSizing::Bytes(slice_size);
    options.recovery_amount = RecoveryAmount::Count(recovery);
    options.volume_scheme = VolumeScheme::Uniform;
    let creator = Par2Creator::new(options);
    let plan = creator.plan().unwrap();
    if blake3 {
        #[cfg(feature = "blake3")]
        creator.create_blake3(&plan).unwrap();
        #[cfg(not(feature = "blake3"))]
        unreachable!();
    } else {
        creator.create(&plan).unwrap();
    }
    let mut packets = BTreeSet::new();
    for entry in std::fs::read_dir(&out_dir).unwrap() {
        packets.extend(split(&std::fs::read(entry.unwrap().path()).unwrap()));
    }
    packets
}

#[derive(Default)]
struct Collect {
    packets: Vec<(PacketKind, Vec<u8>)>,
}

impl Par2PacketSink for Collect {
    fn packet(&mut self, kind: PacketKind, parts: &[&[u8]]) -> Result<()> {
        self.packets.push((kind, parts.concat()));
        Ok(())
    }
}

/// Feed `files` in the given order, `chunk` bytes at a time, alternating
/// `update` and `fill`; returns every packet in emission order.
fn stream_packets(
    files: &[(&str, &[u8])],
    slice_size: u64,
    recovery: u32,
    chunk: usize,
    declare_prefix: bool,
    blake3: bool,
) -> Vec<(PacketKind, Vec<u8>)> {
    let declared = files
        .iter()
        .map(|(name, data)| StreamFile {
            par2_name: name.to_string(),
            length: data.len() as u64,
            prefix_md5: (declare_prefix && !data.is_empty()).then(|| prefix(data)),
        })
        .collect();
    let mut options = StreamCreatorOptions::new(slice_size, declared, recovery);
    #[cfg(feature = "blake3")]
    {
        options.blake3_index = blake3;
    }
    #[cfg(not(feature = "blake3"))]
    assert!(!blake3);
    options.memory_limit = Some(256 << 20);
    let mut creator = Par2StreamCreator::new(options).unwrap();
    for (index, (_, data)) in files.iter().enumerate() {
        creator.begin_file(index).unwrap();
        let mut rest: &[u8] = data;
        let mut turn = 0usize;
        while !rest.is_empty() {
            let take = rest.len().min(chunk);
            if turn.is_multiple_of(2) {
                creator.update(&rest[..take]).unwrap();
                rest = &rest[take..];
            } else {
                let wrote = creator
                    .fill(|dest| {
                        let n = dest.len().min(take);
                        dest[..n].copy_from_slice(&rest[..n]);
                        Ok(n)
                    })
                    .unwrap();
                rest = &rest[wrote..];
            }
            turn += 1;
        }
        assert_eq!(creator.fill(|_| unreachable!()).unwrap(), 0);
        creator.end_file().unwrap();
    }
    let mut sink = Collect::default();
    let outcome = creator.finish(&mut sink).unwrap();
    assert_eq!(outcome.recovery_count, recovery);
    check_emission(&sink.packets);
    keep_if_requested(files, &sink.packets);
    sink.packets
}

/// Packets arrive whole and in a writable order: critical, creator,
/// recovery in ascending exponent, then the index. Each one is its own
/// complete packet, so the sink only ever appends.
fn check_emission(packets: &[(PacketKind, Vec<u8>)]) {
    let rank = |kind: PacketKind| match kind {
        PacketKind::Main | PacketKind::FileDescription | PacketKind::SliceChecksums => 0,
        PacketKind::Creator => 1,
        PacketKind::Recovery => 2,
        PacketKind::Blake3Index => 3,
    };
    let mut last_rank = 0;
    let mut last_exponent = None;
    for (kind, packet) in packets {
        assert!(rank(*kind) >= last_rank, "{kind:?} out of order");
        last_rank = rank(*kind);
        assert_eq!(split(packet).len(), 1, "{kind:?} is one whole packet");
        assert_eq!(
            md5(&packet[32..]),
            packet[16..32],
            "{kind:?} carries its own hash"
        );
        if *kind == PacketKind::Recovery {
            let exponent = u32::from_le_bytes(packet[64..68].try_into().unwrap());
            assert!(last_exponent < Some(exponent));
            last_exponent = Some(exponent);
        }
    }
}

/// Write a streamed set and its sources under `$PAR2_STREAM_KEEP` so the
/// reference can verify it outside the test.
fn keep_if_requested(files: &[(&str, &[u8])], packets: &[(PacketKind, Vec<u8>)]) {
    let Some(root) = std::env::var_os("PAR2_STREAM_KEEP") else {
        return;
    };
    let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
    let dir = PathBuf::from(root).join(format!("{}-{}", names.join("_"), packets.len()));
    let _ = std::fs::create_dir_all(&dir);
    for (name, data) in files {
        std::fs::write(dir.join(name), data).unwrap();
    }
    let stream: Vec<u8> = packets.iter().flat_map(|(_, p)| p.clone()).collect();
    std::fs::write(dir.join("set.par2"), stream).unwrap();
}

fn distinct(packets: Vec<(PacketKind, Vec<u8>)>) -> BTreeSet<Vec<u8>> {
    packets.into_iter().map(|(_, packet)| packet).collect()
}

#[test]
fn single_file_matches_creator_across_shapes_and_feeds() {
    for (shape, &slice_size) in SHAPES.iter().enumerate() {
        let len = if slice_size == 4096 {
            3 * 4096 + 1234
        } else {
            2 * slice_size as usize + 1234
        };
        let data = bytes(len, shape as u32 + 1);
        let files = [("single.bin", data.as_slice())];
        let expected = creator_packets(&files, slice_size, 3, false);
        for chunk in CHUNKS {
            for declare in [false, true] {
                let streamed = stream_packets(&files, slice_size, 3, chunk, declare, false);
                assert_eq!(
                    distinct(streamed),
                    expected,
                    "slice {slice_size}, chunk {chunk}, declared prefix {declare}"
                );
            }
        }
    }
}

/// Three files declared and fed against file-id order, with an empty file
/// among them and a short last slice.
#[test]
fn files_fed_out_of_id_order_match_creator() {
    for &slice_size in &SHAPES {
        let long = slice_size as usize * 2 + 4100;
        let mut files: Vec<(String, Vec<u8>)> = vec![
            ("alpha.bin".into(), bytes(long, 11)),
            ("bravo.bin".into(), bytes(slice_size as usize / 2 + 8, 12)),
            ("charlie.bin".into(), bytes(slice_size as usize + 1, 13)),
        ];
        // Declare against identifier order.
        files.sort_by_key(|(name, data)| std::cmp::Reverse(file_id(name, data)));
        files.insert(1, ("empty.bin".into(), Vec::new()));
        let files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let expected = creator_packets(&files, slice_size, 4, false);
        for chunk in [63, 65, 4096, usize::MAX] {
            let streamed = stream_packets(&files, slice_size, 4, chunk, true, false);
            assert_eq!(
                distinct(streamed),
                expected,
                "slice {slice_size}, chunk {chunk}"
            );
        }
    }
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_index_matches_creator() {
    for &slice_size in &SHAPES {
        let mut files: Vec<(String, Vec<u8>)> = vec![
            ("one.bin".into(), bytes(slice_size as usize * 2 + 100, 21)),
            ("two.bin".into(), bytes(slice_size as usize + 64, 22)),
            ("three.bin".into(), bytes(slice_size as usize / 3 + 4, 23)),
        ];
        files.sort_by_key(|(name, data)| std::cmp::Reverse(file_id(name, data)));
        let files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let expected = creator_packets(&files, slice_size, 2, true);
        for chunk in [64, 700_000, usize::MAX] {
            let streamed = stream_packets(&files, slice_size, 2, chunk, true, true);
            assert!(
                streamed
                    .iter()
                    .any(|(kind, _)| *kind == PacketKind::Blake3Index)
            );
            assert_eq!(
                distinct(streamed),
                expected,
                "slice {slice_size}, chunk {chunk}"
            );
        }
    }
}

/// The pin the streaming creator returns is the pin an open of the written
/// set computes, and a pinned open accepts it and refuses any other.
#[cfg(feature = "blake3")]
#[test]
fn streamed_pin_matches_the_pin_of_the_opened_set() {
    use crate::{Blake3IndexBuilder, Blake3Pin, Blake3Verifier, Par2FileSet};

    for &slice_size in &[768_000u64, 1 << 20] {
        let files = [
            ("one.bin", bytes(slice_size as usize * 2 + 100, 41)),
            ("two.bin", bytes(slice_size as usize / 3 + 4, 42)),
        ];
        let declared = files
            .iter()
            .map(|(name, data)| StreamFile {
                par2_name: name.to_string(),
                length: data.len() as u64,
                prefix_md5: Some(prefix(data)),
            })
            .collect();
        let mut options = StreamCreatorOptions::new(slice_size, declared, 2);
        options.blake3_index = true;
        options.memory_limit = Some(256 << 20);
        let mut creator = Par2StreamCreator::new(options).unwrap();
        for (index, (_, data)) in files.iter().enumerate() {
            creator.begin_file(index).unwrap();
            creator.update(data).unwrap();
            creator.end_file().unwrap();
        }
        let mut sink = Collect::default();
        let pin = creator.finish(&mut sink).unwrap().blake3_pin.unwrap();

        let hex = pin.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(pin.to_string(), hex);
        assert_eq!(hex.parse::<Blake3Pin>().unwrap(), pin);

        let dir = tempfile::tempdir().unwrap();
        for (name, data) in &files {
            std::fs::write(dir.path().join(name), data).unwrap();
        }
        let path = dir.path().join("set.par2");
        let stream: Vec<u8> = sink.packets.iter().flat_map(|(_, p)| p.clone()).collect();
        std::fs::write(&path, stream).unwrap();
        let paths = [path];
        let set = Par2FileSet::from_paths(&paths).unwrap();

        let opened = Blake3Verifier::open_unpinned(&paths, &set).unwrap();
        assert_eq!(opened.pin(), pin, "slice {slice_size}");
        assert_eq!(opened.index().pin(), pin);
        let pinned = Blake3Verifier::open(&paths, &set, pin).unwrap();
        assert_eq!(pinned.pin(), pin);
        let mut wrong = *pin.as_bytes();
        wrong[31] ^= 1;
        let wrong: Blake3Pin = blake3::Hash::from_bytes(wrong).to_hex().parse().unwrap();
        assert!(Blake3Verifier::open(&paths, &set, wrong).is_err());

        let mut builder = Blake3IndexBuilder::new(set.recovery_set_id);
        for (_, packet) in &sink.packets {
            builder.offer_packet(packet).unwrap();
        }
        assert_eq!(builder.finish(&set).unwrap().pin(), pin);
    }
}

#[test]
fn one_short_slice_set_matches_creator() {
    let data = bytes(100, 31);
    let files = [("tiny.bin", data.as_slice())];
    let expected = creator_packets(&files, 4096, 1, false);
    for chunk in [1, 64, usize::MAX] {
        let streamed = stream_packets(&files, 4096, 1, chunk, false, false);
        assert_eq!(distinct(streamed), expected, "chunk {chunk}");
    }
}

fn declared(files: &[(&str, u64)]) -> Vec<StreamFile> {
    files
        .iter()
        .map(|(name, length)| StreamFile {
            par2_name: name.to_string(),
            length: *length,
            prefix_md5: Some([7; 16]),
        })
        .collect()
}

#[test]
fn misuse_is_an_error_not_a_panic() {
    let new = |files| Par2StreamCreator::new(StreamCreatorOptions::new(4096, files, 1));
    assert!(new(declared(&[("a", 0)])).is_err(), "no data");
    assert!(
        new(declared(&[("a", 1), ("a", 1)])).is_err(),
        "duplicate name"
    );
    let mut undeclared = declared(&[("a", 10), ("b", 10)]);
    undeclared[1].prefix_md5 = None;
    assert!(new(undeclared).is_err(), "multi-file set without prefixes");
    assert!(
        Par2StreamCreator::new(StreamCreatorOptions::new(4096, declared(&[("a", 1)]), 0)).is_err(),
        "no recovery"
    );
    let mut tight = StreamCreatorOptions::new(1 << 20, declared(&[("a", 1 << 20)]), 512);
    tight.memory_limit = Some(4 << 20);
    assert!(
        matches!(
            Par2StreamCreator::new(tight),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ),
        "a pass that needs more than one stripe is refused"
    );

    let mut creator = new(declared(&[("a", 8), ("b", 8)])).unwrap();
    assert!(creator.begin_file(1).is_err(), "out of turn");
    assert!(creator.begin_file(0).is_err(), "poisoned");

    let mut creator = new(declared(&[("a", 8)])).unwrap();
    creator.begin_file(0).unwrap();
    assert!(creator.update(&[0; 9]).is_err(), "past the declared length");

    let mut creator = new(declared(&[("a", 8)])).unwrap();
    creator.begin_file(0).unwrap();
    creator.update(&[0; 4]).unwrap();
    assert!(creator.end_file().is_err(), "short file");

    let mut creator = new(declared(&[("a", 8)])).unwrap();
    creator.begin_file(0).unwrap();
    creator.update(&[0; 8]).unwrap();
    creator.end_file().unwrap();
    assert!(
        creator.finish(&mut Collect::default()).is_err(),
        "declared prefix does not match the bytes"
    );

    // Dropped mid-feed: the encoder thread stops.
    let mut creator = new(declared(&[("a", 8000)])).unwrap();
    creator.begin_file(0).unwrap();
    creator.update(&[0; 5000]).unwrap();
    drop(creator);
}

/// An index past the declared files is refused, and every later call fails
/// instead of indexing past the declared list.
#[test]
fn begin_file_past_the_declared_files_is_an_error() {
    let mut creator =
        Par2StreamCreator::new(StreamCreatorOptions::new(4096, declared(&[("a", 8)]), 1)).unwrap();
    creator.begin_file(0).unwrap();
    creator.update(&[0; 8]).unwrap();
    creator.end_file().unwrap();
    assert!(creator.begin_file(1).is_err(), "undeclared index");
    assert!(creator.update(&[0; 4]).is_err(), "poisoned update");
    assert!(creator.fill(|_| Ok(0)).is_err(), "poisoned fill");
    assert!(creator.end_file().is_err(), "poisoned end");

    let mut creator =
        Par2StreamCreator::new(StreamCreatorOptions::new(4096, declared(&[("a", 8)]), 1)).unwrap();
    assert!(creator.begin_file(usize::MAX).is_err(), "far past the list");
}

/// The total declared slice count is refused before any per-file table is
/// sized from it.
#[test]
fn declared_slice_total_is_checked_before_allocation() {
    let per_file = crate::types::MAX_SLICES_PER_FILE as u64 * 4;
    let result = Par2StreamCreator::new(StreamCreatorOptions::new(
        4,
        declared(&[("a", per_file), ("b", per_file)]),
        1,
    ));
    match result {
        Err(Par2Error::ResourceLimitExceeded { reason }) => {
            assert!(reason.starts_with("declared input slice count"), "{reason}");
        }
        other => panic!("expected a resource limit error, got {:?}", other.err()),
    }
}

/// A sink error stops the encoder and comes back from `finish`.
#[test]
fn sink_error_is_returned() {
    struct Refuse;
    impl Par2PacketSink for Refuse {
        fn packet(&mut self, kind: PacketKind, _: &[&[u8]]) -> Result<()> {
            if kind == PacketKind::Recovery {
                return Err(Par2Error::Cancelled);
            }
            Ok(())
        }
    }
    let data = bytes(10_000, 41);
    let files = vec![StreamFile {
        par2_name: "a".into(),
        length: data.len() as u64,
        prefix_md5: None,
    }];
    let mut creator = Par2StreamCreator::new(StreamCreatorOptions::new(4096, files, 2)).unwrap();
    creator.begin_file(0).unwrap();
    creator.update(&data).unwrap();
    creator.end_file().unwrap();
    assert!(matches!(
        creator.finish(&mut Refuse),
        Err(Par2Error::Cancelled)
    ));
}

/// A caller that is itself a Rayon worker still gets its set when no other
/// worker of that pool is free: every worker but one is held on a barrier
/// while the remaining one streams a whole create. The encoder's parallel
/// work has only that caller to run it.
#[test]
fn caller_on_a_starved_rayon_pool_finishes() {
    let data = bytes(3 << 20, 43);
    let expected = distinct(stream_packets(
        &[("a", &data)],
        4096,
        8,
        usize::MAX,
        true,
        false,
    ));
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let release = (Mutex::new(false), Condvar::new());
        let packets = rayon::broadcast(|context| {
            if context.index() != 0 {
                let mut released = release.0.lock().unwrap();
                while !*released {
                    released = release.1.wait(released).unwrap();
                }
                return None;
            }
            let packets = stream_packets(&[("a", &data)], 4096, 8, usize::MAX, true, false);
            *release.0.lock().unwrap() = true;
            release.1.notify_all();
            Some(packets)
        });
        let _ = done.send(packets.into_iter().flatten().next());
    });
    let packets = finished
        .recv_timeout(std::time::Duration::from_secs(300))
        .expect("a streamed create on a starved Rayon pool never finished")
        .expect("worker 0 ran the create");
    assert_eq!(distinct(packets), expected);
}

/// The streaming path runs the selected GF kernel and, where the build has
/// it, the paired MD5 kernel. The counters are process-wide: run this test
/// on its own for a clean reading.
#[test]
fn streaming_path_runs_selected_kernels() {
    use crate::checksum::Md5State;
    use crate::create::encode::kernel_probe;
    let kernel = kernel_probe::automatic();
    let kernel_before = kernel_probe::batches(kernel);
    let pairs_before = Md5State::paired_updates();
    let data = bytes(768_000 * 3 + 640, 51);
    let files = [("probe.bin", data.as_slice())];
    let streamed = stream_packets(&files, 768_000, 4, usize::MAX, false, false);
    assert!(!streamed.is_empty());
    assert!(
        kernel_probe::batches(kernel) > kernel_before,
        "{kernel:?} did not run"
    );
    if crate::checksum::paired_slice_md5(768_000) {
        assert!(
            Md5State::paired_updates() > pairs_before,
            "paired MD5 did not run"
        );
    }
}
