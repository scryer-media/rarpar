//! Create a PAR2 set with `Par2StreamCreator`, feeding each file once, in
//! order, straight into the encoder's buffer.
//!
//! Usage: `stream_create <slice-size> <recovery-count> <output.par2> <file>...`
//!
//! Each file is opened once. Its first 16 KiB is read up front for the
//! declared prefix digest and fed from memory; the rest is read sequentially
//! from the same handle. Every packet goes to one output file.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use par2_rs::checksum::md5;
use par2_rs::{PacketKind, Par2PacketSink, Par2StreamCreator, StreamCreatorOptions, StreamFile};

const PREFIX: usize = 16 * 1024;

struct FileSink(File);

impl Par2PacketSink for FileSink {
    fn packet(&mut self, _: PacketKind, parts: &[&[u8]]) -> par2_rs::Result<()> {
        for part in parts {
            self.0.write_all(part)?;
        }
        Ok(())
    }
}

fn read_prefix(file: &mut File, length: u64) -> std::io::Result<Vec<u8>> {
    let mut prefix = vec![0; (length as usize).min(PREFIX)];
    file.read_exact(&mut prefix)?;
    Ok(prefix)
}

fn main() -> par2_rs::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: stream_create <slice-size> <recovery-count> <output.par2> <file>...");
        std::process::exit(2);
    }
    let slice_size: u64 = args[1].parse().expect("slice size");
    let recovery_count: u32 = args[2].parse().expect("recovery count");
    let output = Path::new(&args[3]);

    let mut handles = Vec::new();
    let mut files = Vec::new();
    for path in &args[4..] {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        let prefix = read_prefix(&mut file, length)?;
        let name = Path::new(path)
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        files.push(StreamFile {
            par2_name: name,
            length,
            prefix_md5: Some(md5(&prefix)),
        });
        handles.push((file, prefix));
    }

    let mut creator =
        Par2StreamCreator::new(StreamCreatorOptions::new(slice_size, files, recovery_count))?;
    for (index, (mut file, prefix)) in handles.into_iter().enumerate() {
        creator.begin_file(index)?;
        creator.update(&prefix)?;
        while creator.fill(|dest| file.read(dest))? > 0 {}
        creator.end_file()?;
    }
    let mut sink = FileSink(File::create_new(output)?);
    let outcome = creator.finish(&mut sink)?;
    eprintln!(
        "{} source slices, {} recovery packets",
        outcome.source_slice_count, outcome.recovery_count
    );
    Ok(())
}
