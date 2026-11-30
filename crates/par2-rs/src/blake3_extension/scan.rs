//! Packet-header walk over one parity file for the experimental extension.
//!
//! The walk follows packet lengths. A candidate whose header does not parse,
//! or whose length runs past the end of the file, is skipped by searching for
//! the next packet magic from the byte after it, as the standard scanner does.
//! Fewer than one header's worth of bytes left ends the file.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use crate::packet::{MAGIC, PacketHeader};

use super::HEADER;

/// A packet header found at `offset`. The reader stands just after it.
pub(super) struct Candidate {
    pub offset: u64,
    pub raw: [u8; HEADER],
    pub header: PacketHeader,
}

impl Candidate {
    /// Offset of the byte after the packet. The header parser bounded the
    /// length by the file length, so this cannot overflow.
    pub fn end(&self) -> u64 {
        self.offset + self.header.length
    }
}

pub(super) enum Step {
    Packet(Candidate),
    End,
    /// The shared packet budget ran out before the file did.
    Exhausted,
}

pub(super) struct HeaderScan {
    reader: BufReader<File>,
    len: u64,
    pos: u64,
}

impl HeaderScan {
    /// Open a parity file for scanning. A path that is not a readable regular
    /// file (missing, a symlink, a directory, unreadable) gives `None`: such a
    /// file is treated as absent from the set.
    pub fn open(path: &Path) -> Option<Self> {
        let file = super::verify::open_regular(path).ok()?;
        let len = file.metadata().ok()?.len();
        Some(Self {
            reader: BufReader::with_capacity(64 * 1024, file),
            len,
            pos: 0,
        })
    }

    pub fn into_file(self) -> File {
        self.reader.into_inner()
    }

    /// The next packet header at or after the current position. Each
    /// candidate whose magic is found costs one unit of `budget`.
    pub fn next(&mut self, budget: &mut usize) -> io::Result<Step> {
        loop {
            let Some(at) = self.find_magic()? else {
                return Ok(Step::End);
            };
            if self.len - at < HEADER as u64 {
                return Ok(Step::End);
            }
            let Some(rest) = budget.checked_sub(1) else {
                return Ok(Step::Exhausted);
            };
            *budget = rest;
            let mut raw = [0; HEADER];
            raw[..MAGIC.len()].copy_from_slice(MAGIC);
            self.reader.read_exact(&mut raw[MAGIC.len()..])?;
            self.pos = at + HEADER as u64;
            match PacketHeader::parse(&raw, at) {
                Ok(header)
                    if at
                        .checked_add(header.length)
                        .is_some_and(|end| end <= self.len) =>
                {
                    return Ok(Step::Packet(Candidate {
                        offset: at,
                        raw,
                        header,
                    }));
                }
                _ => self.seek(at + 1)?,
            }
        }
    }

    /// Read the bytes that follow the current position.
    pub fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.reader.read_exact(buf)?;
        self.pos += buf.len() as u64;
        Ok(())
    }

    /// Continue the walk from `offset`. Moves within the buffer when it can.
    pub fn seek(&mut self, offset: u64) -> io::Result<()> {
        let delta = i64::try_from(offset)
            .ok()
            .zip(i64::try_from(self.pos).ok())
            .and_then(|(to, from)| to.checked_sub(from))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek out of range"))?;
        self.reader.seek_relative(delta)?;
        self.pos = offset;
        Ok(())
    }

    /// Advance to the next packet magic and return its offset, leaving the
    /// reader just after it. `None` when no complete magic remains.
    fn find_magic(&mut self) -> io::Result<Option<u64>> {
        // PAR2's magic contains a second P. Keep that overlapping prefix
        // when a partial marker precedes the real one.
        const PREFIX: [usize; MAGIC.len()] = [0, 0, 0, 0, 0, 1, 0, 0];
        let mut matched = 0usize;
        loop {
            if self.len.saturating_sub(self.pos) + (matched as u64) < HEADER as u64 {
                return Ok(None);
            }
            let buf = self.reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(None);
            }
            let mut consumed = 0;
            let mut found = false;
            while consumed < buf.len() {
                let byte = buf[consumed];
                consumed += 1;
                while matched > 0 && byte != MAGIC[matched] {
                    matched = PREFIX[matched - 1];
                }
                if byte == MAGIC[matched] {
                    matched += 1;
                    if matched == MAGIC.len() {
                        found = true;
                        break;
                    }
                }
            }
            self.reader.consume(consumed);
            self.pos += consumed as u64;
            if found {
                return Ok(Some(self.pos - MAGIC.len() as u64));
            }
        }
    }
}
