//! Integration tests for unrar-rs decompression.
//!
//! These tests construct RAR5 archives programmatically and verify
//! that the parser + decompressor produce correct output.

// The pre-0.9.0 entry points are called throughout this file on purpose: they
// are still part of the crate's surface until 0.10.0 removes them, and this is
// where their behaviour is held to its contract.
#![allow(deprecated)]

use std::cell::Cell;
use std::io::{Cursor, Write};
use std::rc::Rc;

use unrar_rs::test_support::encrypt_aes128_cbc;

mod crc32fast {
    pub fn hash(data: &[u8]) -> u32 {
        crc_turbo::crc32_iso_hdlc(data)
    }

    pub struct Hasher(crc_turbo::Digest);

    impl Hasher {
        pub fn new() -> Self {
            Self(crc_turbo::Digest::new(
                crc_turbo::CrcAlgorithm::Crc32IsoHdlc,
            ))
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub fn finalize(self) -> u32 {
            self.0.finalize() as u32
        }
    }
}

#[cfg(unix)]
fn current_unix_owner_names() -> Option<(String, String)> {
    unsafe {
        let passwd = libc::getpwuid(libc::geteuid());
        let group = libc::getgrgid(libc::getegid());
        if passwd.is_null() || group.is_null() {
            return None;
        }

        let user_name = std::ffi::CStr::from_ptr((*passwd).pw_name)
            .to_string_lossy()
            .into_owned();
        let group_name = std::ffi::CStr::from_ptr((*group).gr_name)
            .to_string_lossy()
            .into_owned();
        Some((user_name, group_name))
    }
}

/// Build a minimal RAR5 archive containing a single stored file.
///
/// This constructs the binary format by hand:
/// - RAR5 signature (8 bytes)
/// - Main archive header (type 1)
/// - File header (type 2) with stored data
/// - End of archive header (type 5)
fn build_stored_rar5_archive(filename: &str, content: &[u8]) -> Vec<u8> {
    build_stored_rar5_archive_with_metadata(filename, content, 0o644, None, 1)
}

fn build_stored_rar5_archive_with_metadata(
    filename: &str,
    content: &[u8],
    attributes: u64,
    mtime: Option<u32>,
    host_os: u64,
) -> Vec<u8> {
    let mut archive = Vec::new();

    // RAR5 signature
    archive.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);

    // Main archive header (type 1, no flags)
    // Type-specific body needs archive_flags vint (0 = no flags)
    let main_type_body = encode_vint(0); // archive_flags = 0
    let main_header = build_header(1, 0, &main_type_body, &[]);
    archive.extend_from_slice(&main_header);

    // File header (type 2)
    let file_header =
        build_file_header_with_metadata(filename, content, attributes, mtime, host_os);
    archive.extend_from_slice(&file_header);

    // Data area (the actual file content, uncompressed)
    archive.extend_from_slice(content);

    // End of archive header (type 5, no more volumes)
    let end_type_body = encode_vint(0); // end_flags = 0 (no more volumes)
    let end_header = build_header(5, 0, &end_type_body, &[]);
    archive.extend_from_slice(&end_header);

    archive
}

fn build_directory_rar5_archive(filename: &str, attributes: u64, mtime: Option<u32>) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);

    let main_type_body = encode_vint(0);
    archive.extend_from_slice(&build_header(1, 0, &main_type_body, &[]));

    let mut type_body = Vec::new();
    let mut file_flags: u64 = 0x0001; // directory
    if mtime.is_some() {
        file_flags |= 0x0002;
    }
    type_body.extend_from_slice(&encode_vint(file_flags));
    type_body.extend_from_slice(&encode_vint(0)); // unpacked_size
    type_body.extend_from_slice(&encode_vint(attributes));
    if let Some(ts) = mtime {
        type_body.extend_from_slice(&ts.to_le_bytes());
    }
    type_body.extend_from_slice(&encode_vint(0)); // store, RAR5
    type_body.extend_from_slice(&encode_vint(1)); // Unix
    type_body.extend_from_slice(&encode_vint(filename.len() as u64));
    type_body.extend_from_slice(filename.as_bytes());
    archive.extend_from_slice(&build_header(2, 0, &type_body, &[]));

    let end_type_body = encode_vint(0);
    archive.extend_from_slice(&build_header(5, 0, &end_type_body, &[]));
    archive
}

/// Build a raw header with the given type, common flags, and type-specific body.
/// `extra` is appended after `type_body` inside the header and counted via the extra area flag.
fn build_header(header_type: u64, common_flags: u64, type_body: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_vint(header_type));

    let mut flags = common_flags;
    if !extra.is_empty() {
        flags |= 0x0001; // EXTRA_AREA
    }

    body.extend_from_slice(&encode_vint(flags));

    if !extra.is_empty() {
        body.extend_from_slice(&encode_vint(extra.len() as u64));
    }

    body.extend_from_slice(type_body);
    body.extend_from_slice(extra);

    let header_size = body.len() as u64;
    let header_size_bytes = encode_vint(header_size);

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&header_size_bytes);
    hasher.update(&body);
    let crc = hasher.finalize();

    let mut result = Vec::new();
    result.extend_from_slice(&crc.to_le_bytes());
    result.extend_from_slice(&header_size_bytes);
    result.extend_from_slice(&body);
    result
}

/// Build a file header (type 2) for a stored file with data area.
fn build_file_header_with_metadata(
    filename: &str,
    content: &[u8],
    attributes: u64,
    mtime: Option<u32>,
    host_os: u64,
) -> Vec<u8> {
    // Compute CRC32 of content
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let data_crc = hasher.finalize();

    // File-specific flags: optional TIME_PRESENT (0x0002) + CRC32_PRESENT (0x0004).
    let mut file_flags: u64 = 0x0004;
    if mtime.is_some() {
        file_flags |= 0x0002;
    }

    // Build type-specific body
    let mut type_body = Vec::new();
    // file_flags
    type_body.extend_from_slice(&encode_vint(file_flags));
    // unpacked_size
    type_body.extend_from_slice(&encode_vint(content.len() as u64));
    // attributes
    type_body.extend_from_slice(&encode_vint(attributes));
    // mtime, if present
    if let Some(ts) = mtime {
        type_body.extend_from_slice(&ts.to_le_bytes());
    }
    // data_crc32 (since CRC32_PRESENT flag is set)
    type_body.extend_from_slice(&data_crc.to_le_bytes());
    // compression_info: version=0, solid=false, method=0(store), dict_code=0(128KB)
    type_body.extend_from_slice(&encode_vint(0));
    // host_os: 1 = Unix
    type_body.extend_from_slice(&encode_vint(host_os));
    // name_length
    type_body.extend_from_slice(&encode_vint(filename.len() as u64));
    // name
    type_body.extend_from_slice(filename.as_bytes());

    // Common flags: DATA_AREA present (0x0002)
    let common_flags: u64 = 0x0002;
    let data_size = content.len() as u64;

    let mut body = Vec::new();
    body.extend_from_slice(&encode_vint(2)); // header type = File
    body.extend_from_slice(&encode_vint(common_flags));
    body.extend_from_slice(&encode_vint(data_size)); // data area size
    body.extend_from_slice(&type_body);

    let header_size = body.len() as u64;
    let header_size_bytes = encode_vint(header_size);

    let mut crc_hasher = crc32fast::Hasher::new();
    crc_hasher.update(&header_size_bytes);
    crc_hasher.update(&body);
    let crc = crc_hasher.finalize();

    let mut result = Vec::new();
    result.extend_from_slice(&crc.to_le_bytes());
    result.extend_from_slice(&header_size_bytes);
    result.extend_from_slice(&body);
    result
}

/// Encode a u64 as a RAR5 vint.
fn encode_vint(mut value: u64) -> Vec<u8> {
    let mut result = Vec::new();
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        result.push(byte);
        if value == 0 {
            break;
        }
    }
    result
}

/// RAR5 signature bytes.
const RAR5_SIG: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

fn build_single_file_rar5_archive(file_header: Vec<u8>, content: &[u8]) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&RAR5_SIG);
    archive.extend_from_slice(&build_main_archive_header(0, None));
    archive.extend_from_slice(&file_header);
    archive.extend_from_slice(content);
    archive.extend_from_slice(&build_end_header(false));
    archive
}

/// Build a main archive header for a multi-volume archive.
/// `archive_flags`: 0x0001 = VOLUME, 0x0002 = VOLUME_NUMBER, 0x0004 = SOLID
fn build_main_archive_header(archive_flags: u64, volume_number: Option<u64>) -> Vec<u8> {
    let mut type_body = Vec::new();
    type_body.extend_from_slice(&encode_vint(archive_flags));
    if let Some(vn) = volume_number {
        type_body.extend_from_slice(&encode_vint(vn));
    }
    build_header(1, 0, &type_body, &[])
}

/// Build a file header with configurable split flags and data size.
///
/// `common_flags_extra`: additional common header flags (e.g. SPLIT_BEFORE=0x0008, SPLIT_AFTER=0x0010)
/// `data_size`: the size of the data area that follows this header
/// `unpacked_size`: the full unpacked size of the file
/// `data_crc`: CRC32 of the full unpacked content (set on the header that has the CRC)
/// `comp_info_raw`: raw compression info vint value
fn build_file_header_ex(
    filename: &str,
    common_flags_extra: u64,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
) -> Vec<u8> {
    build_file_header_ex_with_extra(
        filename,
        common_flags_extra,
        data_size,
        unpacked_size,
        data_crc,
        comp_info_raw,
        &[],
    )
}

/// Build a file header with configurable split flags, data size, and extra area.
fn build_file_header_ex_with_extra(
    filename: &str,
    common_flags_extra: u64,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
    extra_area: &[u8],
) -> Vec<u8> {
    build_file_header_ex_with_file_flags(
        filename,
        common_flags_extra,
        data_size,
        unpacked_size,
        data_crc,
        comp_info_raw,
        0,
        extra_area,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_file_header_ex_with_file_flags(
    filename: &str,
    common_flags_extra: u64,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
    file_flags_extra: u64,
    extra_area: &[u8],
) -> Vec<u8> {
    build_file_header_ex_with_file_flags_and_attributes(
        filename,
        common_flags_extra,
        data_size,
        unpacked_size,
        data_crc,
        comp_info_raw,
        file_flags_extra,
        0o644,
        extra_area,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_file_header_ex_with_file_flags_and_attributes(
    filename: &str,
    common_flags_extra: u64,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
    file_flags_extra: u64,
    attributes: u64,
    extra_area: &[u8],
) -> Vec<u8> {
    let mut file_flags: u64 = file_flags_extra;
    if data_crc.is_some() {
        file_flags |= 0x0004;
    }

    let mut type_body = Vec::new();
    type_body.extend_from_slice(&encode_vint(file_flags));
    type_body.extend_from_slice(&encode_vint(unpacked_size));
    type_body.extend_from_slice(&encode_vint(attributes));
    if let Some(crc) = data_crc {
        type_body.extend_from_slice(&crc.to_le_bytes());
    }
    type_body.extend_from_slice(&encode_vint(comp_info_raw));
    type_body.extend_from_slice(&encode_vint(1)); // host_os = Unix
    type_body.extend_from_slice(&encode_vint(filename.len() as u64));
    type_body.extend_from_slice(filename.as_bytes());

    // Common flags: DATA_AREA (0x0002) + EXTRA_AREA if extra present + any extra flags
    let mut common_flags: u64 = 0x0002 | common_flags_extra;
    if !extra_area.is_empty() {
        common_flags |= 0x0001; // EXTRA_AREA
    }

    let mut body = Vec::new();
    body.extend_from_slice(&encode_vint(2)); // header type = File
    body.extend_from_slice(&encode_vint(common_flags));
    if !extra_area.is_empty() {
        body.extend_from_slice(&encode_vint(extra_area.len() as u64));
    }
    body.extend_from_slice(&encode_vint(data_size));
    body.extend_from_slice(&type_body);
    body.extend_from_slice(extra_area);

    let header_size = body.len() as u64;
    let header_size_bytes = encode_vint(header_size);

    let mut crc_hasher = crc32fast::Hasher::new();
    crc_hasher.update(&header_size_bytes);
    crc_hasher.update(&body);
    let crc = crc_hasher.finalize();

    let mut result = Vec::new();
    result.extend_from_slice(&crc.to_le_bytes());
    result.extend_from_slice(&header_size_bytes);
    result.extend_from_slice(&body);
    result
}

fn build_service_header_with_data(
    service_name: &str,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
    extra_area: &[u8],
) -> Vec<u8> {
    build_service_header_with_data_ex(
        service_name,
        0,
        data_size,
        unpacked_size,
        data_crc,
        comp_info_raw,
        extra_area,
    )
}

fn build_service_header_with_data_ex(
    service_name: &str,
    common_flags_extra: u64,
    data_size: u64,
    unpacked_size: u64,
    data_crc: Option<u32>,
    comp_info_raw: u64,
    extra_area: &[u8],
) -> Vec<u8> {
    let mut file_flags: u64 = 0;
    if data_crc.is_some() {
        file_flags |= 0x0004;
    }

    let mut type_body = Vec::new();
    type_body.extend_from_slice(&encode_vint(file_flags));
    type_body.extend_from_slice(&encode_vint(unpacked_size));
    type_body.extend_from_slice(&encode_vint(0)); // attributes
    if let Some(crc) = data_crc {
        type_body.extend_from_slice(&crc.to_le_bytes());
    }
    type_body.extend_from_slice(&encode_vint(comp_info_raw));
    type_body.extend_from_slice(&encode_vint(1)); // host_os = Unix
    type_body.extend_from_slice(&encode_vint(service_name.len() as u64));
    type_body.extend_from_slice(service_name.as_bytes());

    let mut common_flags: u64 = 0x0002 | common_flags_extra; // DATA_AREA
    if !extra_area.is_empty() {
        common_flags |= 0x0001; // EXTRA_AREA
    }

    let mut body = Vec::new();
    body.extend_from_slice(&encode_vint(3)); // header type = Service
    body.extend_from_slice(&encode_vint(common_flags));
    if !extra_area.is_empty() {
        body.extend_from_slice(&encode_vint(extra_area.len() as u64));
    }
    body.extend_from_slice(&encode_vint(data_size));
    body.extend_from_slice(&type_body);
    body.extend_from_slice(extra_area);

    let header_size = body.len() as u64;
    let header_size_bytes = encode_vint(header_size);

    let mut crc_hasher = crc32fast::Hasher::new();
    crc_hasher.update(&header_size_bytes);
    crc_hasher.update(&body);
    let crc = crc_hasher.finalize();

    let mut result = Vec::new();
    result.extend_from_slice(&crc.to_le_bytes());
    result.extend_from_slice(&header_size_bytes);
    result.extend_from_slice(&body);
    result
}

/// Build a single extra area record: size(vint) + type(vint) + body.
fn build_extra_record(record_type: u64, body: &[u8]) -> Vec<u8> {
    let type_bytes = encode_vint(record_type);
    let record_size = type_bytes.len() + body.len();
    let mut data = Vec::new();
    data.extend_from_slice(&encode_vint(record_size as u64));
    data.extend_from_slice(&type_bytes);
    data.extend_from_slice(body);
    data
}

/// Build an end-of-archive header.
/// `more_volumes`: if true, sets the MORE_VOLUMES flag (0x0001).
fn build_end_header(more_volumes: bool) -> Vec<u8> {
    let end_flags: u64 = if more_volumes { 0x0001 } else { 0 };
    let type_body = encode_vint(end_flags);
    build_header(5, 0, &type_body, &[])
}

/// Build a 2-volume stored archive where a single file is split across volumes.
///
/// Returns (volume0_bytes, volume1_bytes, full_content).
fn build_two_volume_stored_archive(
    filename: &str,
    content: &[u8],
    split_at: usize,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let full_crc = hasher.finalize();
    let (vol0, vol1) =
        build_two_volume_stored_archive_with_final_crc(filename, content, split_at, full_crc);
    (vol0, vol1, content.to_vec())
}

fn build_two_volume_stored_archive_with_final_crc(
    filename: &str,
    content: &[u8],
    split_at: usize,
    final_crc: u32,
) -> (Vec<u8>, Vec<u8>) {
    build_two_volume_stored_archive_with_split_crc(filename, content, split_at, None, final_crc)
}

fn build_two_volume_stored_archive_with_split_crc(
    filename: &str,
    content: &[u8],
    split_at: usize,
    first_packed_crc: Option<u32>,
    final_crc: u32,
) -> (Vec<u8>, Vec<u8>) {
    let part1 = &content[..split_at];
    let part2 = &content[split_at..];

    // --- Volume 0 ---
    let mut vol0 = Vec::new();
    vol0.extend_from_slice(&RAR5_SIG);
    // Main archive header: VOLUME flag (0x0001), no volume number field (first volume)
    vol0.extend_from_slice(&build_main_archive_header(0x0001, None));
    // File header: SPLIT_AFTER (0x0010), data_size = part1.len()
    // If present, this CRC is the Pack-CRC32 for this split segment.
    vol0.extend_from_slice(&build_file_header_ex(
        filename,
        0x0010, // SPLIT_AFTER
        part1.len() as u64,
        content.len() as u64,
        first_packed_crc,
        0, // store, version 0, dict 128KB
    ));
    vol0.extend_from_slice(part1);
    // End of archive: more volumes follow
    vol0.extend_from_slice(&build_end_header(true));

    // --- Volume 1 ---
    let mut vol1 = Vec::new();
    vol1.extend_from_slice(&RAR5_SIG);
    // Main archive header: VOLUME (0x0001) + VOLUME_NUMBER (0x0002), volume_number=1
    vol1.extend_from_slice(&build_main_archive_header(0x0001 | 0x0002, Some(1)));
    // File header: SPLIT_BEFORE (0x0008), data_size = part2.len()
    vol1.extend_from_slice(&build_file_header_ex(
        filename,
        0x0008, // SPLIT_BEFORE
        part2.len() as u64,
        content.len() as u64,
        Some(final_crc),
        0, // store
    ));
    vol1.extend_from_slice(part2);
    // End of archive: no more volumes
    vol1.extend_from_slice(&build_end_header(false));

    (vol0, vol1)
}

fn write_two_temp_volumes(
    vol0: &[u8],
    vol1: &[u8],
) -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
    let temp_dir = tempfile::tempdir().unwrap();
    let paths = vec![
        temp_dir.path().join("part1.rar"),
        temp_dir.path().join("part2.rar"),
    ];
    std::fs::write(&paths[0], vol0).unwrap();
    std::fs::write(&paths[1], vol1).unwrap();
    (temp_dir, paths)
}

/// Build a solid archive with two stored files.
/// In a solid archive, the main header has the SOLID flag (0x0004),
/// and file headers after the first have the solid bit set in compression info.
///
/// For stored files, the solid flag doesn't affect decompression (there's no
/// LZ dictionary to carry over), but we still test that the code handles it.
fn build_solid_stored_archive(
    file1_name: &str,
    file1_content: &[u8],
    file2_name: &str,
    file2_content: &[u8],
) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&RAR5_SIG);

    // Main archive header: SOLID (0x0004)
    archive.extend_from_slice(&build_main_archive_header(0x0004, None));

    // File 1: not solid (first file in solid archive is not solid)
    let mut hasher1 = crc32fast::Hasher::new();
    hasher1.update(file1_content);
    let crc1 = hasher1.finalize();
    archive.extend_from_slice(&build_file_header_ex(
        file1_name,
        0, // no split flags
        file1_content.len() as u64,
        file1_content.len() as u64,
        Some(crc1),
        0, // store, not solid
    ));
    archive.extend_from_slice(file1_content);

    // File 2: solid flag set (bit 6 of compression info = 0x40)
    let mut hasher2 = crc32fast::Hasher::new();
    hasher2.update(file2_content);
    let crc2 = hasher2.finalize();
    archive.extend_from_slice(&build_file_header_ex(
        file2_name,
        0, // no split flags
        file2_content.len() as u64,
        file2_content.len() as u64,
        Some(crc2),
        0x40, // store + solid bit
    ));
    archive.extend_from_slice(file2_content);

    // End of archive
    archive.extend_from_slice(&build_end_header(false));

    archive
}

#[test]
fn test_open_and_list_stored_archive() {
    let content = b"Hello from a stored RAR5 archive!";
    let archive_bytes = build_stored_rar5_archive("hello.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt"]);

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    assert_eq!(meta.members[0].name, "hello.txt");
    assert_eq!(
        meta.members[0].compression.method,
        unrar_rs::CompressionMethod::Store
    );
    assert_eq!(meta.members[0].unpacked_size, Some(content.len() as u64));
}

#[test]
fn test_extract_stored_member() {
    let content = b"Extract me from RAR5!";
    let archive_bytes = build_stored_rar5_archive("test.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let result = archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();

    assert_eq!(result, content);
}

#[test]
fn test_extract_stored_by_name() {
    let content = b"Named extraction test";
    let archive_bytes = build_stored_rar5_archive("named.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let result = archive
        .extract_by_name("named.txt", &unrar_rs::ExtractOptions::default(), None)
        .unwrap();

    assert_eq!(result, content);
}

#[test]
fn test_extract_stored_crc_verification() {
    let content = b"CRC verification test data";
    let archive_bytes = build_stored_rar5_archive("crc.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    // Should succeed with verification enabled (default)
    let result = archive
        .extract_member(
            0,
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_extract_stored_empty_file() {
    let content = b"";
    let archive_bytes = build_stored_rar5_archive("empty.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let result = archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    assert!(result.is_empty());
}

#[test]
fn test_extract_stored_large_file() {
    // 256KB of pattern data
    let content: Vec<u8> = (0..=255u8).cycle().take(256 * 1024).collect();
    let archive_bytes = build_stored_rar5_archive("large.bin", &content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let result = archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_archive_limits_reject_declared_unpacked_size() {
    let content = b"a";
    let file_header = build_file_header_ex("too-big.txt", 0, content.len() as u64, 5, None, 0);
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_unpacked_size = 4;
        limits
    });

    let result = archive.extract_member(0, &unrar_rs::ExtractOptions::default(), None);

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::ResourceLimit { .. })
    ));
}

#[test]
fn test_archive_limits_reject_packed_data_size() {
    let content = b"hello";
    let file_header =
        build_file_header_ex("packed-too-big.txt", 0, content.len() as u64, 5, None, 0);
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_data_segment = 4;
        limits
    });

    let result = archive.extract_member(0, &unrar_rs::ExtractOptions::default(), None);

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::ResourceLimit { .. })
    ));
}

#[test]
fn test_archive_limits_reject_compressed_dictionary_size() {
    let content = &[0u8];
    let normal_method_256k_dict = (3u64 << 7) | (1u64 << 10);
    let file_header = build_file_header_ex(
        "dict-too-big.bin",
        0,
        content.len() as u64,
        1,
        None,
        normal_method_256k_dict,
    );
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_dict_size = 128 * 1024;
        limits
    });

    let result = archive.extract_member(0, &unrar_rs::ExtractOptions::default(), None);

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::DictionaryTooLarge {
            size: 262_144,
            max: 131_072
        })
    ));
}

#[test]
fn test_unknown_unpacked_size_uses_configured_output_ceiling() {
    let content = b"hello";
    let file_header = build_file_header_ex_with_file_flags(
        "unknown-size.txt",
        0,
        content.len() as u64,
        0,
        None,
        0,
        0x0008,
        &[],
    );
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_unpacked_size = 4;
        limits
    });

    let result = archive.extract_member(0, &unrar_rs::ExtractOptions::default(), None);

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::ResourceLimit { .. })
    ));
}

#[test]
fn test_streaming_unknown_unpacked_size_uses_configured_output_ceiling() {
    let content = b"hello";
    let file_header = build_file_header_ex_with_file_flags(
        "unknown-streaming.txt",
        0,
        content.len() as u64,
        0,
        None,
        0,
        0x0008,
        &[],
    );
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let temp_dir = tempfile::tempdir().unwrap();
    let archive_path = temp_dir.path().join("unknown-streaming.rar");
    std::fs::write(&archive_path, &archive_bytes).unwrap();

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_unpacked_size = 4;
        limits
    });
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![archive_path]);
    let mut output = Vec::new();

    let result = archive.extract_member_streaming(
        0,
        &unrar_rs::ExtractOptions::default(),
        &provider,
        &mut output,
    );

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::ResourceLimit { .. })
    ));
}

#[test]
fn test_streaming_chunked_unknown_unpacked_size_uses_configured_output_ceiling() {
    let content = b"hello";
    let file_header = build_file_header_ex_with_file_flags(
        "unknown-chunked.txt",
        0,
        content.len() as u64,
        0,
        None,
        0,
        0x0008,
        &[],
    );
    let archive_bytes = build_single_file_rar5_archive(file_header, content);
    let temp_dir = tempfile::tempdir().unwrap();
    let archive_path = temp_dir.path().join("unknown-chunked.rar");
    std::fs::write(&archive_path, &archive_bytes).unwrap();

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_unpacked_size = 4;
        limits
    });
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![archive_path]);

    let result = archive.extract_member_streaming_chunked(
        0,
        &unrar_rs::ExtractOptions::default(),
        &provider,
        |_| Ok(Box::new(std::io::sink())),
    );

    assert!(matches!(
        result,
        Err(unrar_rs::RarError::ResourceLimit { .. })
    ));
}

#[test]
fn test_member_not_found() {
    let content = b"test";
    let archive_bytes = build_stored_rar5_archive("test.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let result = archive.extract_by_name(
        "nonexistent.txt",
        &unrar_rs::ExtractOptions::default(),
        None,
    );
    assert!(result.is_err());
}

// =============================================================================
// Multi-volume tests
// =============================================================================

#[test]
fn test_multivolume_open_volumes() {
    let content = b"Hello, this is data that spans two volumes!";
    let (vol0, vol1, _full) = build_two_volume_stored_archive("movie.mkv", content, 20);

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let names = archive.member_names();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0], "movie.mkv");

    let result = archive
        .extract_by_name(
            "movie.mkv",
            &unrar_rs::ExtractOptions {
                verify: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_multivolume_extract_with_crc() {
    let content = b"CRC-verified multi-volume content spanning two volumes here";
    let (vol0, vol1, _full) = build_two_volume_stored_archive("data.bin", content, 30);

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let result = archive
        .extract_by_name(
            "data.bin",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_multivolume_split_after_pack_crc_is_verified() {
    let content = b"first split segment carries an UnRAR Pack-CRC32 value";
    let split_at = 28;
    let first_packed_crc = crc32fast::hash(&content[..split_at]);
    let final_crc = crc32fast::hash(content);
    let (vol0, vol1) = build_two_volume_stored_archive_with_split_crc(
        "packed.bin",
        content,
        split_at,
        Some(first_packed_crc),
        final_crc,
    );

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let result = archive
        .extract_by_name(
            "packed.bin",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar5_volume_facts_expose_redirection_target_raw_bytes() {
    let target_bytes = b"safe\xc0\xaftarget";
    let mut redirection_body = Vec::new();
    redirection_body.extend_from_slice(&encode_vint(1)); // Unix symlink.
    redirection_body.extend_from_slice(&encode_vint(0)); // flags.
    redirection_body.extend_from_slice(&encode_vint(target_bytes.len() as u64));
    redirection_body.extend_from_slice(target_bytes);
    let extra = build_extra_record(0x05, &redirection_body);
    let archive = build_stored_archive_with_extra("link", b"", &extra);

    let facts = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    let member = &facts.members[0];
    assert_eq!(member.host_os, Some(unrar_rs::RarVolumeHostOs::Unix));
    assert_eq!(member.attributes, Some(0o644));
    assert_eq!(member.redirection_type, Some(1));
    assert_eq!(member.redirection_target.as_deref(), Some("safe/target"));
    assert_eq!(
        member.redirection_target_raw.as_deref(),
        Some(&b"safe/target"[..])
    );
    assert!(!member.redirection_target_is_directory);
}

#[test]
fn test_rar5_volume_facts_expose_member_timestamps() {
    let mtime_secs = 1_700_000_000;
    let archive = build_stored_rar5_archive_with_metadata(
        "timed.bin",
        b"timed content",
        0o600,
        Some(mtime_secs),
        1,
    );

    let facts = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    let member = &facts.members[0];
    assert_eq!(member.attributes, Some(0o600));
    assert_eq!(member.mtime_ns, Some(mtime_secs as u64 * 1_000_000_000));
    assert_eq!(member.ctime_ns, None);
    assert_eq!(member.atime_ns, None);
}

#[test]
fn test_rar5_volume_facts_expose_split_after_pack_crc() {
    let content = b"facts should label split-after CRC as Pack-CRC32";
    let split_at = 24;
    let first_packed_crc = crc32fast::hash(&content[..split_at]);
    let final_crc = crc32fast::hash(content);
    let (vol0, vol1) = build_two_volume_stored_archive_with_split_crc(
        "facts.bin",
        content,
        split_at,
        Some(first_packed_crc),
        final_crc,
    );

    let facts0 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol0), None).unwrap();
    assert_eq!(facts0.members.len(), 1);
    assert_eq!(
        facts0.members[0].name_raw.as_deref(),
        Some(&b"facts.bin"[..])
    );
    assert!(facts0.members[0].split_after);
    assert_eq!(facts0.members[0].data_crc32, Some(first_packed_crc));
    assert_eq!(facts0.members[0].packed_crc32, Some(first_packed_crc));
    assert!(facts0.members[0].packed_blake2_hash.is_none());
    assert!(!facts0.members[0].packed_hash_uses_mac);

    let facts1 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol1), None).unwrap();
    assert_eq!(facts1.members.len(), 1);
    assert_eq!(
        facts1.members[0].name_raw.as_deref(),
        Some(&b"facts.bin"[..])
    );
    assert!(!facts1.members[0].split_after);
    assert_eq!(facts1.members[0].data_crc32, Some(final_crc));
    assert_eq!(facts1.members[0].packed_crc32, None);
}

#[test]
fn test_rar5_volume_facts_expose_split_comment_pack_crc() {
    let comment = b"RAR5 service facts should label split CMT CRC as Pack-CRC32";
    let split_at = 31;
    let first_packed_crc = crc32fast::hash(&comment[..split_at]);
    let full_crc = crc32fast::hash(comment);
    let (vol0, vol1) = build_two_volume_rar5_comment_archive(comment, split_at);

    let facts0 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol0), None).unwrap();
    assert!(facts0.members.is_empty());
    assert_eq!(facts0.services.len(), 1);
    assert_eq!(facts0.services[0].name, "CMT");
    assert_eq!(facts0.services[0].name_raw.as_deref(), Some(&b"CMT"[..]));
    assert!(facts0.services[0].split_after);
    assert_eq!(facts0.services[0].data_crc32, Some(first_packed_crc));
    assert_eq!(facts0.services[0].packed_crc32, Some(first_packed_crc));
    assert!(!facts0.services[0].packed_hash_uses_mac);

    let facts1 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol1), None).unwrap();
    assert_eq!(facts1.services.len(), 1);
    assert_eq!(facts1.services[0].name, "CMT");
    assert_eq!(facts1.services[0].name_raw.as_deref(), Some(&b"CMT"[..]));
    assert!(!facts1.services[0].split_after);
    assert_eq!(facts1.services[0].data_crc32, Some(full_crc));
    assert_eq!(facts1.services[0].packed_crc32, None);
}

#[test]
fn test_multivolume_split_after_pack_crc_mismatch_fails_before_completion() {
    let content = b"final CRC is correct but the first packed segment CRC is wrong";
    let split_at = 27;
    let wrong_first_packed_crc = crc32fast::hash(&content[..split_at]) ^ 0x55AA_00FF;
    let final_crc = crc32fast::hash(content);
    let (vol0, vol1) = build_two_volume_stored_archive_with_split_crc(
        "bad-packed.bin",
        content,
        split_at,
        Some(wrong_first_packed_crc),
        final_crc,
    );

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let err = archive
        .extract_by_name(
            "bad-packed.bin",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        unrar_rs::RarError::PackedDataCrcMismatch {
            member,
            volume: 0,
            expected,
            actual,
        } if member == "bad-packed.bin" && expected == wrong_first_packed_crc && actual != expected
    ));
}

#[test]
fn test_streaming_split_after_pack_crc_mismatch_fails() {
    let content = b"streaming catches the first split header Pack-CRC32 too";
    let split_at = 26;
    let wrong_first_packed_crc = crc32fast::hash(&content[..split_at]) ^ 0xCAFE_BABE;
    let final_crc = crc32fast::hash(content);
    let (vol0, vol1) = build_two_volume_stored_archive_with_split_crc(
        "stream-packed.bin",
        content,
        split_at,
        Some(wrong_first_packed_crc),
        final_crc,
    );
    let (_temp_dir, paths) = write_two_temp_volumes(&vol0, &vol1);
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    let mut out = Vec::new();

    let err = archive
        .extract_member_streaming(
            0,
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            &provider,
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        unrar_rs::RarError::PackedDataCrcMismatch {
            member,
            volume: 0,
            expected,
            actual,
        } if member == "stream-packed.bin" && expected == wrong_first_packed_crc && actual != expected
    ));
}

/// A two-volume stored member whose final header names only a BLAKE2sp digest
/// while the first header names a CRC, or nothing at all: volumes that disagree
/// on the hash type, which one archive never produces.
fn build_two_volume_stored_archive_with_final_blake2_only(
    filename: &str,
    content: &[u8],
    split_at: usize,
    first_packed_crc: Option<u32>,
    final_blake2: [u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let part1 = &content[..split_at];
    let part2 = &content[split_at..];

    let mut vol0 = Vec::new();
    vol0.extend_from_slice(&RAR5_SIG);
    vol0.extend_from_slice(&build_main_archive_header(0x0001, None));
    vol0.extend_from_slice(&build_file_header_ex(
        filename,
        0x0010, // SPLIT_AFTER
        part1.len() as u64,
        content.len() as u64,
        first_packed_crc,
        0,
    ));
    vol0.extend_from_slice(part1);
    vol0.extend_from_slice(&build_end_header(true));

    let mut hash_body = Vec::new();
    hash_body.extend_from_slice(&encode_vint(0)); // BLAKE2sp
    hash_body.extend_from_slice(&final_blake2);
    let extra = build_extra_record(0x02, &hash_body);

    let mut vol1 = Vec::new();
    vol1.extend_from_slice(&RAR5_SIG);
    vol1.extend_from_slice(&build_main_archive_header(0x0001 | 0x0002, Some(1)));
    vol1.extend_from_slice(&build_file_header_ex_with_extra(
        filename,
        0x0008, // SPLIT_BEFORE
        part2.len() as u64,
        content.len() as u64,
        None,
        0,
        &extra,
    ));
    vol1.extend_from_slice(part2);
    vol1.extend_from_slice(&build_end_header(false));

    (vol0, vol1)
}

fn stream_two_volumes(vol0: &[u8], vol1: &[u8], verify: bool) -> unrar_rs::RarResult<Vec<u8>> {
    let (_temp_dir, paths) = write_two_temp_volumes(vol0, vol1);
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0.to_vec())).unwrap();
    let mut out = Vec::new();
    archive.extract_member_streaming(
        0,
        &unrar_rs::ExtractOptions {
            verify,
            ..Default::default()
        },
        &provider,
        &mut out,
    )?;
    Ok(out)
}

/// The running hash is typed by the first header. A first header typed as CRC
/// and a final header typed as BLAKE2sp cannot be compared, and that is a
/// checksum failure even when the digest the final header names is the right
/// one, because nothing was ever hashed with it.
#[test]
fn test_streaming_continuation_fails_the_checksum_when_the_hash_type_changes() {
    let content = b"the final volume alone names a hash type the first never did";
    let split_at = 23;
    let (vol0, vol1) = build_two_volume_stored_archive_with_final_blake2_only(
        "late-hash.bin",
        content,
        split_at,
        Some(crc32fast::hash(&content[..split_at])),
        unrar_rs::crypto::blake2sp_hash(content),
    );

    let err = stream_two_volumes(&vol0, &vol1, true).unwrap_err();
    assert!(
        matches!(err, unrar_rs::RarError::Blake2Mismatch { ref member } if member == "late-hash.bin"),
        "unexpected error: {err:?}"
    );

    // Without verification the same chain copies through untouched.
    assert_eq!(stream_two_volumes(&vol0, &vol1, false).unwrap(), content);
}

/// A first header that names no hash at all types nothing, so a final header's
/// BLAKE2sp digest has nothing to disagree with: the member is accepted
/// unchecked, even when that digest is wrong.
#[test]
fn test_streaming_continuation_accepts_a_final_blake2_when_the_first_header_names_no_hash() {
    let content = b"the first header names no hash and the last names a digest";
    let (vol0, vol1) = build_two_volume_stored_archive_with_final_blake2_only(
        "untyped.bin",
        content,
        21,
        None,
        [0xAB; 32],
    );

    assert_eq!(stream_two_volumes(&vol0, &vol1, true).unwrap(), content);
}

#[test]
fn test_streaming_continuation_final_crc_is_verified_when_first_header_has_none() {
    let content = b"streaming continuation final crc should be authoritative";
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let wrong_final_crc = hasher.finalize() ^ 0xFFFF_FFFF;
    let (vol0, vol1) =
        build_two_volume_stored_archive_with_final_crc("stream.bin", content, 25, wrong_final_crc);
    let (_temp_dir, paths) = write_two_temp_volumes(&vol0, &vol1);
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    let mut out = Vec::new();

    let err = archive
        .extract_member_streaming(
            0,
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            &provider,
            &mut out,
        )
        .unwrap_err();

    assert!(matches!(
        err,
        unrar_rs::RarError::DataCrcMismatch {
            expected,
            actual,
            ..
        } if expected == wrong_final_crc && actual != wrong_final_crc
    ));
}

#[test]
fn test_streaming_chunked_continuation_final_crc_is_verified_when_first_header_has_none() {
    let content = b"chunked streaming continuation final crc should be authoritative";
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let wrong_final_crc = hasher.finalize() ^ 0xA5A5_A5A5;
    let (vol0, vol1) =
        build_two_volume_stored_archive_with_final_crc("chunk.bin", content, 30, wrong_final_crc);
    let (_temp_dir, paths) = write_two_temp_volumes(&vol0, &vol1);
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    let chunk_dir = tempfile::tempdir().unwrap();

    let err = archive
        .extract_member_streaming_chunked(
            0,
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            &provider,
            |volume_index| {
                let path = chunk_dir.path().join(format!("vol{volume_index}.chunk"));
                std::fs::File::create(path)
                    .map(|file| Box::new(file) as Box<dyn std::io::Write>)
                    .map_err(unrar_rs::RarError::Io)
            },
        )
        .unwrap_err();

    assert!(matches!(
        err,
        unrar_rs::RarError::DataCrcMismatch {
            expected,
            actual,
            ..
        } if expected == wrong_final_crc && actual != wrong_final_crc
    ));
}

#[test]
fn test_multivolume_incremental_add() {
    let content = b"Incremental volume addition test data here!";
    let (vol0, vol1, _full) = build_two_volume_stored_archive("file.dat", content, 25);

    // Open first volume only.
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();

    // Should not be extractable yet (missing volume 1).
    assert!(!archive.is_extractable("file.dat"));
    assert_eq!(archive.missing_volumes("file.dat"), vec![1]);

    // More volumes should be indicated.
    assert!(archive.more_volumes());

    // Add second volume.
    archive.add_volume(1, Box::new(Cursor::new(vol1))).unwrap();

    // Now should be extractable.
    assert!(archive.is_extractable("file.dat"));
    assert!(archive.missing_volumes("file.dat").is_empty());

    let result = archive
        .extract_by_name(
            "file.dat",
            &unrar_rs::ExtractOptions {
                verify: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_multivolume_is_extractable_missing() {
    let content = b"Test content for extractability check";
    let (vol0, _vol1, _full) = build_two_volume_stored_archive("split.bin", content, 15);

    let archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();

    // Only volume 0 present, file needs volume 1 too.
    assert!(!archive.is_extractable("split.bin"));

    // Non-existent member.
    assert!(!archive.is_extractable("nonexistent.dat"));
}

#[test]
fn test_multivolume_missing_volumes_query() {
    let content = b"Query missing volumes for this file";
    let (vol0, _vol1, _full) = build_two_volume_stored_archive("query.dat", content, 10);

    let archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();

    let missing = archive.missing_volumes("query.dat");
    assert_eq!(missing, vec![1]);

    // Non-existent member returns empty.
    let missing2 = archive.missing_volumes("nope.txt");
    assert!(missing2.is_empty());
}

#[test]
fn test_multivolume_volume_continuation_flags() {
    let content = b"Checking continuation flags in multi-volume archives";
    let (vol0, vol1, _) = build_two_volume_stored_archive("flags.dat", content, 25);

    // Parse volume 0 — it should indicate more volumes.
    let archive0 = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    assert!(archive0.more_volumes());

    // Parse volume 1 — it should NOT indicate more volumes.
    let archive1 = unrar_rs::RarArchive::open(Cursor::new(vol1)).unwrap();
    assert!(!archive1.more_volumes());
}

// =============================================================================
// Solid archive tests
// =============================================================================

#[test]
fn test_solid_archive_stored_files() {
    let file1_content = b"First file in solid archive";
    let file2_content = b"Second file in solid archive";

    let archive_bytes =
        build_solid_stored_archive("first.txt", file1_content, "second.txt", file2_content);

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    assert!(archive.is_solid());

    let names = archive.member_names();
    assert_eq!(names, vec!["first.txt", "second.txt"]);

    // Extract both in order.
    let result1 = archive
        .extract_by_name(
            "first.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result1, file1_content);

    let result2 = archive
        .extract_by_name(
            "second.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result2, file2_content);
}

struct LocalSolidWriter {
    bytes: Vec<u8>,
    written: Rc<Cell<u64>>,
    flushes: Rc<Cell<u64>>,
}

impl Write for LocalSolidWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        self.written.set(self.written.get() + bytes.len() as u64);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flushes.set(self.flushes.get() + 1);
        Ok(())
    }
}

fn local_solid_writer(written: Rc<Cell<u64>>, flushes: Rc<Cell<u64>>) -> LocalSolidWriter {
    LocalSolidWriter {
        bytes: Vec::new(),
        written,
        flushes,
    }
}

#[test]
fn solid_to_writer_accepts_borrowed_local_writer_and_preserves_cursor() {
    let first = b"First file in solid archive";
    let second = b"Second file in solid archive";
    let archive_bytes = build_solid_stored_archive("first.txt", first, "second.txt", second);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        ..Default::default()
    };

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes.clone())).unwrap();
    let first_written = Rc::new(Cell::new(0));
    let first_flushes = Rc::new(Cell::new(0));
    let mut first_writer = local_solid_writer(first_written.clone(), first_flushes.clone());
    let written = archive
        .extract_member_solid_to_writer(0, &options, &mut first_writer)
        .unwrap();
    assert_eq!(written, first.len() as u64);
    assert_eq!(first_writer.bytes, first);
    assert_eq!(first_written.get(), written);
    assert_eq!(first_flushes.get(), 1);

    let second_written = Rc::new(Cell::new(0));
    let second_flushes = Rc::new(Cell::new(0));
    let mut second_writer = local_solid_writer(second_written.clone(), second_flushes.clone());
    let written = archive
        .extract_member_solid_to_writer(1, &options, &mut second_writer)
        .unwrap();
    assert_eq!(written, second.len() as u64);
    assert_eq!(second_writer.bytes, second);
    assert_eq!(second_written.get(), written);
    assert_eq!(second_flushes.get(), 1);
    assert!(matches!(
        archive.extract_member_solid_to_writer(0, &options, &mut first_writer),
        Err(unrar_rs::RarError::SolidOrderViolation { .. })
    ));

    let mut skipped_archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    assert_eq!(
        skipped_archive.skip_member_solid(0, &options).unwrap(),
        first.len() as u64
    );
    let target_written = Rc::new(Cell::new(0));
    let target_flushes = Rc::new(Cell::new(0));
    let mut target_writer = local_solid_writer(target_written.clone(), target_flushes.clone());
    let written = skipped_archive
        .extract_member_solid_to_writer(1, &options, &mut target_writer)
        .unwrap();
    assert_eq!(written, second.len() as u64);
    assert_eq!(target_writer.bytes, second);
    assert_eq!(target_written.get(), written);
    assert_eq!(target_flushes.get(), 1);

    let mut non_solid = unrar_rs::RarArchive::open(Cursor::new(build_stored_rar5_archive(
        "plain.txt",
        b"plain",
    )))
    .unwrap();
    assert!(matches!(
        non_solid.extract_member_solid_to_writer(0, &options, &mut target_writer),
        Err(unrar_rs::RarError::CorruptArchive { detail })
            if detail.contains("is not in a solid archive")
    ));
    assert!(matches!(
        non_solid.skip_member_solid(0, &options),
        Err(unrar_rs::RarError::CorruptArchive { detail })
            if detail.contains("is not in a solid archive")
    ));
}

#[test]
fn test_solid_archive_metadata() {
    let archive_bytes = build_solid_stored_archive("a.txt", b"AAA", "b.txt", b"BBB");

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert!(meta.is_solid);
    assert_eq!(meta.members.len(), 2);
    assert_eq!(meta.members[0].name, "a.txt");
    assert_eq!(meta.members[1].name, "b.txt");
}

// =============================================================================
// RAR4 multi-volume tests
// =============================================================================

/// RAR4 signature bytes.
const RAR4_SIG: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

fn finalize_rar4_header_crc(mut header: Vec<u8>) -> Vec<u8> {
    let crc16 = (crc32fast::hash(&header[2..]) & 0xFFFF) as u16;
    header[0..2].copy_from_slice(&crc16.to_le_bytes());
    header
}

/// Build a RAR4 archive header.
/// `arch_flags`: 0x0001 = VOLUME, 0x0008 = SOLID, 0x0100 = FIRST_VOLUME, etc.
fn build_rar4_archive_header(arch_flags: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    let header_size: u16 = 7 + 6; // common 7 + reserved 6
    buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
    buf.push(0x73); // type: Archive
    buf.extend_from_slice(&arch_flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&[0u8; 6]); // reserved
    finalize_rar4_header_crc(buf)
}

fn build_rar4_minimal_metadata_header(header_type: u8) -> Vec<u8> {
    let mut buf = Vec::new();
    let header_size: u16 = 7;
    buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
    buf.push(header_type);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    finalize_rar4_header_crc(buf)
}

/// Build a RAR4 file header with configurable split flags.
/// Returns the header bytes (no data area included — caller appends data).
fn build_rar4_file_header(
    filename: &str,
    packed_size: u32,
    unpacked_size: u32,
    crc32: u32,
    file_flags_extra: u16,
) -> Vec<u8> {
    build_rar4_file_header_with_host(
        filename,
        packed_size,
        unpacked_size,
        crc32,
        file_flags_extra,
        3,
    )
}

fn build_rar4_file_header_with_host(
    filename: &str,
    packed_size: u32,
    unpacked_size: u32,
    crc32: u32,
    file_flags_extra: u16,
    host_os: u8,
) -> Vec<u8> {
    let name_bytes = filename.as_bytes();
    let header_size: u16 = 7 + 25 + name_bytes.len() as u16;
    // HAS_DATA (0x8000) + any extra flags (SPLIT_BEFORE, SPLIT_AFTER, etc.)
    let file_flags: u16 = 0x8000 | file_flags_extra;

    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
    buf.push(0x74); // type: File
    buf.extend_from_slice(&file_flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(host_os);
    buf.extend_from_slice(&crc32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // datetime
    buf.push(29); // version
    buf.push(0x30); // method: Store
    buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // attrs
    buf.extend_from_slice(name_bytes);
    finalize_rar4_header_crc(buf)
}

/// Build a RAR4 new-style service subheader (`HEAD3_SERVICE` / 0x7A).
/// It uses the same file-header body shape as regular RAR4 file headers.
fn build_rar4_service_header(
    service_name: &str,
    packed_size: u32,
    unpacked_size: u32,
    crc32: u32,
) -> Vec<u8> {
    build_rar4_service_header_ex(service_name, packed_size, unpacked_size, crc32, 0, 0)
}

fn build_rar4_service_header_ex(
    service_name: &str,
    packed_size: u32,
    unpacked_size: u32,
    crc32: u32,
    service_flags_extra: u16,
    sub_flags: u32,
) -> Vec<u8> {
    let name_bytes = service_name.as_bytes();
    let header_size: u16 = 7 + 25 + name_bytes.len() as u16;
    let flags: u16 = 0x8000 | 0x4000 | service_flags_extra; // HAS_DATA + SKIP_IF_UNKNOWN.

    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x7A); // type: NewSub / service
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(3); // Unix
    buf.extend_from_slice(&crc32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // datetime
    buf.push(29); // version
    buf.push(0x30); // method: Store
    buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(&sub_flags.to_le_bytes());
    buf.extend_from_slice(name_bytes);
    finalize_rar4_header_crc(buf)
}

/// Build a RAR4 end-of-archive header.
/// `more_volumes`: if true, sets flag 0x0001.
fn build_rar4_end_header(more_volumes: bool) -> Vec<u8> {
    let flags: u16 = if more_volumes { 0x0001 } else { 0x0000 };
    let header_size: u16 = 7;
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
    buf.push(0x7B); // type: EndArchive
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    finalize_rar4_header_crc(buf)
}

fn build_rar4_comment_service_archive(comment: &[u8], expected_crc: u32) -> Vec<u8> {
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0x0002)); // archive comment flag
    vol.extend_from_slice(&build_rar4_service_header(
        "CMT",
        comment.len() as u32,
        comment.len() as u32,
        expected_crc,
    ));
    vol.extend_from_slice(comment);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_unicode_comment_service_archive(comment: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    for unit in comment.encode_utf16() {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
    payload.extend_from_slice(&0u16.to_le_bytes());
    let crc = crc32fast::hash(&payload);

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0x0002));
    vol.extend_from_slice(&build_rar4_service_header_ex(
        "CMT",
        payload.len() as u32,
        payload.len() as u32,
        crc,
        0,
        0x0001, // SUBHEAD_FLAGS_CMT_UNICODE
    ));
    vol.extend_from_slice(&payload);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_uowner_service_header(owner: &str, group: &str) -> Vec<u8> {
    let name = b"UOW";
    let subdata = build_rar4_uowner_subdata(owner, group);

    let header_size: u16 = 7 + 25 + name.len() as u16 + subdata.len() as u16;
    let flags: u16 = 0x4000; // SKIP_IF_UNKNOWN.
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x7A); // type: NewSub / service
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // packed size
    buf.extend_from_slice(&0u32.to_le_bytes()); // unpacked size
    buf.push(3); // Unix
    buf.extend_from_slice(&0u32.to_le_bytes()); // CRC
    buf.extend_from_slice(&0u32.to_le_bytes()); // datetime
    buf.push(29); // version
    buf.push(0x30); // method: Store
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // sub flags
    buf.extend_from_slice(name);
    buf.extend_from_slice(&subdata);
    finalize_rar4_header_crc(buf)
}

fn build_rar4_uowner_subdata(owner: &str, group: &str) -> Vec<u8> {
    let mut subdata = Vec::new();
    subdata.extend_from_slice(owner.as_bytes());
    subdata.push(0);
    subdata.extend_from_slice(group.as_bytes());
    subdata
}

fn build_rar4_archive_with_uowner_service(
    filename: &str,
    content: &[u8],
    owner: &str,
    group: &str,
) -> Vec<u8> {
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_file_header(
        filename,
        content.len() as u32,
        content.len() as u32,
        crc32fast::hash(content),
        0,
    ));
    vol.extend_from_slice(content);
    vol.extend_from_slice(&build_rar4_uowner_service_header(owner, group));
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_archive_with_uowner_payload_service(
    filename: &str,
    content: &[u8],
    owner: &str,
    group: &str,
    crc_override: Option<u32>,
) -> Vec<u8> {
    let payload = build_rar4_uowner_subdata(owner, group);
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_file_header(
        filename,
        content.len() as u32,
        content.len() as u32,
        crc32fast::hash(content),
        0,
    ));
    vol.extend_from_slice(content);
    vol.extend_from_slice(&build_rar4_service_header(
        "UOW",
        payload.len() as u32,
        payload.len() as u32,
        crc_override.unwrap_or_else(|| crc32fast::hash(&payload)),
    ));
    vol.extend_from_slice(&payload);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_archive_with_old_uowner_service(
    filename: &str,
    content: &[u8],
    owner: &str,
    group: &str,
) -> Vec<u8> {
    let payload = build_rar4_uowner_subdata(owner, group);
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_file_header(
        filename,
        content.len() as u32,
        content.len() as u32,
        crc32fast::hash(content),
        0,
    ));
    vol.extend_from_slice(content);
    vol.extend_from_slice(&build_rar4_old_service_uowner_header(payload.len() as u32));
    vol.extend_from_slice(&payload);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_old_comment_header(comment: &[u8], crc16: u16) -> Vec<u8> {
    build_rar4_old_comment_header_ex(comment, comment.len() as u16, 29, 0x30, crc16)
}

fn build_rar4_old_service_uowner_header(packed_size: u32) -> Vec<u8> {
    let header_size = 7usize + 4 + 2 + 1;
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x77); // old service header
    buf.extend_from_slice(&0x8000u16.to_le_bytes()); // HAS_DATA
    buf.extend_from_slice(&(header_size as u16).to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&0x0101u16.to_le_bytes()); // Unix owner
    buf.push(0);
    finalize_rar4_header_crc(buf)
}

fn build_rar4_old_service_ntacl_header(
    packed_size: u32,
    unpacked_size: u32,
    unpack_version: u8,
    method: u8,
    crc32: u32,
) -> Vec<u8> {
    let header_size = 7usize + 4 + 2 + 1 + 4 + 1 + 1 + 4;
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x77); // old service header
    buf.extend_from_slice(&0x8000u16.to_le_bytes()); // HAS_DATA
    buf.extend_from_slice(&(header_size as u16).to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&0x0104u16.to_le_bytes()); // NT ACL
    buf.push(0);
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(unpack_version);
    buf.push(method);
    buf.extend_from_slice(&crc32.to_le_bytes());
    finalize_rar4_header_crc(buf)
}

fn build_rar4_old_service_stream_header(
    stream_name: &[u8],
    packed_size: u32,
    unpacked_size: u32,
    unpack_version: u8,
    method: u8,
    crc32: u32,
) -> Vec<u8> {
    let header_size = 7usize + 4 + 2 + 1 + 4 + 1 + 1 + 4 + 2 + stream_name.len();
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x77); // old service header
    buf.extend_from_slice(&0x8000u16.to_le_bytes()); // HAS_DATA
    buf.extend_from_slice(&(header_size as u16).to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&0x0105u16.to_le_bytes()); // NTFS stream
    buf.push(0);
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(unpack_version);
    buf.push(method);
    buf.extend_from_slice(&crc32.to_le_bytes());
    buf.extend_from_slice(&(stream_name.len() as u16).to_le_bytes());
    buf.extend_from_slice(stream_name);
    finalize_rar4_header_crc(buf)
}

fn build_rar4_old_comment_header_ex(
    packed_comment: &[u8],
    unpacked_size: u16,
    unpack_version: u8,
    method: u8,
    crc16: u16,
) -> Vec<u8> {
    let header_size = 13usize + packed_comment.len();
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.push(0x75); // old comment header
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(header_size as u16).to_le_bytes());
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(unpack_version);
    buf.push(method);
    buf.extend_from_slice(&crc16.to_le_bytes());
    buf.extend_from_slice(packed_comment);
    finalize_rar4_header_crc(buf)
}

fn build_rar4_old_comment_archive(comment: &[u8], crc16: u16) -> Vec<u8> {
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0x0002));
    vol.extend_from_slice(&build_rar4_old_comment_header(comment, crc16));
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_archive_with_old_services() -> Vec<u8> {
    let file = b"host file for old services";
    let acl_payload = b"acl-data";
    let stream_payload = b"stream-data";
    let stream_name = b":metadata";

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_file_header(
        "host.txt",
        file.len() as u32,
        file.len() as u32,
        crc32fast::hash(file),
        0,
    ));
    vol.extend_from_slice(file);
    vol.extend_from_slice(&build_rar4_old_service_ntacl_header(
        acl_payload.len() as u32,
        acl_payload.len() as u32,
        29,
        0x30,
        crc32fast::hash(acl_payload),
    ));
    vol.extend_from_slice(acl_payload);
    vol.extend_from_slice(&build_rar4_old_service_stream_header(
        stream_name,
        stream_payload.len() as u32,
        stream_payload.len() as u32,
        29,
        0x30,
        crc32fast::hash(stream_payload),
    ));
    vol.extend_from_slice(stream_payload);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn build_rar4_old_compressed_comment_archive(
    packed_comment: &[u8],
    unpacked_size: u16,
    unpack_version: u8,
    method: u8,
    crc16: u16,
) -> Vec<u8> {
    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0x0002));
    vol.extend_from_slice(&build_rar4_old_comment_header_ex(
        packed_comment,
        unpacked_size,
        unpack_version,
        method,
        crc16,
    ));
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

fn first_rar4_file_payload(data: &[u8]) -> (Vec<u8>, u16, u8, u8) {
    assert!(data.starts_with(&RAR4_SIG));
    let mut pos = RAR4_SIG.len();

    loop {
        assert!(pos + 7 <= data.len(), "RAR4 header extends past fixture");
        let header_type = data[pos + 2];
        let flags = u16::from_le_bytes([data[pos + 3], data[pos + 4]]);
        let header_size = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;
        assert!(header_size >= 7);
        assert!(pos + header_size <= data.len());

        let data_area_size = if flags & 0x8000 != 0 && pos + 11 <= data.len() {
            u32::from_le_bytes([data[pos + 7], data[pos + 8], data[pos + 9], data[pos + 10]])
                as usize
        } else {
            0
        };

        if header_type == 0x74 {
            let packed_size =
                u32::from_le_bytes([data[pos + 7], data[pos + 8], data[pos + 9], data[pos + 10]])
                    as usize;
            let unpacked_size = u32::from_le_bytes([
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
            ]);
            let unpack_version = data[pos + 24];
            let method = data[pos + 25];
            let data_offset = pos + header_size;
            assert_eq!(packed_size, data_area_size);
            assert!(unpacked_size <= u16::MAX as u32);
            assert!(data_offset + packed_size <= data.len());
            return (
                data[data_offset..data_offset + packed_size].to_vec(),
                unpacked_size as u16,
                unpack_version,
                method,
            );
        }

        pos += header_size + data_area_size;
    }
}

fn build_two_volume_rar4_comment_service_archive(
    comment: &[u8],
    split_at: usize,
) -> (Vec<u8>, Vec<u8>) {
    build_two_volume_rar4_comment_service_archive_ex(comment, split_at, None)
}

fn build_two_volume_rar4_comment_service_archive_ex(
    comment: &[u8],
    split_at: usize,
    first_packed_crc_override: Option<u32>,
) -> (Vec<u8>, Vec<u8>) {
    let part1 = &comment[..split_at];
    let part2 = &comment[split_at..];
    let full_crc = crc32fast::hash(comment);
    let first_packed_crc = first_packed_crc_override.unwrap_or_else(|| crc32fast::hash(part1));

    let mut vol0 = Vec::new();
    vol0.extend_from_slice(&RAR4_SIG);
    vol0.extend_from_slice(&build_rar4_archive_header(0x0001 | 0x0002 | 0x0100));
    vol0.extend_from_slice(&build_rar4_service_header_ex(
        "CMT",
        part1.len() as u32,
        comment.len() as u32,
        first_packed_crc,
        0x0002, // SPLIT_AFTER
        0,
    ));
    vol0.extend_from_slice(part1);
    vol0.extend_from_slice(&build_rar4_end_header(true));

    let mut vol1 = Vec::new();
    vol1.extend_from_slice(&RAR4_SIG);
    vol1.extend_from_slice(&build_rar4_archive_header(0x0001 | 0x0002));
    vol1.extend_from_slice(&build_rar4_service_header_ex(
        "CMT",
        part2.len() as u32,
        comment.len() as u32,
        full_crc,
        0x0001, // SPLIT_BEFORE
        0,
    ));
    vol1.extend_from_slice(part2);
    vol1.extend_from_slice(&build_rar4_end_header(false));

    (vol0, vol1)
}

/// Build a 2-volume RAR4 stored archive where a single file is split across volumes.
fn build_two_volume_rar4_stored_archive(
    filename: &str,
    content: &[u8],
    split_at: usize,
) -> (Vec<u8>, Vec<u8>) {
    let part1 = &content[..split_at];
    let part2 = &content[split_at..];

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let full_crc = hasher.finalize();
    let first_packed_crc = crc32fast::hash(part1);

    // --- Volume 0 ---
    let mut vol0 = Vec::new();
    vol0.extend_from_slice(&RAR4_SIG);
    // Archive header: VOLUME (0x0001) + FIRST_VOLUME (0x0100)
    vol0.extend_from_slice(&build_rar4_archive_header(0x0001 | 0x0100));
    // File header: SPLIT_AFTER (0x0002)
    vol0.extend_from_slice(&build_rar4_file_header(
        filename,
        part1.len() as u32,
        content.len() as u32,
        first_packed_crc,
        0x0002, // SPLIT_AFTER
    ));
    vol0.extend_from_slice(part1);
    vol0.extend_from_slice(&build_rar4_end_header(true));

    // --- Volume 1 ---
    let mut vol1 = Vec::new();
    vol1.extend_from_slice(&RAR4_SIG);
    // Archive header: VOLUME (0x0001), no FIRST_VOLUME
    vol1.extend_from_slice(&build_rar4_archive_header(0x0001));
    // File header: SPLIT_BEFORE (0x0001)
    vol1.extend_from_slice(&build_rar4_file_header(
        filename,
        part2.len() as u32,
        content.len() as u32,
        full_crc,
        0x0001, // SPLIT_BEFORE
    ));
    vol1.extend_from_slice(part2);
    vol1.extend_from_slice(&build_rar4_end_header(false));

    (vol0, vol1)
}

/// A member that is not split lists the CRC its one header states.
#[test]
fn an_unsplit_member_lists_its_crc_at_listing() {
    let content = b"one header states this member's crc";
    let archive =
        unrar_rs::RarArchive::open(Cursor::new(build_stored_rar5_archive("whole.txt", content)))
            .unwrap();
    assert_eq!(
        archive.member_info(0).unwrap().crc32,
        Some(crc32fast::hash(content))
    );
}

/// A split member lists no CRC while only its first part's header is known,
/// and the member's own CRC once the volume holding its final part is added.
#[test]
fn a_split_member_lists_its_crc_once_the_final_volume_is_added() {
    let content: Vec<u8> = (0..4096u32).map(|i| (i * 7 + 3) as u8).collect();
    let (vol0, vol1) = build_two_volume_rar4_stored_archive("split.bin", &content, 1500);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    assert_eq!(archive.member_info(0).unwrap().crc32, None);

    archive.add_volume(1, Box::new(Cursor::new(vol1))).unwrap();
    assert_eq!(
        archive.member_info(0).unwrap().crc32,
        Some(crc32fast::hash(&content))
    );
}

#[test]
fn test_rar4_multivolume_open_volumes() {
    let content = b"RAR4 multi-volume stored file content spanning two volumes!";
    let (vol0, vol1) = build_two_volume_rar4_stored_archive("movie.avi", content, 30);

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    assert_eq!(archive.format(), unrar_rs::ArchiveFormat::Rar4);

    let names = archive.member_names();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0], "movie.avi");

    let result = archive
        .extract_by_name(
            "movie.avi",
            &unrar_rs::ExtractOptions {
                verify: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_volume_facts_map_only_supported_host_os_families() {
    fn archive_with_host(host_os: u8) -> Vec<u8> {
        let content = b"host-os";
        let crc = crc32fast::hash(content);
        let mut vol = Vec::new();
        vol.extend_from_slice(&RAR4_SIG);
        vol.extend_from_slice(&build_rar4_archive_header(0));
        vol.extend_from_slice(&build_rar4_file_header_with_host(
            "host.txt",
            content.len() as u32,
            content.len() as u32,
            crc,
            0,
            host_os,
        ));
        vol.extend_from_slice(content);
        vol.extend_from_slice(&build_rar4_end_header(false));
        vol
    }

    let mac_facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_with_host(4)), None).unwrap();
    assert_eq!(
        mac_facts.members[0].host_os,
        Some(unrar_rs::RarVolumeHostOs::Darwin)
    );

    let msdos_facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_with_host(0)), None).unwrap();
    assert_eq!(msdos_facts.members[0].host_os, None);
}

#[test]
fn test_rar4_volume_facts_expose_split_after_pack_crc() {
    let content = b"RAR4 facts expose Pack-CRC32 on split-after headers";
    let split_at = 22;
    let first_packed_crc = crc32fast::hash(&content[..split_at]);
    let final_crc = crc32fast::hash(content);
    let (vol0, vol1) = build_two_volume_rar4_stored_archive("facts-rar4.bin", content, split_at);

    let facts0 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol0), None).unwrap();
    assert_eq!(facts0.members.len(), 1);
    assert_eq!(
        facts0.members[0].name_raw.as_deref(),
        Some(&b"facts-rar4.bin"[..])
    );
    assert_eq!(
        facts0.members[0].host_os,
        Some(unrar_rs::RarVolumeHostOs::Unix)
    );
    assert_eq!(facts0.members[0].attributes, Some(0));
    assert!(facts0.members[0].split_after);
    assert_eq!(facts0.members[0].data_crc32, Some(first_packed_crc));
    assert_eq!(facts0.members[0].packed_crc32, Some(first_packed_crc));
    assert!(facts0.members[0].packed_blake2_hash.is_none());

    let facts1 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol1), None).unwrap();
    assert_eq!(facts1.members.len(), 1);
    assert_eq!(
        facts1.members[0].name_raw.as_deref(),
        Some(&b"facts-rar4.bin"[..])
    );
    assert_eq!(
        facts1.members[0].host_os,
        Some(unrar_rs::RarVolumeHostOs::Unix)
    );
    assert_eq!(facts1.members[0].attributes, Some(0));
    assert!(!facts1.members[0].split_after);
    assert_eq!(facts1.members[0].data_crc32, Some(final_crc));
    assert_eq!(facts1.members[0].packed_crc32, None);
}

#[test]
fn test_rar4_volume_facts_expose_split_comment_pack_crc() {
    let comment = b"RAR4 CMT service facts should expose split-after Pack-CRC32";
    let split_at = 28;
    let first_packed_crc = crc32fast::hash(&comment[..split_at]);
    let full_crc = crc32fast::hash(comment);
    let (vol0, vol1) = build_two_volume_rar4_comment_service_archive(comment, split_at);

    let facts0 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol0), None).unwrap();
    assert!(facts0.members.is_empty());
    assert_eq!(facts0.services.len(), 1);
    assert_eq!(facts0.services[0].name, "CMT");
    assert_eq!(facts0.services[0].name_raw.as_deref(), Some(&b"CMT"[..]));
    assert!(facts0.services[0].split_after);
    assert_eq!(facts0.services[0].data_crc32, Some(first_packed_crc));
    assert_eq!(facts0.services[0].packed_crc32, Some(first_packed_crc));

    let facts1 = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol1), None).unwrap();
    assert_eq!(facts1.services.len(), 1);
    assert_eq!(facts1.services[0].name, "CMT");
    assert_eq!(facts1.services[0].name_raw.as_deref(), Some(&b"CMT"[..]));
    assert!(!facts1.services[0].split_after);
    assert_eq!(facts1.services[0].data_crc32, Some(full_crc));
    assert_eq!(facts1.services[0].packed_crc32, None);
}

#[test]
fn test_rar4_volume_facts_expose_old_acl_and_stream_services() {
    let facts = unrar_rs::RarArchive::parse_volume_facts(
        Cursor::new(build_rar4_archive_with_old_services()),
        None,
    )
    .unwrap();

    assert_eq!(facts.members.len(), 1);
    assert_eq!(facts.services.len(), 2);

    let acl = &facts.services[0];
    assert_eq!(acl.name, "ACL");
    assert_eq!(acl.name_raw, None);
    assert_eq!(acl.subtype, Some(0x0104));
    assert_eq!(acl.level, Some(0));
    assert_eq!(acl.unpacked_size, Some(8));
    assert_eq!(acl.data_size, 8);
    assert_eq!(acl.data_crc32, Some(crc32fast::hash(b"acl-data")));
    assert_eq!(acl.compression_method, 0);
    assert_eq!(acl.compression_version, 29);
    assert_eq!(acl.dict_size, 0x10000);
    assert!(acl.stream_name.is_none());

    let stream = &facts.services[1];
    assert_eq!(stream.name, "STM");
    assert_eq!(stream.name_raw, None);
    assert_eq!(stream.subtype, Some(0x0105));
    assert_eq!(stream.unpacked_size, Some(11));
    assert_eq!(stream.data_size, 11);
    assert_eq!(stream.data_crc32, Some(crc32fast::hash(b"stream-data")));
    assert_eq!(stream.stream_name.as_deref(), Some(":metadata"));
    assert_eq!(stream.stream_name_raw.as_deref(), Some(&b":metadata"[..]));
}

#[test]
fn test_rar4_multivolume_incremental_add() {
    let content = b"Incremental RAR4 volume addition test data here!";
    let (vol0, vol1) = build_two_volume_rar4_stored_archive("file.dat", content, 25);

    // Open first volume only.
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();
    assert_eq!(archive.format(), unrar_rs::ArchiveFormat::Rar4);

    // Should not be extractable yet.
    assert!(!archive.is_extractable("file.dat"));
    assert!(archive.more_volumes());

    // Add second volume.
    archive.add_volume(1, Box::new(Cursor::new(vol1))).unwrap();

    // Now extractable.
    assert!(archive.is_extractable("file.dat"));

    let result = archive
        .extract_by_name(
            "file.dat",
            &unrar_rs::ExtractOptions {
                verify: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_multivolume_crc_verification() {
    let content = b"CRC verified RAR4 multi-volume content here for testing";
    let (vol0, vol1) = build_two_volume_rar4_stored_archive("data.bin", content, 28);

    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let result = archive
        .extract_by_name(
            "data.bin",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_multivolume_missing_volumes_query() {
    let content = b"Query missing volumes for RAR4";
    let (vol0, _vol1) = build_two_volume_rar4_stored_archive("query.dat", content, 15);

    let archive = unrar_rs::RarArchive::open(Cursor::new(vol0)).unwrap();

    assert!(!archive.is_extractable("query.dat"));
    let missing = archive.missing_volumes("query.dat");
    assert_eq!(missing, vec![1]);
}

#[test]
fn test_rar4_single_volume_stored() {
    // Verify single-volume RAR4 still works (regression test).
    let content = b"Single volume RAR4 stored file";

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0)); // no volume flag

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let crc = hasher.finalize();

    vol.extend_from_slice(&build_rar4_file_header(
        "single.txt",
        content.len() as u32,
        content.len() as u32,
        crc,
        0, // no split flags
    ));
    vol.extend_from_slice(content);
    vol.extend_from_slice(&build_rar4_end_header(false));

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol)).unwrap();
    assert_eq!(archive.format(), unrar_rs::ArchiveFormat::Rar4);
    assert!(!archive.more_volumes());

    let result = archive
        .extract_by_name(
            "single.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_legacy_av_and_sign_headers_are_skipped() {
    let content = b"RAR4 stored file after legacy auth headers";

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    // HEAD3_AV and HEAD3_SIGN are legacy authenticity metadata. UnRAR skips
    // them even when they are not marked SKIP_IF_UNKNOWN, so Weaver must not
    // reject them as required unknown metadata.
    vol.extend_from_slice(&build_rar4_minimal_metadata_header(0x76));
    vol.extend_from_slice(&build_rar4_minimal_metadata_header(0x79));

    let crc = crc32fast::hash(content);
    vol.extend_from_slice(&build_rar4_file_header(
        "signed.txt",
        content.len() as u32,
        content.len() as u32,
        crc,
        0,
    ));
    vol.extend_from_slice(content);
    vol.extend_from_slice(&build_rar4_end_header(false));

    let facts = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(vol.clone()), None).unwrap();
    assert!(facts.has_authenticity_verification);

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol)).unwrap();
    assert!(archive.has_authenticity_verification());
    let result = archive
        .extract_by_name(
            "signed.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_uowner_service_attaches_owner_metadata_to_previous_member() {
    let archive_bytes =
        build_rar4_archive_with_uowner_service("owned.txt", b"owned content", "alice", "media");
    let facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes.clone()), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    let facts_owner = facts.members[0]
        .owner
        .as_ref()
        .expect("RAR4 volume facts should expose inline UOW owner metadata");
    assert_eq!(facts_owner.user_name.as_deref(), Some("alice"));
    assert_eq!(facts_owner.group_name.as_deref(), Some("media"));
    assert_eq!(facts_owner.user_name_raw.as_deref(), Some(&b"alice"[..]));
    assert_eq!(facts_owner.group_name_raw.as_deref(), Some(&b"media"[..]));
    assert_eq!(facts_owner.uid, None);
    assert_eq!(facts_owner.gid, None);

    let archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

    let info = archive.member_info(0).unwrap();
    let owner = info
        .owner
        .expect("RAR4 UOW service should set owner metadata");
    assert_eq!(owner.user_name.as_deref(), Some("alice"));
    assert_eq!(owner.group_name.as_deref(), Some("media"));
    assert_eq!(owner.uid, None);
    assert_eq!(owner.gid, None);
}

#[test]
fn test_rar4_uowner_payload_service_attaches_owner_metadata_to_previous_member() {
    let archive_bytes = build_rar4_archive_with_uowner_payload_service(
        "owned.txt",
        b"owned content",
        "alice",
        "media",
        None,
    );
    let facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes.clone()), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    let facts_owner = facts.members[0]
        .owner
        .as_ref()
        .expect("RAR4 volume facts should expose payload UOW owner metadata");
    assert_eq!(facts_owner.user_name.as_deref(), Some("alice"));
    assert_eq!(facts_owner.group_name.as_deref(), Some("media"));
    assert_eq!(facts_owner.user_name_raw.as_deref(), Some(&b"alice"[..]));
    assert_eq!(facts_owner.group_name_raw.as_deref(), Some(&b"media"[..]));
    assert_eq!(facts_owner.uid, None);
    assert_eq!(facts_owner.gid, None);

    let archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

    let info = archive.member_info(0).unwrap();
    let owner = info
        .owner
        .expect("RAR4 UOW payload service should set owner metadata");
    assert_eq!(owner.user_name.as_deref(), Some("alice"));
    assert_eq!(owner.group_name.as_deref(), Some("media"));
    assert_eq!(owner.uid, None);
    assert_eq!(owner.gid, None);
}

#[test]
fn test_rar4_old_uowner_service_attaches_owner_metadata_to_previous_member() {
    let archive_bytes =
        build_rar4_archive_with_old_uowner_service("owned.txt", b"owned content", "alice", "media");
    let facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes.clone()), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    let facts_owner = facts.members[0]
        .owner
        .as_ref()
        .expect("RAR4 volume facts should expose old UOWNER metadata");
    assert_eq!(facts_owner.user_name.as_deref(), Some("alice"));
    assert_eq!(facts_owner.group_name.as_deref(), Some("media"));
    assert_eq!(facts_owner.user_name_raw.as_deref(), Some(&b"alice"[..]));
    assert_eq!(facts_owner.group_name_raw.as_deref(), Some(&b"media"[..]));
    assert_eq!(facts_owner.uid, None);
    assert_eq!(facts_owner.gid, None);

    let archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

    let info = archive.member_info(0).unwrap();
    let owner = info
        .owner
        .expect("RAR4 old UOWNER service should set owner metadata");
    assert_eq!(owner.user_name.as_deref(), Some("alice"));
    assert_eq!(owner.group_name.as_deref(), Some("media"));
    assert_eq!(owner.uid, None);
    assert_eq!(owner.gid, None);
}

#[test]
fn test_rar4_uowner_payload_crc_error_is_optional_metadata() {
    let content = b"owned content";
    let archive_bytes = build_rar4_archive_with_uowner_payload_service(
        "owned.txt",
        content,
        "alice",
        "media",
        Some(0xdead_beef),
    );
    let facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes.clone()), None).unwrap();
    assert!(facts.members[0].owner.is_none());

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

    assert!(archive.member_info(0).unwrap().owner.is_none());
    let result = archive
        .extract_by_name("owned.txt", &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    assert_eq!(result, content);
}

#[test]
fn test_rar4_uowner_service_ignores_empty_owner_or_group() {
    for (owner, group) in [("", "media"), ("alice", "")] {
        let archive_bytes =
            build_rar4_archive_with_uowner_service("owned.txt", b"owned content", owner, group);
        let archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

        assert!(
            archive.member_info(0).unwrap().owner.is_none(),
            "RAR4 UOW with owner={owner:?} group={group:?} should not attach partial metadata"
        );
    }
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_restores_rar4_uowner_when_enabled() {
    use std::os::unix::fs::MetadataExt;

    let Some((user_name, group_name)) = current_unix_owner_names() else {
        eprintln!("skipping RAR4 UOW restore test: current uid/gid names are unavailable");
        return;
    };

    let uid = unsafe { libc::geteuid() } as u64;
    let gid = unsafe { libc::getegid() } as u64;
    let archive_bytes = build_rar4_archive_with_uowner_service(
        "owned.txt",
        b"owned content",
        &user_name,
        &group_name,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("owned.txt");

    let written = archive
        .extract_member_to_file(
            0,
            &unrar_rs::ExtractOptions {
                restore_owners: true,
                ..Default::default()
            },
            None,
            &out_path,
        )
        .unwrap();

    assert_eq!(written, b"owned content".len() as u64);
    let metadata = std::fs::metadata(&out_path).unwrap();
    assert_eq!(u64::from(metadata.uid()), uid);
    assert_eq!(u64::from(metadata.gid()), gid);
}

/// Build a RAR4 file header with encryption (ENCRYPTED + SALT flags).
/// The salt is appended after the filename in the header.
fn build_rar4_encrypted_file_header(
    filename: &str,
    packed_size: u32,
    unpacked_size: u32,
    crc32: u32,
    salt: &[u8; 8],
    file_flags_extra: u16,
) -> Vec<u8> {
    let name_bytes = filename.as_bytes();
    // Header includes salt (8 bytes) after the filename.
    let header_size: u16 = 7 + 25 + name_bytes.len() as u16 + 8;
    // HAS_DATA (0x8000) + ENCRYPTED (0x0004) + SALT (0x0400) + extra flags
    let file_flags: u16 = 0x8000 | 0x0004 | 0x0400 | file_flags_extra;

    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
    buf.push(0x74); // type: File
    buf.extend_from_slice(&file_flags.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&packed_size.to_le_bytes());
    buf.extend_from_slice(&unpacked_size.to_le_bytes());
    buf.push(3); // Unix
    buf.extend_from_slice(&crc32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // datetime
    buf.push(29); // version
    buf.push(0x30); // method: Store
    buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // attrs
    buf.extend_from_slice(name_bytes);
    buf.extend_from_slice(salt);
    finalize_rar4_header_crc(buf)
}

fn encrypt_rar4_stored_payload(content: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let padded_len = (content.len() + 15) & !15;
    let mut padded = vec![0u8; padded_len];
    padded[..content.len()].copy_from_slice(content);
    encrypt_aes128_cbc(key, iv, &padded)
}

fn build_rar4_encrypted_stored_archive(
    filename: &str,
    content: &[u8],
    salt: &[u8; 8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Vec<u8> {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let crc = hasher.finalize();
    let ciphertext = encrypt_rar4_stored_payload(content, key, iv);

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_encrypted_file_header(
        filename,
        ciphertext.len() as u32,
        content.len() as u32,
        crc,
        salt,
        0,
    ));
    vol.extend_from_slice(&ciphertext);
    vol.extend_from_slice(&build_rar4_end_header(false));
    vol
}

#[test]
fn test_rar4_encrypted_stored_file() {
    let password = "secret123";
    let salt: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let content = b"RAR4 encrypted stored content!!"; // 31 bytes
    let (key, iv) = unrar_rs::crypto::rar4_derive_key(password, Some(&salt));
    let vol = build_rar4_encrypted_stored_archive("secret.txt", content, &salt, &key, &iv);

    // Open and extract with password.
    let mut archive = unrar_rs::RarArchive::open_with_password(Cursor::new(vol), password).unwrap();

    assert_eq!(archive.format(), unrar_rs::ArchiveFormat::Rar4);

    let meta = archive.metadata();
    assert!(meta.members[0].is_encrypted);

    let result = archive
        .extract_by_name(
            "secret.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();

    // The decrypted data is padded to block boundary; unpacked_size truncates it.
    assert_eq!(result, content);
}

const RAR4_LONG_PASSWORD: &str = "abcdefghijklmnopqrstuvwxyzabcdef";
const RAR4_LONG_PASSWORD_SALT: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
const RAR4_LONG_PASSWORD_UNRAR_KEY: [u8; 16] = [
    0x64, 0x09, 0xb2, 0x06, 0xed, 0x97, 0x47, 0x88, 0xe3, 0xd4, 0x81, 0x9e, 0x4e, 0xdb, 0xa9, 0xb1,
];
const RAR4_LONG_PASSWORD_UNRAR_IV: [u8; 16] = [
    0x87, 0xbb, 0xc0, 0xbf, 0x98, 0xda, 0xa1, 0xaa, 0x13, 0xe0, 0x10, 0xcf, 0x14, 0xce, 0xd6, 0xce,
];
const RAR4_LONG_PASSWORD_CONTENT: &[u8] = b"RAR4 long-password fixture verified by local unrar";

fn build_rar4_long_password_unrar_fixture() -> Vec<u8> {
    build_rar4_encrypted_stored_archive(
        "long-password.txt",
        RAR4_LONG_PASSWORD_CONTENT,
        &RAR4_LONG_PASSWORD_SALT,
        &RAR4_LONG_PASSWORD_UNRAR_KEY,
        &RAR4_LONG_PASSWORD_UNRAR_IV,
    )
}

#[test]
fn test_rar4_long_password_unrar_vector_archive_extracts() {
    let vol = build_rar4_long_password_unrar_fixture();
    let mut archive =
        unrar_rs::RarArchive::open_with_password(Cursor::new(vol), RAR4_LONG_PASSWORD).unwrap();

    let result = archive
        .extract_by_name(
            "long-password.txt",
            &unrar_rs::ExtractOptions {
                verify: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();

    assert_eq!(result, RAR4_LONG_PASSWORD_CONTENT);
}

/// Builds an `unrar` invocation with a UTF-8 locale pinned on the child.
///
/// UnRAR renders member names through the process locale, and with `LANG`/
/// `LC_ALL` unset it falls back to the C locale and drops every non-ASCII name.
/// Pinning the locale on the spawned command keeps the oracle correct however
/// the test runner itself was invoked. macOS ships `en_US.UTF-8` on every
/// release but only gained `C.UTF-8` in macOS 15, while glibc has carried a
/// built-in `C.UTF-8` since 2.35 that needs no locale generation.
fn unrar_command(unrar_bin: &str) -> std::process::Command {
    let locale = if cfg!(target_os = "macos") {
        "en_US.UTF-8"
    } else {
        "C.UTF-8"
    };
    let mut command = std::process::Command::new(unrar_bin);
    command.env("LANG", locale).env("LC_ALL", locale);
    command
}

#[test]
fn test_rar4_long_password_fixture_is_accepted_by_local_unrar_when_configured() {
    let Ok(unrar_bin) = std::env::var("UNRAR_BIN") else {
        if std::env::var("RARPAR_REQUIRE_UNRAR_ORACLE").is_ok_and(|v| v == "1" || v == "true") {
            panic!("RARPAR_REQUIRE_UNRAR_ORACLE is set but UNRAR_BIN is missing");
        }
        eprintln!("skipping local unrar oracle check; set UNRAR_BIN to enable it");
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("long-password.rar");
    std::fs::write(&archive_path, build_rar4_long_password_unrar_fixture()).unwrap();

    let output = unrar_command(&unrar_bin)
        .arg("t")
        .arg("-idq")
        .arg(format!("-p{RAR4_LONG_PASSWORD}"))
        .arg(&archive_path)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "local unrar rejected long-password fixture\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The member key both sides of the oracle comparison are indexed by: the path
/// relative to the extraction root, always `/`-separated so a RAR header's
/// backslashes and the host separator agree.
fn member_key(root: &std::path::Path, path: &std::path::Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Every regular file below `root`, keyed by [`member_key`].
///
/// Deliberately not "the first file `read_dir` hands back": these fixtures hold
/// more than one member, `read_dir` order is unspecified, and picking one file
/// per side made "first" mean two different things on the two sides.
fn regular_files_under(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|err| panic!("failed to list {}: {err}", dir.display()));
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|err| panic!("failed to walk {}: {err}", dir.display()));
            let path = entry.path();
            let metadata = entry
                .metadata()
                .unwrap_or_else(|err| panic!("failed to stat {}: {err}", path.display()));
            if metadata.is_dir() {
                pending.push(path);
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let key = member_key(root, &path);
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
            assert!(
                files.insert(key.clone(), bytes).is_none(),
                "two extracted files under {} share the key {key}",
                root.display()
            );
        }
    }
    files
}

fn extract_old_rar_fixture_with_unrar(
    unrar_bin: &str,
    archive_path: &std::path::Path,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let output_dir = tempfile::tempdir().unwrap();
    let destination = format!(
        "{}{}",
        output_dir.path().display(),
        std::path::MAIN_SEPARATOR
    );
    let output = unrar_command(unrar_bin)
        .arg("x")
        .arg("-idq")
        .arg("-y")
        .arg("-p-")
        .arg(archive_path)
        .arg(destination)
        .output()
        .unwrap_or_else(|err| panic!("failed to run {unrar_bin}: {err}"));

    assert!(
        output.status.success(),
        "unrar failed to extract {}\nstdout:\n{}\nstderr:\n{}",
        archive_path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let extracted = regular_files_under(output_dir.path());
    assert!(
        !extracted.is_empty(),
        "unrar extracted {} without producing a regular file",
        archive_path.display()
    );
    extracted
}

fn extract_regular_members_with_weaver(
    archive_path: &std::path::Path,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let file = std::fs::File::open(archive_path)
        .unwrap_or_else(|err| panic!("failed to open {}: {err}", archive_path.display()));
    let mut archive = unrar_rs::RarArchive::open(file)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", archive_path.display()));
    let regular = archive
        .metadata()
        .members
        .iter()
        .enumerate()
        .filter(|(_, member)| !member.is_directory)
        .map(|(index, member)| (index, member.name.clone()))
        .collect::<Vec<_>>();
    assert!(
        !regular.is_empty(),
        "{} has no regular members",
        archive_path.display()
    );

    let mut members = std::collections::BTreeMap::new();
    for (index, name) in regular {
        let bytes = archive
            .extract_member(index, &unrar_rs::ExtractOptions::default(), None)
            .and_then(|member| member.into_bytes())
            .unwrap_or_else(|err| {
                panic!(
                    "failed to extract {name} from {} with Weaver: {err}",
                    archive_path.display()
                )
            });
        let key = name.replace('\\', "/");
        assert!(
            members.insert(key.clone(), bytes).is_none(),
            "{} has two members keyed {key}",
            archive_path.display()
        );
    }
    members
}

#[test]
fn test_old_rar_lz_fixtures_extract_expected_bytes() {
    let expected = original("boat_modern_english.wav");
    let cases = [
        ("rar15_lz.rar", "BOATMO~1.WAV"),
        ("rar20_lz.rar", "BoatModernEnglish.wav"),
        ("rar20_audio_text.rar", "BoatModernEnglish.wav"),
    ];

    for (fixture_name, member_name) in cases {
        let mut archive = open_single("rar4", fixture_name);
        assert_eq!(archive.metadata().format, unrar_rs::ArchiveFormat::Rar4);
        assert_eq!(archive.member_names()[0], member_name);
        assert_eq!(
            archive
                .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
                .and_then(|member| member.into_bytes())
                .unwrap(),
            expected,
            "old RAR LZ extraction mismatch for {fixture_name}"
        );
    }
}

#[test]
fn test_old_rar_oracle_fixtures_match_unrar_when_available() {
    let required = std::env::var("RARPAR_REQUIRE_UNRAR_ORACLE")
        .is_ok_and(|value| value == "1" || value == "true");
    let fixture_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar4");
    // Every member of every fixture is compared, keyed by name. `unrar x` with
    // no file mask writes all of them into the destination, so pairing them up
    // positionally against Weaver's member order is not a comparison at all --
    // it used to hold a 56 KiB WAV against a 107-byte licence file whenever the
    // filesystem's `read_dir` order disagreed with archive order.
    let fixtures: [(&str, [&str; 2]); 3] = [
        ("rar15_lz.rar", ["BOATMO~1.WAV", "LICENSE.TXT"]),
        ("rar20_lz.rar", ["BoatModernEnglish.wav", "LICENSE.txt"]),
        (
            "rar20_audio_text.rar",
            ["BoatModernEnglish.wav", "LICENSE.txt"],
        ),
    ];
    let expected = fixtures.map(|(name, _)| name);
    let missing = expected
        .iter()
        .copied()
        .filter(|name| !fixture_dir.join(name).exists())
        .collect::<Vec<_>>();

    if !missing.is_empty() {
        if required {
            panic!(
                "RARPAR_REQUIRE_UNRAR_ORACLE is set but old RAR oracle fixtures are missing from {}: {}",
                fixture_dir.display(),
                missing.join(", ")
            );
        }

        eprintln!(
            "skipping old RAR oracle comparison; missing {} in {}",
            missing.join(", "),
            fixture_dir.display()
        );
        return;
    }

    let Ok(unrar_bin) = std::env::var("UNRAR_BIN") else {
        if required {
            panic!(
                "RARPAR_REQUIRE_UNRAR_ORACLE is set and old RAR oracle fixtures are present, \
                 but UNRAR_BIN is missing"
            );
        }
        eprintln!(
            "skipping old RAR oracle comparison; set UNRAR_BIN to compare {} against local unrar",
            expected.join(", ")
        );
        return;
    };

    for (fixture, members) in fixtures {
        let archive_path = fixture_dir.join(fixture);
        let unrar_members = extract_old_rar_fixture_with_unrar(&unrar_bin, &archive_path);
        let weaver_members = extract_regular_members_with_weaver(&archive_path);

        // Pin both key sets. Comparing two maps proves nothing if the maps are
        // not the ones this test means to compare -- empty against empty is
        // equal, and so is a run that quietly dropped a member from both sides.
        assert_eq!(
            weaver_members
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            members,
            "unexpected Weaver member set for {fixture}"
        );
        assert_eq!(
            unrar_members.keys().map(String::as_str).collect::<Vec<_>>(),
            members,
            "unexpected unrar member set for {fixture}"
        );

        for name in members {
            let weaver_bytes = &weaver_members[name];
            let unrar_bytes = &unrar_members[name];
            // Compared by hand rather than with assert_eq! so a mismatch
            // reports sizes instead of dumping two 56 KiB byte vectors.
            assert!(
                weaver_bytes == unrar_bytes,
                "Weaver extraction diverged from local unrar for {fixture} member {name} \
                 (Weaver {} bytes, unrar {} bytes)",
                weaver_bytes.len(),
                unrar_bytes.len()
            );
        }
    }
}

#[test]
fn test_rar4_encrypted_no_password_fails() {
    let salt: [u8; 8] = [0xAA; 8];
    let content = b"needs a password";
    let (key, iv) = unrar_rs::crypto::rar4_derive_key("pass", Some(&salt));

    let padded_len = (content.len() + 15) & !15;
    let mut padded = vec![0u8; padded_len];
    padded[..content.len()].copy_from_slice(content);
    let ciphertext = encrypt_aes128_cbc(&key, &iv, &padded);

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let crc = hasher.finalize();

    let mut vol = Vec::new();
    vol.extend_from_slice(&RAR4_SIG);
    vol.extend_from_slice(&build_rar4_archive_header(0));
    vol.extend_from_slice(&build_rar4_encrypted_file_header(
        "locked.txt",
        ciphertext.len() as u32,
        content.len() as u32,
        crc,
        &salt,
        0,
    ));
    vol.extend_from_slice(&ciphertext);
    vol.extend_from_slice(&build_rar4_end_header(false));

    // Open without password — extraction should fail with EncryptedMember.
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(vol)).unwrap();
    let result = archive.extract_by_name("locked.txt", &unrar_rs::ExtractOptions::default(), None);
    assert!(result.is_err());
}

// =============================================================================
// Extra record propagation tests
// =============================================================================

/// Build a stored archive with a single file that has extra area records.
fn build_stored_archive_with_extra(filename: &str, content: &[u8], extra_area: &[u8]) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&RAR5_SIG);

    // Main archive header
    archive.extend_from_slice(&build_main_archive_header(0, None));
    append_stored_member_with_extra(&mut archive, filename, content, extra_area);

    // End of archive
    archive.extend_from_slice(&build_end_header(false));
    archive
}

fn build_rar5_comment_archive(comment_payload: &[u8], expected_crc: Option<u32>) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&RAR5_SIG);
    archive.extend_from_slice(&build_main_archive_header(0, None));

    let data_crc = expected_crc.or_else(|| {
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(comment_payload);
        Some(hasher.finalize())
    });
    archive.extend_from_slice(&build_service_header_with_data(
        "CMT",
        comment_payload.len() as u64,
        comment_payload.len() as u64,
        data_crc,
        0,
        &[],
    ));
    archive.extend_from_slice(comment_payload);
    archive.extend_from_slice(&build_end_header(false));
    archive
}

fn build_two_volume_rar5_comment_archive(comment: &[u8], split_at: usize) -> (Vec<u8>, Vec<u8>) {
    build_two_volume_rar5_comment_archive_ex(comment, split_at, None)
}

fn build_two_volume_rar5_comment_archive_ex(
    comment: &[u8],
    split_at: usize,
    first_packed_crc_override: Option<u32>,
) -> (Vec<u8>, Vec<u8>) {
    let part1 = &comment[..split_at];
    let part2 = &comment[split_at..];
    let first_packed_crc = first_packed_crc_override.unwrap_or_else(|| crc32fast::hash(part1));
    let full_crc = crc32fast::hash(comment);

    let mut vol0 = Vec::new();
    vol0.extend_from_slice(&RAR5_SIG);
    vol0.extend_from_slice(&build_main_archive_header(0x0001, None));
    vol0.extend_from_slice(&build_service_header_with_data_ex(
        "CMT",
        0x0010, // SPLIT_AFTER
        part1.len() as u64,
        comment.len() as u64,
        Some(first_packed_crc),
        0,
        &[],
    ));
    vol0.extend_from_slice(part1);
    vol0.extend_from_slice(&build_end_header(true));

    let mut vol1 = Vec::new();
    vol1.extend_from_slice(&RAR5_SIG);
    vol1.extend_from_slice(&build_main_archive_header(0x0001 | 0x0002, Some(1)));
    vol1.extend_from_slice(&build_service_header_with_data_ex(
        "CMT",
        0x0008, // SPLIT_BEFORE
        part2.len() as u64,
        comment.len() as u64,
        Some(full_crc),
        0,
        &[],
    ));
    vol1.extend_from_slice(part2);
    vol1.extend_from_slice(&build_end_header(false));

    (vol0, vol1)
}

fn append_stored_member_with_extra(
    archive: &mut Vec<u8>,
    filename: &str,
    content: &[u8],
    extra_area: &[u8],
) {
    // Compute CRC
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(content);
    let data_crc = hasher.finalize();

    // File header with extra area
    archive.extend_from_slice(&build_file_header_ex_with_extra(
        filename,
        0, // no split flags
        content.len() as u64,
        content.len() as u64,
        Some(data_crc),
        0, // store
        extra_area,
    ));
    archive.extend_from_slice(content);
}

fn build_two_stored_members_with_extra(
    first_name: &str,
    first_content: &[u8],
    first_extra: &[u8],
    second_name: &str,
    second_content: &[u8],
    second_extra: &[u8],
) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&RAR5_SIG);
    archive.extend_from_slice(&build_main_archive_header(0, None));
    append_stored_member_with_extra(&mut archive, first_name, first_content, first_extra);
    append_stored_member_with_extra(&mut archive, second_name, second_content, second_extra);
    // End of archive
    archive.extend_from_slice(&build_end_header(false));
    archive
}

#[test]
fn test_rar5_comment_service_is_read() {
    let archive_bytes = build_rar5_comment_archive("hello from CMT".as_bytes(), None);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("hello from CMT")
    );
}

#[test]
fn test_rar5_split_comment_service_is_read() {
    let comment = b"RAR5 split CMT service comment across two volumes";
    let (vol0, vol1) = build_two_volume_rar5_comment_archive(comment, 19);
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    assert!(archive.member_names().is_empty());
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("RAR5 split CMT service comment across two volumes")
    );
}

#[test]
fn test_rar5_split_comment_pack_crc_mismatch_fails() {
    let comment = b"RAR5 split CMT service should verify first packed CRC";
    let split_at = 22;
    let wrong_first_packed_crc = crc32fast::hash(&comment[..split_at]) ^ 0xA5A5_5A5A;
    let (vol0, vol1) =
        build_two_volume_rar5_comment_archive_ex(comment, split_at, Some(wrong_first_packed_crc));
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let err = archive.comment().unwrap_err();
    assert!(matches!(
        err,
        unrar_rs::RarError::PackedDataCrcMismatch {
            member,
            volume: 0,
            expected,
            actual,
        } if member == "CMT" && expected == wrong_first_packed_crc && actual != expected
    ));
}

#[test]
fn test_rar5_comment_defaults_to_none() {
    let archive_bytes = build_stored_rar5_archive("plain.txt", b"plain");
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    assert!(archive.comment().unwrap().is_none());
}

#[test]
fn test_rar5_comment_crc_mismatch_is_rejected() {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(b"right");
    let archive_bytes = build_rar5_comment_archive(b"wr0ng", Some(hasher.finalize()));
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let err = archive.comment().unwrap_err();
    assert!(matches!(err, unrar_rs::RarError::DataCrcMismatch { .. }));
}

#[test]
fn test_file_encryption_propagated_to_member_info() {
    // Extra record type 0x01 = FILE_ENCRYPTION
    let extra = build_extra_record(0x01, &[0; 10]);
    let archive_bytes = build_stored_archive_with_extra("secret.txt", b"encrypted", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    assert!(
        meta.members[0].is_encrypted,
        "is_encrypted should be true when FILE_ENCRYPTION extra record is present"
    );
}

#[test]
fn test_blake2_hash_propagated_to_member_info() {
    // Extra record type 0x02 = FILE_HASH
    // Body: hash_type(vint=0 for BLAKE2sp) + 32-byte hash
    let mut hash_body = Vec::new();
    hash_body.extend_from_slice(&encode_vint(0)); // BLAKE2sp
    let expected_hash = [0xAB; 32];
    hash_body.extend_from_slice(&expected_hash);
    let extra = build_extra_record(0x02, &hash_body);

    let archive_bytes = build_stored_archive_with_extra("hashed.bin", b"data", &extra);

    let facts =
        unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes.clone()), None).unwrap();
    assert_eq!(facts.members.len(), 1);
    assert_eq!(facts.members[0].data_blake2_hash, Some(expected_hash));

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    match &meta.members[0].hash {
        Some(unrar_rs::FileHash::Blake2sp(hash)) => {
            assert_eq!(hash, &expected_hash, "BLAKE2sp hash should match");
        }
        other => panic!("expected Some(Blake2sp(...)), got {other:?}"),
    }
}

#[test]
fn test_file_version_propagated_to_volume_facts() {
    // Extra record type 0x04 = FILE_VERSION.
    // Body: flags/reserved vint followed by the version vint.
    let mut version_body = Vec::new();
    version_body.extend_from_slice(&encode_vint(0));
    version_body.extend_from_slice(&encode_vint(7));
    let extra = build_extra_record(0x04, &version_body);

    let archive_bytes = build_stored_archive_with_extra("versioned.bin", b"data", &extra);
    let facts = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes), None).unwrap();

    assert_eq!(facts.members.len(), 1);
    assert_eq!(facts.members[0].version, Some(7));
}

#[test]
fn test_unix_owner_propagated_to_volume_facts() {
    // Extra record type 0x06 = UNIX_OWNER.
    // Flags: user name, group name, numeric uid, numeric gid.
    let mut owner_body = Vec::new();
    owner_body.extend_from_slice(&encode_vint(0x0f));
    owner_body.extend_from_slice(&encode_vint(5));
    owner_body.extend_from_slice(b"alice");
    owner_body.extend_from_slice(&encode_vint(10));
    owner_body.extend_from_slice(b"media\0skip");
    owner_body.extend_from_slice(&encode_vint(1001));
    owner_body.extend_from_slice(&encode_vint(1002));
    let extra = build_extra_record(0x06, &owner_body);

    let archive_bytes = build_stored_archive_with_extra("owned.bin", b"data", &extra);
    let facts = unrar_rs::RarArchive::parse_volume_facts(Cursor::new(archive_bytes), None).unwrap();

    assert_eq!(facts.members.len(), 1);
    let owner = facts.members[0].owner.as_ref().unwrap();
    assert_eq!(owner.user_name.as_deref(), Some("alice"));
    assert_eq!(owner.group_name.as_deref(), Some("media"));
    assert_eq!(owner.user_name_raw.as_deref(), Some(&b"alice"[..]));
    assert_eq!(owner.group_name_raw.as_deref(), Some(&b"media"[..]));
    assert_eq!(owner.uid, Some(1001));
    assert_eq!(owner.gid, Some(1002));
}

#[test]
fn test_file_version_propagated_to_member_info() {
    let mut version_body = Vec::new();
    version_body.extend_from_slice(&encode_vint(0)); // flags
    version_body.extend_from_slice(&encode_vint(7)); // file version
    let extra = build_extra_record(0x04, &version_body);

    let archive_bytes = build_stored_archive_with_extra("versioned.txt", b"data", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    let member = &meta.members[0];
    assert_eq!(member.version, Some(7));
    assert_eq!(member.name, "versioned.txt;7");
}

#[test]
fn test_high_precision_file_times_propagated_to_member_info() {
    let mtime = 1_700_000_100u32;
    let ctime = 1_700_000_200u32;
    let atime = 1_700_000_300u32;
    let mut time_body = Vec::new();
    time_body.extend_from_slice(&encode_vint(0x01 | 0x02 | 0x04 | 0x08)); // Unix mtime/ctime/atime.
    time_body.extend_from_slice(&mtime.to_le_bytes());
    time_body.extend_from_slice(&ctime.to_le_bytes());
    time_body.extend_from_slice(&atime.to_le_bytes());
    let extra = build_extra_record(0x03, &time_body);

    let archive_bytes = build_stored_archive_with_extra("times.txt", b"data", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    let member = &meta.members[0];
    assert_eq!(
        member
            .mtime
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        u64::from(mtime)
    );
    assert_eq!(
        member
            .ctime
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        u64::from(ctime)
    );
    assert_eq!(
        member
            .atime
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        u64::from(atime)
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_restores_rar5_numeric_owner_when_enabled() {
    use std::os::unix::fs::MetadataExt;

    let uid = unsafe { libc::geteuid() } as u64;
    let gid = unsafe { libc::getegid() } as u64;
    let mut owner_body = Vec::new();
    owner_body.extend_from_slice(&encode_vint(0x04 | 0x08)); // numeric uid + gid
    owner_body.extend_from_slice(&encode_vint(uid));
    owner_body.extend_from_slice(&encode_vint(gid));
    let extra = build_extra_record(0x06, &owner_body);
    let archive_bytes = build_stored_archive_with_extra("owned.txt", b"owned bytes", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("owned.txt");

    let written = archive
        .extract_member_to_file(
            0,
            &unrar_rs::ExtractOptions {
                restore_owners: true,
                ..Default::default()
            },
            None,
            &out_path,
        )
        .unwrap();

    assert_eq!(written, b"owned bytes".len() as u64);
    let metadata = std::fs::metadata(&out_path).unwrap();
    assert_eq!(u64::from(metadata.uid()), uid);
    assert_eq!(u64::from(metadata.gid()), gid);
}

#[test]
fn test_symlink_propagated_to_member_info() {
    // Extra record type 0x05 = REDIRECTION
    // Body: redir_type(vint) + flags(vint) + name_length(vint) + name
    let target = "usr/bin/target";
    let mut redir_body = Vec::new();
    redir_body.extend_from_slice(&encode_vint(1)); // UnixSymlink
    redir_body.extend_from_slice(&encode_vint(0)); // flags
    redir_body.extend_from_slice(&encode_vint(target.len() as u64));
    redir_body.extend_from_slice(target.as_bytes());
    let extra = build_extra_record(0x05, &redir_body);

    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    let member = &meta.members[0];
    assert!(
        member.is_symlink,
        "is_symlink should be true for UnixSymlink redirection"
    );
    assert!(
        !member.is_hardlink,
        "is_hardlink should be false for UnixSymlink"
    );
    assert!(!member.is_file_copy);
    assert_eq!(
        member.link_target.as_deref(),
        Some(target),
        "link_target should contain the symlink target path"
    );
}

#[test]
fn test_hardlink_propagated_to_member_info() {
    let target = "original.txt";
    let mut redir_body = Vec::new();
    redir_body.extend_from_slice(&encode_vint(4)); // Hardlink
    redir_body.extend_from_slice(&encode_vint(0)); // flags
    redir_body.extend_from_slice(&encode_vint(target.len() as u64));
    redir_body.extend_from_slice(target.as_bytes());
    let extra = build_extra_record(0x05, &redir_body);

    let archive_bytes = build_stored_archive_with_extra("hardlink", b"", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    let member = &meta.members[0];
    assert!(
        !member.is_symlink,
        "is_symlink should be false for Hardlink"
    );
    assert!(
        member.is_hardlink,
        "is_hardlink should be true for Hardlink redirection"
    );
    assert!(!member.is_file_copy);
    assert_eq!(member.link_target.as_deref(), Some(target));
}

#[test]
fn test_filecopy_propagated_to_member_info() {
    let target = "original.txt";
    let extra = redirection_extra(5, target);
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    assert_eq!(meta.members.len(), 1);
    let member = &meta.members[0];
    assert!(!member.is_symlink);
    assert!(!member.is_hardlink);
    assert!(member.is_file_copy);
    assert_eq!(member.link_target.as_deref(), Some(target));
}

fn redirection_extra(redir_type: u64, target: &str) -> Vec<u8> {
    let mut redir_body = Vec::new();
    redir_body.extend_from_slice(&encode_vint(redir_type));
    redir_body.extend_from_slice(&encode_vint(0)); // flags
    redir_body.extend_from_slice(&encode_vint(target.len() as u64));
    redir_body.extend_from_slice(target.as_bytes());
    build_extra_record(0x05, &redir_body)
}

fn assert_unsupported_link_without_file_target(err: unrar_rs::RarError, member: &str) {
    match err {
        unrar_rs::RarError::UnsupportedLinkType {
            member: actual,
            link_type,
        } => {
            assert_eq!(actual, member);
            assert!(
                link_type.contains("requires extract_member_to_file"),
                "unexpected link type detail: {link_type}"
            );
        }
        other => panic!("expected UnsupportedLinkType, got {other:?}"),
    }
}

#[test]
fn test_extract_member_rejects_rar5_link_without_file_target() {
    let extra = redirection_extra(1, "target.txt");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();

    let err = archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap_err();

    assert_unsupported_link_without_file_target(err, "link");
}

#[test]
fn test_entry_copy_to_rejects_rar5_link_without_file_target() {
    // The probe found attached copy_to reading a symlink member's absent data
    // and failing with an unexpected EOF; refuse it like every other writer
    // route.
    let extra = redirection_extra(1, "target.txt");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let mut out = Vec::new();

    let err = archive.by_index(0).unwrap().copy_to(&mut out).unwrap_err();

    assert!(out.is_empty());
    assert_unsupported_link_without_file_target(err, "link");
}

#[test]
fn test_extract_member_streaming_rejects_rar5_link_without_file_target() {
    let extra = redirection_extra(4, "target.txt");
    let archive_bytes = build_stored_archive_with_extra("hardlink", b"", &extra);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![std::path::PathBuf::from(
        "/not-needed-before-link-guard.rar",
    )]);
    let mut out = Vec::new();

    let err = archive
        .extract_member_streaming(0, &unrar_rs::ExtractOptions::default(), &provider, &mut out)
        .unwrap_err();

    assert!(out.is_empty());
    assert_unsupported_link_without_file_target(err, "hardlink");
}

#[test]
fn test_extract_member_streaming_chunked_rejects_rar5_link_without_file_target() {
    let extra = redirection_extra(5, "target.txt");
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![std::path::PathBuf::from(
        "/not-needed-before-link-guard.rar",
    )]);
    let mut factory_called = false;

    let err = archive
        .extract_member_streaming_chunked(
            0,
            &unrar_rs::ExtractOptions::default(),
            &provider,
            |_| {
                factory_called = true;
                Ok(Box::new(Vec::<u8>::new()) as Box<dyn std::io::Write>)
            },
        )
        .unwrap_err();

    assert!(!factory_called);
    assert_unsupported_link_without_file_target(err, "copy.txt");
}

#[test]
fn test_extract_member_to_file_restores_rar5_mtime() {
    let expected_mtime = 1_700_000_123;
    let archive_bytes = build_stored_rar5_archive_with_metadata(
        "timed.txt",
        b"timed bytes",
        0o644,
        Some(expected_mtime),
        1,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("timed.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"timed bytes".len() as u64);
    let metadata = std::fs::metadata(&out_path).unwrap();
    let actual_mtime = filetime::FileTime::from_last_modification_time(&metadata).unix_seconds();
    assert_eq!(actual_mtime, i64::from(expected_mtime));
}

#[test]
fn test_extract_member_to_file_creates_missing_parent_dirs_for_regular_file() {
    let archive_bytes = build_stored_archive_with_extra("dir/file.txt", b"nested bytes", &[]);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("dir").join("file.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"nested bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"nested bytes");
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_converts_symlink_parent_to_directory_like_unrar() {
    let archive_bytes =
        build_stored_archive_with_extra("dir/link/poc.txt", b"protected bytes", &[]);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("dir");
    let link_parent = dir.join("link");
    let outside = temp_dir.path().join("outside");
    let out_path = link_parent.join("poc.txt");

    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink("../outside", &link_parent).unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"protected bytes".len() as u64);
    assert!(std::fs::symlink_metadata(&link_parent).unwrap().is_dir());
    assert_eq!(std::fs::read(&out_path).unwrap(), b"protected bytes");
    assert!(!outside.join("poc.txt").exists());
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_replaces_existing_output_symlink_like_unrar() {
    let archive_bytes = build_stored_archive_with_extra("victim.txt", b"archive bytes", &[]);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let outside_target = temp_dir.path().join("outside.txt");
    let out_path = temp_dir.path().join("victim.txt");

    std::fs::write(&outside_target, b"outside sentinel").unwrap();
    std::os::unix::fs::symlink(&outside_target, &out_path).unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"archive bytes".len() as u64);
    assert!(
        !std::fs::symlink_metadata(&out_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&out_path).unwrap(), b"archive bytes");
    assert_eq!(std::fs::read(&outside_target).unwrap(), b"outside sentinel");
}

#[test]
fn test_extract_member_to_file_restores_rar5_atime_without_overwriting_mtime() {
    let expected_atime = 1_600_000_123u32;
    let mut time_body = Vec::new();
    time_body.extend_from_slice(&encode_vint(0x01 | 0x08)); // Unix atime only.
    time_body.extend_from_slice(&expected_atime.to_le_bytes());
    let extra = build_extra_record(0x03, &time_body);
    let archive_bytes = build_stored_archive_with_extra("atime.txt", b"timed bytes", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("atime.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"timed bytes".len() as u64);
    let metadata = std::fs::metadata(&out_path).unwrap();
    let actual_atime = filetime::FileTime::from_last_access_time(&metadata).unix_seconds();
    let actual_mtime = filetime::FileTime::from_last_modification_time(&metadata).unix_seconds();
    assert_eq!(actual_atime, i64::from(expected_atime));
    assert_ne!(
        actual_mtime,
        i64::from(expected_atime),
        "an atime-only extra record must not be applied as mtime"
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_restores_rar5_unix_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let archive_bytes =
        build_stored_rar5_archive_with_metadata("mode.txt", b"mode bytes", 0o600, None, 1);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("mode.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"mode bytes".len() as u64);
    assert_eq!(
        std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_leaves_rar5_windows_readonly_at_creation_mode() {
    use std::os::unix::fs::PermissionsExt;

    let archive_bytes =
        build_stored_rar5_archive_with_metadata("readonly.txt", b"readonly bytes", 0x01, None, 0);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("readonly.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"readonly bytes".len() as u64);
    // A Windows-origin member gets no chmod on Unix: it keeps the mode a
    // plain `File::create` gives, read-only attribute or not.
    let reference = temp_dir.path().join("reference.txt");
    std::fs::File::create(&reference).unwrap();
    let mode_of =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode_of(&out_path), mode_of(&reference));
}

#[test]
fn test_extract_member_to_file_creates_rar5_directory_with_metadata() {
    let expected_mtime = 1_700_000_321;
    let archive_bytes = build_directory_rar5_archive("dir", 0o750, Some(expected_mtime));
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("dir");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    let metadata = std::fs::metadata(&out_path).unwrap();
    assert!(metadata.is_dir());
    let actual_mtime = filetime::FileTime::from_last_modification_time(&metadata).unix_seconds();
    assert_eq!(actual_mtime, i64::from(expected_mtime));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(metadata.permissions().mode() & 0o777, 0o750);
    }
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_creates_rar5_symlink() {
    let extra = redirection_extra(1, "target.txt");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert!(
        std::fs::symlink_metadata(&out_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("target.txt")
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_creates_missing_parent_dirs_for_rar5_symlink() {
    let extra = redirection_extra(1, "../target.txt");
    let archive_bytes = build_stored_archive_with_extra("dir/link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("dir").join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("../target.txt")
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_restores_rar5_symlink_times_like_unrar() {
    let expected_mtime = 1_650_000_111u32;
    let expected_atime = 1_650_000_222u32;
    let mut time_body = Vec::new();
    time_body.extend_from_slice(&encode_vint(0x01 | 0x02 | 0x08)); // Unix mtime/atime.
    time_body.extend_from_slice(&expected_mtime.to_le_bytes());
    time_body.extend_from_slice(&expected_atime.to_le_bytes());

    let mut extra = build_extra_record(0x03, &time_body);
    extra.extend_from_slice(&redirection_extra(1, "target.txt"));
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    let metadata = std::fs::symlink_metadata(&out_path).unwrap();
    assert!(metadata.file_type().is_symlink());
    let actual_mtime = filetime::FileTime::from_last_modification_time(&metadata).unix_seconds();
    let actual_atime = filetime::FileTime::from_last_access_time(&metadata).unix_seconds();
    assert_eq!(actual_mtime, i64::from(expected_mtime));
    assert_eq!(actual_atime, i64::from(expected_atime));
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_preserves_rar5_unix_symlink_backslashes() {
    let extra = redirection_extra(1, "dir\\target.txt");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("dir\\target.txt")
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_normalizes_rar5_windows_symlink_target() {
    let extra = redirection_extra(2, "dir\\target.txt");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("dir/target.txt")
    );
}

#[test]
fn test_extract_member_to_file_rejects_unsafe_rar5_link_target() {
    let extra = redirection_extra(1, "/etc/passwd");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let err = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap_err();

    assert!(matches!(err, unrar_rs::RarError::UnsafeLinkTarget { .. }));
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_creates_unrar_style_windows_device_rar5_symlink() {
    let extra = redirection_extra(2, "\\??\\C:\\Windows\\system32");
    let archive_bytes = build_stored_archive_with_extra("link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("link");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("C:/Windows/system32")
    );
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_converts_symlink_parent_before_link_safety_like_unrar() {
    let extra = redirection_extra(1, "../target.txt");
    let archive_bytes = build_stored_archive_with_extra("linkdir/link", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let real_parent = temp_dir.path().join("real-linkdir");
    let symlink_parent = temp_dir.path().join("linkdir");
    let out_path = symlink_parent.join("link");
    std::fs::create_dir(&real_parent).unwrap();
    std::os::unix::fs::symlink(&real_parent, &symlink_parent).unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert!(std::fs::symlink_metadata(&symlink_parent).unwrap().is_dir());
    assert!(
        std::fs::symlink_metadata(&out_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&out_path).unwrap(),
        std::path::Path::new("../target.txt")
    );
    assert!(!real_parent.join("link").exists());
}

#[test]
fn test_header_metadata_limit_covers_the_open_and_added_volumes() {
    let archive_bytes = build_stored_archive_with_extra("member.txt", b"bytes", &[]);
    let limits = |max_header_metadata| {
        let mut limits = unrar_rs::Limits::default();
        limits.max_header_metadata = max_header_metadata;
        limits
    };
    let refused = |result: Result<(), unrar_rs::RarError>| {
        matches!(
            result,
            Err(unrar_rs::RarError::ResourceLimit {
                kind: unrar_rs::LimitKind::HeaderMetadata,
                ..
            })
        )
    };
    let open = |max| {
        unrar_rs::RarArchive::open_with_limits(
            Cursor::new(archive_bytes.clone()),
            None,
            limits(max),
        )
    };

    assert!(refused(open(16).map(drop)));
    let mut archive = open(1 << 20).unwrap();
    assert_eq!(archive.len(), 1);

    // The first volume used some of the total, so nothing is left here.
    archive.set_limits(limits(16));
    assert!(refused(
        archive.add_volume(1, Box::new(Cursor::new(archive_bytes.clone())))
    ));
    // Reading a volume again replaces its charge instead of adding to it.
    archive.set_limits(limits(4096));
    for _ in 0..100 {
        archive
            .refresh_volume(0, Box::new(Cursor::new(archive_bytes.clone())))
            .unwrap();
    }
}

#[test]
fn test_extract_member_to_file_creates_rar5_hardlink() {
    let extra = redirection_extra(4, "original.txt");
    let archive_bytes = build_stored_archive_with_extra("hardlink", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("hardlink");
    std::fs::write(&original, b"linked bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"linked bytes");
}

#[test]
fn test_extract_member_to_file_resolves_nested_rar5_hardlink_target_from_root() {
    let extra = redirection_extra(4, "original.txt");
    let archive_bytes = build_stored_archive_with_extra("dir/hardlink", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("dir").join("hardlink");
    std::fs::write(&original, b"linked bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"linked bytes");
}

#[test]
#[cfg(unix)]
fn test_extract_member_to_file_applies_rar5_hardlink_attributes() {
    use std::os::unix::fs::PermissionsExt;

    let extra = redirection_extra(4, "original.txt");
    let mut archive_bytes = Vec::new();
    archive_bytes.extend_from_slice(&RAR5_SIG);
    archive_bytes.extend_from_slice(&build_main_archive_header(0, None));
    append_stored_member_with_extra(&mut archive_bytes, "original.txt", b"linked bytes", &[]);
    archive_bytes.extend_from_slice(&build_file_header_ex_with_file_flags_and_attributes(
        "hardlink", 0, 0, 0, None, 0, 0, 0o600, &extra,
    ));
    archive_bytes.extend_from_slice(&build_end_header(false));

    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("hardlink");
    archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &original)
        .unwrap();
    let mut original_permissions = std::fs::metadata(&original).unwrap().permissions();
    original_permissions.set_mode(0o644);
    std::fs::set_permissions(&original, original_permissions).unwrap();

    let written = archive
        .extract_member_to_file(1, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"linked bytes");
    assert_eq!(
        std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&original).unwrap().permissions().mode() & 0o777,
        0o600,
        "hardlink attribute restore should affect the shared inode"
    );
}

#[test]
fn test_extract_member_to_file_normalizes_rar5_hardlink_target() {
    let extra = redirection_extra(4, "dir\\original.txt");
    let archive_bytes = build_stored_archive_with_extra("hardlink", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    let original = dir.join("original.txt");
    let out_path = temp_dir.path().join("hardlink");
    std::fs::write(&original, b"linked bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, 0);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"linked bytes");
}

#[test]
fn test_extract_member_to_file_copies_existing_rar5_filecopy_source() {
    let extra = redirection_extra(5, "original.txt");
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("copy.txt");
    std::fs::write(&original, b"copied bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"copied bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"copied bytes");
}

#[test]
fn test_extract_member_to_file_resolves_nested_rar5_filecopy_target_from_root() {
    let extra = redirection_extra(5, "original.txt");
    let archive_bytes = build_stored_archive_with_extra("dir/copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("dir").join("copy.txt");
    std::fs::write(&original, b"copied bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"copied bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"copied bytes");
}

#[test]
fn test_extract_member_to_file_applies_rar5_filecopy_metadata() {
    let expected_mtime = 1_675_000_123u32;
    let mut time_body = Vec::new();
    time_body.extend_from_slice(&encode_vint(0x01 | 0x02)); // Unix mtime.
    time_body.extend_from_slice(&expected_mtime.to_le_bytes());

    let mut extra = build_extra_record(0x03, &time_body);
    extra.extend_from_slice(&redirection_extra(5, "original.txt"));
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("copy.txt");
    std::fs::write(&original, b"copied bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"copied bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"copied bytes");
    let actual_mtime =
        filetime::FileTime::from_last_modification_time(&std::fs::metadata(&out_path).unwrap())
            .unix_seconds();
    assert_eq!(actual_mtime, i64::from(expected_mtime));
}

#[test]
fn test_extract_member_to_file_normalizes_existing_rar5_filecopy_source() {
    let extra = redirection_extra(5, "dir\\original.txt");
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    let original = dir.join("original.txt");
    let out_path = temp_dir.path().join("copy.txt");
    std::fs::write(&original, b"copied bytes").unwrap();

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"copied bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"copied bytes");
}

#[test]
fn test_extract_member_to_file_extracts_archive_filecopy_source() {
    let extra = redirection_extra(5, "original.txt");
    let archive_bytes = build_two_stored_members_with_extra(
        "original.txt",
        b"archive source",
        &[],
        "copy.txt",
        b"",
        &extra,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    let written = archive
        .extract_member_to_file(1, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"archive source".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"archive source");
}

#[test]
fn test_extract_member_to_file_rejects_later_rar5_filecopy_source_like_unrar() {
    let extra = redirection_extra(5, "original.txt");
    let archive_bytes = build_two_stored_members_with_extra(
        "copy.txt",
        b"",
        &extra,
        "original.txt",
        b"future archive source",
        &[],
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    // RefList only helps after the referenced source has been encountered in
    // stream order. A future source is not available yet.
    let err = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap_err();

    assert!(
        matches!(err, unrar_rs::RarError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(matches!(
        err.file_copy_source(),
        Some(unrar_rs::FileCopySourceError::AppearsLater { target, member })
            if target == "original.txt" && member == "copy.txt"
    ));
    assert_eq!(
        err.to_string(),
        "I/O error: RAR file-copy source member original.txt appears after copy.txt and is not \
         available yet"
    );
    assert!(!out_path.exists());
}

#[test]
fn test_extract_member_to_file_copies_archive_hardlink_source_like_unrar() {
    let hardlink_extra = redirection_extra(4, "original.txt");
    let filecopy_extra = redirection_extra(5, "source-link");
    let archive_bytes = build_two_stored_members_with_extra(
        "source-link",
        b"",
        &hardlink_extra,
        "copy.txt",
        b"",
        &filecopy_extra,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let original = temp_dir.path().join("original.txt");
    let out_path = temp_dir.path().join("copy.txt");
    std::fs::write(&original, b"hardlink source bytes").unwrap();

    let written = archive
        .extract_member_to_file(1, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"hardlink source bytes".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"hardlink source bytes");
}

#[test]
fn test_extract_member_to_file_normalizes_archive_rar5_filecopy_source() {
    let extra = redirection_extra(5, "dir\\original.txt");
    let archive_bytes = build_two_stored_members_with_extra(
        "dir/original.txt",
        b"archive source",
        &[],
        "copy.txt",
        b"",
        &extra,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    let written = archive
        .extract_member_to_file(1, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"archive source".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"archive source");
}

#[test]
fn test_extract_member_to_file_sanitizes_absolute_rar5_filecopy_target_like_unrar() {
    let extra = redirection_extra(5, "/etc/passwd");
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let normalized_source = temp_dir.path().join("etc/passwd");
    std::fs::create_dir_all(normalized_source.parent().unwrap()).unwrap();
    std::fs::write(&normalized_source, b"safe normalized source").unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    let written = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap();

    assert_eq!(written, b"safe normalized source".len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), b"safe normalized source");
}

#[test]
fn test_extract_member_to_file_rejects_missing_rar5_filecopy_source() {
    let extra = redirection_extra(5, "missing.txt");
    let archive_bytes = build_stored_archive_with_extra("copy.txt", b"", &extra);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    let err = archive
        .extract_member_to_file(0, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap_err();

    assert!(
        matches!(err, unrar_rs::RarError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(matches!(
        err.file_copy_source(),
        Some(unrar_rs::FileCopySourceError::NotFound { target }) if target == "missing.txt"
    ));
    assert_eq!(
        err.to_string(),
        "I/O error: RAR file-copy source member missing.txt was not found"
    );
}

#[test]
fn test_extract_member_to_file_rejects_rar5_filecopy_cycle() {
    let first_extra = redirection_extra(5, "copy.txt");
    let second_extra = redirection_extra(5, "source.txt");
    let archive_bytes = build_two_stored_members_with_extra(
        "source.txt",
        b"",
        &first_extra,
        "copy.txt",
        b"",
        &second_extra,
    );
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("copy.txt");

    let err = archive
        .extract_member_to_file(1, &unrar_rs::ExtractOptions::default(), None, &out_path)
        .unwrap_err();

    assert!(matches!(
        err,
        unrar_rs::RarError::UnsupportedLinkType { .. }
    ));
}

#[test]
fn test_no_extra_records_defaults() {
    // A normal file without extra records should have default values.
    let content = b"plain file";
    let archive_bytes = build_stored_rar5_archive("plain.txt", content);

    let cursor = Cursor::new(archive_bytes);
    let archive = unrar_rs::RarArchive::open(cursor).unwrap();

    let meta = archive.metadata();
    let member = &meta.members[0];
    assert!(!member.is_encrypted, "is_encrypted should default to false");
    assert!(member.hash.is_none(), "hash should default to None");
    assert!(!member.is_symlink, "is_symlink should default to false");
    assert!(!member.is_hardlink, "is_hardlink should default to false");
    assert!(member.ctime.is_none(), "ctime should default to None");
    assert!(member.atime.is_none(), "atime should default to None");
    assert!(member.version.is_none(), "version should default to None");
    assert!(
        member.link_target.is_none(),
        "link_target should default to None"
    );
}

// =============================================================================
// Real archive fixture tests (generated by rar 6.24 and 7.20)
//
// Encrypted tests are gated behind `slow-tests` because RAR uses kdf_count=15
// (1 billion PBKDF2 iterations, ~90s per key derivation in release mode).
//
//     cargo test -p unrar-rs --release --features slow-tests
//
// Unencrypted tests run normally.
// =============================================================================

const TEST_PASSWORD: &str = "testpass123";

fn fixture(dir: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(dir)
        .join(name)
}

fn original(name: &str) -> Vec<u8> {
    std::fs::read(fixture("originals", name)).unwrap()
}

fn open_single(dir: &str, filename: &str) -> unrar_rs::RarArchive {
    let data = std::fs::read(fixture(dir, filename)).unwrap();
    unrar_rs::RarArchive::open(Cursor::new(data)).unwrap()
}

fn open_single_with_password(dir: &str, filename: &str, password: &str) -> unrar_rs::RarArchive {
    let data = std::fs::read(fixture(dir, filename)).unwrap();
    unrar_rs::RarArchive::open_with_password(Cursor::new(data), password).unwrap()
}

fn open_single_file_with_password(
    dir: &str,
    filename: &str,
    password: &str,
) -> unrar_rs::RarArchive {
    let file = std::fs::File::open(fixture(dir, filename)).unwrap();
    unrar_rs::RarArchive::open_with_password(file, password).unwrap()
}

fn open_multi(dir: &str, filenames: &[&str]) -> unrar_rs::RarArchive {
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> = filenames
        .iter()
        .map(|f| {
            let data = std::fs::read(fixture(dir, f)).unwrap();
            Box::new(Cursor::new(data)) as Box<dyn unrar_rs::ReadSeek>
        })
        .collect();
    unrar_rs::RarArchive::open_volumes(readers).unwrap()
}

fn open_multi_paths(paths: &[std::path::PathBuf]) -> unrar_rs::RarArchive {
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> = paths
        .iter()
        .map(|path| {
            let data = std::fs::read(path).unwrap();
            Box::new(Cursor::new(data)) as Box<dyn unrar_rs::ReadSeek>
        })
        .collect();
    unrar_rs::RarArchive::open_volumes(readers).unwrap()
}

fn streaming_prefix_len_with_available_volumes(
    dir: &str,
    filenames: &[&str],
    available_volumes: usize,
    password: Option<&str>,
) -> usize {
    let mut archive = open_multi(dir, filenames);
    if let Some(password) = password {
        archive.set_password(password);
    }

    let paths: Vec<_> = filenames.iter().map(|name| fixture(dir, name)).collect();
    let provider =
        unrar_rs::StaticVolumeProvider::from_ordered(paths[..available_volumes].to_vec());
    let options = unrar_rs::ExtractOptions {
        verify: false,
        password: password.map(str::to_owned),
        restore_owners: false,
    };
    let mut out = Vec::new();
    let result = archive.extract_member_streaming(0, &options, &provider, &mut out);

    if available_volumes == filenames.len() {
        result.unwrap();
    } else {
        assert!(result.is_err());
    }

    out.len()
}

// -- RAR5 unencrypted (fast) --------------------------------------------------

#[test]
fn test_rar5_fixture_store_batch() {
    let mut archive = open_single("rar5", "rar5_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("small.txt"));
}

#[test]
fn test_rar5_fixture_store_streaming() {
    let mut archive = open_single("rar5", "rar5_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let provider =
        unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture("rar5", "rar5_store.rar")]);
    let mut out = Vec::new();
    archive
        .extract_member_streaming(0, &opts, &provider, &mut out)
        .unwrap();
    assert_eq!(out, original("small.txt"));
}

#[test]
fn test_rar5_fixture_lz_batch() {
    let mut archive = open_single("rar5", "rar5_lz.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("compressible.txt"));
}

#[test]
fn test_rar5_fixture_lz_streaming() {
    let mut archive = open_single("rar5", "rar5_lz.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let provider =
        unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture("rar5", "rar5_lz.rar")]);
    let mut out = Vec::new();
    archive
        .extract_member_streaming(0, &opts, &provider, &mut out)
        .unwrap();
    assert_eq!(out, original("compressible.txt"));
}

#[test]
fn test_rar5_fixture_multivolume_store_batch() {
    let vols: Vec<&str> = (1..=5)
        .map(|i| match i {
            1 => "rar5_mv_store.part1.rar",
            2 => "rar5_mv_store.part2.rar",
            3 => "rar5_mv_store.part3.rar",
            4 => "rar5_mv_store.part4.rar",
            5 => "rar5_mv_store.part5.rar",
            _ => unreachable!(),
        })
        .collect();
    let mut archive = open_multi("rar5", &vols);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("binary.bin"));
}

#[test]
fn test_rar5_fixture_multivolume_store_streaming() {
    let vol_names = [
        "rar5_mv_store.part1.rar",
        "rar5_mv_store.part2.rar",
        "rar5_mv_store.part3.rar",
        "rar5_mv_store.part4.rar",
        "rar5_mv_store.part5.rar",
    ];
    let mut archive = open_multi("rar5", &vol_names);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let paths: Vec<_> = vol_names.iter().map(|n| fixture("rar5", n)).collect();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut out = Vec::new();
    archive
        .extract_member_streaming(0, &opts, &provider, &mut out)
        .unwrap();
    assert_eq!(out, original("binary.bin"));
}

// -- RAR4 unencrypted (fast) --------------------------------------------------

#[test]
fn test_rar4_fixture_store_batch() {
    let mut archive = open_single("rar4", "rar4_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("small.txt"));
}

#[test]
fn test_rar4_fixture_lz_batch() {
    let mut archive = open_single("rar4", "rar4_lz.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("compressible.txt"));
}

#[test]
fn test_rar4_fixture_multivolume_store_batch() {
    let vols: Vec<&str> = (1..=5)
        .map(|i| match i {
            1 => "rar4_mv_store.part1.rar",
            2 => "rar4_mv_store.part2.rar",
            3 => "rar4_mv_store.part3.rar",
            4 => "rar4_mv_store.part4.rar",
            5 => "rar4_mv_store.part5.rar",
            _ => unreachable!(),
        })
        .collect();
    let mut archive = open_multi("rar4", &vols);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("binary.bin"));
}

// -- Video multi-volume tests (MKV, ~1.1MB across 5 volumes) ------------------

#[test]
fn test_rar5_fixture_multivolume_video_batch() {
    let vols: Vec<&str> = (1..=5)
        .map(|i| match i {
            1 => "rar5_mv_video.part1.rar",
            2 => "rar5_mv_video.part2.rar",
            3 => "rar5_mv_video.part3.rar",
            4 => "rar5_mv_video.part4.rar",
            5 => "rar5_mv_video.part5.rar",
            _ => unreachable!(),
        })
        .collect();
    let mut archive = open_multi("rar5", &vols);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("test_clip.mkv"));
}

#[test]
fn test_rar5_fixture_multivolume_video_streaming() {
    let vol_names = [
        "rar5_mv_video.part1.rar",
        "rar5_mv_video.part2.rar",
        "rar5_mv_video.part3.rar",
        "rar5_mv_video.part4.rar",
        "rar5_mv_video.part5.rar",
    ];
    let mut archive = open_multi("rar5", &vol_names);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let paths: Vec<_> = vol_names.iter().map(|n| fixture("rar5", n)).collect();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut out = Vec::new();
    archive
        .extract_member_streaming(0, &opts, &provider, &mut out)
        .unwrap();
    assert_eq!(out, original("test_clip.mkv"));
}

#[test]
fn test_rar5_fixture_multivolume_video_chunked_matches_prefix_deltas() {
    let vol_names = [
        "rar5_mv_video.part1.rar",
        "rar5_mv_video.part2.rar",
        "rar5_mv_video.part3.rar",
        "rar5_mv_video.part4.rar",
        "rar5_mv_video.part5.rar",
    ];
    let mut archive = open_multi("rar5", &vol_names);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let paths: Vec<_> = vol_names.iter().map(|name| fixture("rar5", name)).collect();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths.clone());

    let chunk_dir = tempfile::tempdir().unwrap();
    let mut chunk_paths = std::collections::BTreeMap::new();
    let chunk_records = archive
        .extract_member_streaming_chunked(0, &options, &provider, |volume_index| {
            let path = chunk_dir.path().join(format!("vol{volume_index:03}.chunk"));
            chunk_paths.insert(volume_index, path.clone());
            std::fs::File::create(path)
                .map(|file| Box::new(file) as Box<dyn std::io::Write>)
                .map_err(unrar_rs::RarError::Io)
        })
        .unwrap();

    let mut actual_sizes = vec![0u64; vol_names.len()];
    for (volume_index, bytes_written) in chunk_records {
        actual_sizes[volume_index] = bytes_written;
        let data = std::fs::read(chunk_paths.get(&volume_index).unwrap()).unwrap();
        assert_eq!(data.len() as u64, bytes_written);
    }

    let mut prefix_lengths = Vec::with_capacity(vol_names.len());
    for available_volumes in 1..=vol_names.len() {
        prefix_lengths.push(streaming_prefix_len_with_available_volumes(
            "rar5",
            &vol_names,
            available_volumes,
            None,
        ));
    }

    let mut expected_sizes = Vec::with_capacity(vol_names.len());
    let mut previous_prefix = 0usize;
    for prefix_len in prefix_lengths {
        expected_sizes.push((prefix_len - previous_prefix) as u64);
        previous_prefix = prefix_len;
    }

    assert_eq!(actual_sizes, expected_sizes);
}

/// The volume numbering the streaming paths speak, held against the batch path
/// for a member that does not start in the set's first volume.
///
/// `extract_member_streaming` and `extract_member_streaming_chunked` address
/// volumes in the **set's own numbering** — the same one `member_segments`,
/// `add_volume`, `attach_volume_reader` and `VolumeProvider::get_volume` use.
/// So a plain [`StaticVolumeProvider`] over the whole set, with no re-keying at
/// the call site, must produce exactly what the batch path produces.
///
/// Every other multi-volume fixture in this file holds a single member starting
/// in volume 0, where a member-relative numbering and the set's own numbering
/// coincide; only a second member reachable past a volume boundary tells them
/// apart. When the streaming paths rebased each member's segments to that
/// member's own first volume, this read the set from part 1 for a member that
/// begins in part 6 and tripped the packed-data CRC.
fn assert_streaming_matches_batch_for_member_past_volume_zero(
    dir: &str,
    vol_names: &[String],
    member_name: &str,
    password: Option<&str>,
) {
    let names: Vec<&str> = vol_names.iter().map(String::as_str).collect();
    let paths: Vec<_> = names.iter().map(|name| fixture(dir, name)).collect();
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: password.map(str::to_owned),
        restore_owners: false,
    };
    let open = || {
        let mut archive = open_multi(dir, &names);
        if let Some(password) = password {
            archive.set_password(password);
        }
        archive
    };

    let mut batch = open();
    let index = batch.find_member(member_name).expect("member present");
    let member = batch.member_info(index).expect("member info");
    let (first_volume, last_volume) = (member.volumes.first_volume, member.volumes.last_volume);
    assert!(
        first_volume > 0,
        "{member_name} starts in volume {first_volume}: this differential only \
         proves anything for a member that starts past the set's first volume",
    );
    let expected = batch
        .extract_member(index, &options, None)
        .and_then(|member| member.into_bytes())
        .expect("batch extraction");

    // The provider is the set's, keyed by the set's own volume numbers, and is
    // handed to the library exactly as built.
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);

    let mut streamed = Vec::new();
    open()
        .extract_member_streaming(index, &options, &provider, &mut streamed)
        .expect("streaming extraction");
    assert_eq!(
        streamed, expected,
        "{member_name}: streamed bytes differ from the batch path"
    );

    let chunk_dir = tempfile::tempdir().unwrap();
    let mut chunk_paths = std::collections::BTreeMap::new();
    let records = open()
        .extract_member_streaming_chunked(index, &options, &provider, |volume_index| {
            let path = chunk_dir.path().join(format!("vol{volume_index:03}.chunk"));
            chunk_paths.insert(volume_index, path.clone());
            std::fs::File::create(path)
                .map(|file| Box::new(file) as Box<dyn std::io::Write>)
                .map_err(unrar_rs::RarError::Io)
        })
        .expect("chunked streaming extraction");

    assert_eq!(
        records.first().map(|(volume_index, _)| *volume_index),
        Some(first_volume),
        "{member_name}: the first chunk must be reported against the set's \
         volume {first_volume}, not an offset from it",
    );
    let mut assembled = Vec::new();
    for (volume_index, bytes_written) in &records {
        assert!(
            (first_volume..=last_volume).contains(volume_index),
            "{member_name}: chunk volume {volume_index} is outside the member's \
             span {first_volume}..={last_volume}",
        );
        let data = std::fs::read(chunk_paths.get(volume_index).expect("chunk written")).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        assembled.extend_from_slice(&data);
    }
    assert_eq!(
        assembled, expected,
        "{member_name}: chunked bytes differ from the batch path"
    );
}

fn store_pair_volumes(base: &str) -> Vec<String> {
    (1..=9)
        .map(|part| format!("{base}.part{part:02}.rar"))
        .collect()
}

#[test]
fn test_rar5_multivolume_store_pair_second_member_streams_from_its_own_volumes() {
    assert_streaming_matches_batch_for_member_past_volume_zero(
        "rar5",
        &store_pair_volumes("rar5_mv_store_pair"),
        "Silver.Horizon.S02E02.mkv",
        None,
    );
}

/// The encrypted twin of the plaintext case above. The defect it guards is not
/// encryption-specific — both sets have the same layout, and both failed the
/// same way — but a wrong volume under AES-CBC surfaces as a decrypt-shaped
/// error rather than a byte mismatch, so both are worth holding.
#[test]
fn test_rar5_encrypted_multivolume_store_pair_second_member_streams_from_its_own_volumes() {
    assert_streaming_matches_batch_for_member_past_volume_zero(
        "rar5",
        &store_pair_volumes("rar5_enc_mv_store_pair"),
        "Silver.Horizon.S02E02.mkv",
        Some(TEST_PASSWORD),
    );
}

/// The solid variant, which reaches the streaming paths' third volume-indexing
/// site: reading a member out of a solid set first decodes every member before
/// it, and those skipped members' segments have to be addressed in the same
/// numbering as the requested member's.
#[test]
fn test_rar5_multivolume_solid_pair_second_member_streams_from_its_own_volumes() {
    assert_streaming_matches_batch_for_member_past_volume_zero(
        "rar5",
        &store_pair_volumes("rar5_mv_solid_pair"),
        "Silver.Horizon.S02E02.mkv",
        None,
    );
}

#[test]
fn test_rar5_multivolume_solid_pair_second_member_writes_to_borrowed_writer() {
    let volume_names = store_pair_volumes("rar5_mv_solid_pair");
    let volume_refs: Vec<_> = volume_names.iter().map(String::as_str).collect();
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive = open_multi("rar5", &volume_refs);
    let expected = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let mut archive = open_multi("rar5", &volume_refs);
    let mut actual = Vec::new();
    let written = archive
        .extract_member_solid_to_writer(1, &options, &mut actual)
        .unwrap();

    assert_eq!(written, actual.len() as u64);
    assert_eq!(actual, expected);
}

#[test]
fn test_rar4_fixture_multivolume_video_batch() {
    let vols: Vec<&str> = (1..=5)
        .map(|i| match i {
            1 => "rar4_mv_video.part1.rar",
            2 => "rar4_mv_video.part2.rar",
            3 => "rar4_mv_video.part3.rar",
            4 => "rar4_mv_video.part4.rar",
            5 => "rar4_mv_video.part5.rar",
            _ => unreachable!(),
        })
        .collect();
    let mut archive = open_multi("rar4", &vols);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("test_clip.mkv"));
}

// -- RAR5 encrypted (slow — gated behind `slow-tests` feature) ----------------

#[test]
fn test_rar5_encrypted_no_password_fails() {
    let mut archive = open_single("rar5", "rar5_enc_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None);
    assert!(
        result.is_err(),
        "no password should fail for encrypted archive"
    );
}

#[test]
fn encrypted_split_member_lists_the_final_hash_mac_flag() {
    let mut archive = open_single("rar5", "rar5_enc_mv_store.part1.rar");
    let first = archive.member_info(0).unwrap();
    assert!(first.is_encrypted);
    assert!(!first.data_hash_uses_mac);
    assert_eq!(first.crc32, None);

    for volume in 1..5 {
        let name = format!("rar5_enc_mv_store.part{}.rar", volume + 1);
        archive
            .add_volume(
                volume,
                Box::new(std::fs::File::open(fixture("rar5", &name)).unwrap()),
            )
            .unwrap();
    }
    let final_info = archive.member_info(0).unwrap();
    assert!(final_info.is_encrypted);
    assert!(final_info.data_hash_uses_mac);
    assert!(final_info.crc32.is_some());

    let cached = unrar_rs::RarArchive::deserialize_headers_with_password(
        &archive.serialize_headers(),
        Some(TEST_PASSWORD.to_string()),
    )
    .unwrap();
    assert!(cached.member_info(0).unwrap().data_hash_uses_mac);
    assert_eq!(cached.member_info(0).unwrap().crc32, final_info.crc32);

    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some(TEST_PASSWORD.to_string()),
        restore_owners: false,
    };
    let extracted = archive.extract_member(0, &options, None).unwrap();
    assert_eq!(extracted.into_bytes().unwrap(), original("binary.bin"));
}

#[test]
fn test_cached_headers_resume_encrypted_out_of_order_multivolume_topology() {
    let first = std::fs::File::open(fixture("rar5", "rar5_enc_mv_store.part1.rar")).unwrap();
    let archive = unrar_rs::RarArchive::open_with_password(first, TEST_PASSWORD).unwrap();
    let headers = archive.serialize_headers();

    let mut restored = unrar_rs::RarArchive::deserialize_headers_with_password(
        &headers,
        Some(TEST_PASSWORD.to_string()),
    )
    .unwrap();

    restored
        .add_volume(
            2,
            Box::new(std::fs::File::open(fixture("rar5", "rar5_enc_mv_store.part3.rar")).unwrap()),
        )
        .unwrap();

    let pending = restored
        .topology_members()
        .into_iter()
        .find(|member| member.missing_start)
        .expect("out-of-order continuation should stay in cached topology");
    assert_eq!(pending.volumes.first_volume, 2);
    assert_eq!(pending.volumes.last_volume, 2);

    for (volume, name) in [
        (1usize, "rar5_enc_mv_store.part2.rar"),
        (4usize, "rar5_enc_mv_store.part5.rar"),
        (3usize, "rar5_enc_mv_store.part4.rar"),
    ] {
        restored
            .add_volume(
                volume,
                Box::new(std::fs::File::open(fixture("rar5", name)).unwrap()),
            )
            .unwrap();
    }

    let member = restored
        .topology_members()
        .into_iter()
        .find(|member| member.name == "binary.bin" && !member.missing_start)
        .expect("resolved member should be present after all volumes arrive");
    assert_eq!(member.volumes.first_volume, 0);
    assert_eq!(member.volumes.last_volume, 4);
    assert_eq!(restored.metadata().volume_count, Some(5));
}

#[test]
fn test_cached_headers_reverse_volume_arrival_merges_without_panicking() {
    let first = std::fs::File::open(fixture("rar5", "rar5_enc_mv_store.part1.rar")).unwrap();
    let archive = unrar_rs::RarArchive::open_with_password(first, TEST_PASSWORD).unwrap();
    let headers = archive.serialize_headers();

    let mut restored = unrar_rs::RarArchive::deserialize_headers_with_password(
        &headers,
        Some(TEST_PASSWORD.to_string()),
    )
    .unwrap();

    for (volume, name) in [
        (4usize, "rar5_enc_mv_store.part5.rar"),
        (3usize, "rar5_enc_mv_store.part4.rar"),
        (2usize, "rar5_enc_mv_store.part3.rar"),
        (1usize, "rar5_enc_mv_store.part2.rar"),
    ] {
        restored
            .add_volume(
                volume,
                Box::new(std::fs::File::open(fixture("rar5", name)).unwrap()),
            )
            .unwrap();
    }

    let member = restored
        .topology_members()
        .into_iter()
        .find(|member| member.name == "binary.bin" && !member.missing_start)
        .expect("resolved member should be present after reverse arrival");
    assert_eq!(member.volumes.first_volume, 0);
    assert_eq!(member.volumes.last_volume, 4);
    assert_eq!(restored.metadata().volume_count, Some(5));
}

// -- RAR4 encrypted (slow — gated behind `slow-tests` feature) ----------------

#[test]
fn test_rar4_encrypted_no_password_fails_fixture() {
    let mut archive = open_single("rar4", "rar4_enc_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None);
    assert!(
        result.is_err(),
        "no password should fail for encrypted archive"
    );
}

#[test]
fn test_rar4_hp_encrypted_store() {
    let mut archive = open_single_with_password("rar4", "rar4_hp_store.rar", "secretpass");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("secretpass".into()),
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"This is a test file for RAR4 header encryption.\n");
}

#[test]
fn test_rar4_hp_encrypted_lz() {
    let mut archive = open_single_with_password("rar4", "rar4_hp_lz.rar", "secretpass");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("secretpass".into()),
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"This is a test file for RAR4 header encryption.\n");
}

#[test]
fn test_rar4_hp_encrypted_large() {
    let path = fixture("rar4", "rar4_hp_large.rar");
    if !path.exists() {
        eprintln!("skipping: rar4_hp_large.rar not present");
        return;
    }
    let mut archive = open_single_with_password("rar4", "rar4_hp_large.rar", "e2e-test-password");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };
    archive.extract_member(0, &opts, None).unwrap();
}

#[test]
#[ignore = "requires rar4/rar4_hp_long_password.rar: RARPAR_FIXTURES_LONG_PASSWORD=1 cargo run -p xtask -- test-corpus generate --only edge_cases"]
fn test_rar4_hp_long_password_fixture_gate() {
    let path = fixture("rar4", "rar4_hp_long_password.rar");
    assert!(
        path.exists(),
        "missing real RAR4 long-password fixture; it is not corpus content, so generate it on \
         demand with RARPAR_FIXTURES_LONG_PASSWORD=1 cargo run -p xtask -- test-corpus generate \
         --only edge_cases"
    );

    let password = "abcdefghijklmnopqrstuvwxyzabcdef";
    let mut archive = open_single_with_password("rar4", "rar4_hp_long_password.rar", password);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some(password.into()),
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"RAR4 long password KDF fixture\n");
}

// -- RAR5 header-encrypted (-hp) fixtures ---------------------------------

#[test]
fn test_rar5_hp_encrypted_store() {
    let mut archive = open_single_with_password("rar5", "rar5_hp_store.rar", "secretpass");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("secretpass".into()),
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"This is a test file for RAR4 header encryption.\n");
}

#[test]
fn test_rar5_hp_encrypted_lz() {
    let mut archive = open_single_with_password("rar5", "rar5_hp_lz.rar", "secretpass");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("secretpass".into()),
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"This is a test file for RAR4 header encryption.\n");
}

#[test]
fn test_rar5_hp_encrypted_large() {
    let path = fixture("rar5", "rar5_hp_large.rar");
    if !path.exists() {
        eprintln!("skipping: rar5_hp_large.rar not present");
        return;
    }
    let mut archive = open_single_with_password("rar5", "rar5_hp_large.rar", "e2e-test-password");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };
    archive.extract_member(0, &opts, None).unwrap();
}

#[test]
fn test_rar5_hp_encrypted_large_to_file() {
    let path = fixture("rar5", "rar5_hp_large.rar");
    if !path.exists() {
        eprintln!("skipping: rar5_hp_large.rar not present");
        return;
    }
    let mut archive = open_single_with_password("rar5", "rar5_hp_large.rar", "e2e-test-password");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("sample.mkv");
    archive
        .extract_member_to_file(0, &opts, None, &out_path)
        .unwrap();
}

#[test]
fn test_rar5_hp_encrypted_large_disk_open_to_file() {
    let path = fixture("rar5", "rar5_hp_large.rar");
    if !path.exists() {
        eprintln!("skipping: rar5_hp_large.rar not present");
        return;
    }
    let mut archive =
        open_single_file_with_password("rar5", "rar5_hp_large.rar", "e2e-test-password");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };
    let temp_dir = tempfile::tempdir().unwrap();
    let out_path = temp_dir.path().join("sample.mkv");
    archive
        .extract_member_to_file(0, &opts, None, &out_path)
        .unwrap();
}

// =============================================================================
// Edge-case fixtures — written by the `edge_cases` recipe
// =============================================================================

// -- Multi-file archives (multiple members in one archive) --------------------

#[test]
fn test_rar5_multifile_store_list() {
    let archive = open_single("rar5", "rar5_multifile_store.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt", "second.txt", "random_512.bin"]);
}

#[test]
fn test_rar5_multifile_store_extract_all() {
    let mut archive = open_single("rar5", "rar5_multifile_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(r0, original("hello.txt"));

    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("second.txt"));

    let r2 = archive.extract_member(2, &opts, None).unwrap();
    assert_eq!(r2, original("random_512.bin"));
}

#[test]
fn test_rar5_multifile_store_extract_by_name() {
    let mut archive = open_single("rar5", "rar5_multifile_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_by_name("second.txt", &opts, None).unwrap();
    assert_eq!(result, original("second.txt"));
}

#[test]
fn test_rar4_multifile_store_list() {
    let archive = open_single("rar4", "rar4_multifile_store.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt", "second.txt", "random_512.bin"]);
}

#[test]
fn test_rar4_multifile_store_extract_all() {
    let mut archive = open_single("rar4", "rar4_multifile_store.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(r0, original("hello.txt"));

    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("second.txt"));

    let r2 = archive.extract_member(2, &opts, None).unwrap();
    assert_eq!(r2, original("random_512.bin"));
}

// -- Empty file members -------------------------------------------------------

#[test]
fn test_rar5_empty_member() {
    let mut archive = open_single("rar5", "rar5_empty_member.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let names = archive.member_names();
    assert_eq!(names, vec!["empty.txt", "hello.txt"]);

    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert!(r0.is_empty(), "empty.txt should have 0 bytes");

    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("hello.txt"));
}

#[test]
fn test_rar5_empty_member_info() {
    let archive = open_single("rar5", "rar5_empty_member.rar");
    let info = archive.member_info(0).unwrap();
    assert_eq!(info.unpacked_size, Some(0));
    assert!(!info.is_directory);
}

#[test]
fn test_rar4_empty_member() {
    let mut archive = open_single("rar4", "rar4_empty_member.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert!(r0.is_empty());

    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("hello.txt"));
}

// -- Unicode filenames (RAR5 only — RAR4 Docker has locale issues) ------------

#[test]
fn test_rar5_unicode_filenames() {
    let archive = open_single("rar5", "rar5_unicode.rar");
    let names = archive.member_names();
    assert_eq!(names.len(), 2);
    // RAR5 stores filenames as UTF-8 internally
    assert!(
        names[0].contains("日本語"),
        "first name should contain Japanese: {}",
        names[0]
    );
    assert!(
        names[1].contains("café"),
        "second name should contain café: {}",
        names[1]
    );
}

#[test]
fn test_rar5_unicode_extract() {
    let mut archive = open_single("rar5", "rar5_unicode.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(r0, original("日本語ファイル.txt"));

    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("café-résumé.txt"));
}

#[test]
fn test_rar5_unicode_cjk_filename() {
    let archive = open_single("rar5", "rar5_unicode_cjk.rar");
    let names = archive.member_names();
    assert_eq!(names.len(), 1);
    assert!(
        names[0].contains("映画テスト"),
        "got mangled name: {}",
        names[0]
    );
}

#[test]
fn test_rar5_unicode_cjk_extract() {
    let mut archive = open_single("rar5", "rar5_unicode_cjk.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let index = archive
        .member_names()
        .iter()
        .position(|name| name.contains("映画テスト"))
        .expect("expected CJK filename in archive");
    let expected_size = archive.member_info(index).unwrap().unpacked_size.unwrap();
    let data = archive.extract_member(index, &opts, None).unwrap();
    assert_eq!(data.len() as u64, expected_size);
    assert!(
        !data.is_empty(),
        "CJK-named member should extract successfully"
    );
}

// -- Directory entries --------------------------------------------------------

#[test]
fn test_rar5_dirs_list() {
    let archive = open_single("rar5", "rar5_dirs.rar");
    let names = archive.member_names();
    // Should contain files and a directory entry
    assert!(
        names.len() >= 2,
        "should have at least 2 file entries, got: {:?}",
        names
    );

    // Check for directory member
    let mut has_dir = false;
    for (i, _) in names.iter().enumerate() {
        let info = archive.member_info(i).unwrap();
        if info.is_directory {
            has_dir = true;
        }
    }
    assert!(has_dir, "should have at least one directory entry");
}

#[test]
fn test_rar5_dirs_extract_files() {
    let mut archive = open_single("rar5", "rar5_dirs.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    // Extract each non-directory member and verify content
    let names = archive
        .member_names()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    for (i, name) in names.iter().enumerate() {
        let info = archive.member_info(i).unwrap();
        if info.is_directory {
            continue;
        }
        let data = archive.extract_member(i, &opts, None).unwrap();
        if name.ends_with("a.txt") {
            assert_eq!(data, original("subdir_a.txt"));
        } else if name.ends_with("b.txt") {
            assert_eq!(data, original("subdir_nested_b.txt"));
        }
    }
}

#[test]
fn test_rar4_dirs_list() {
    let archive = open_single("rar4", "rar4_dirs.rar");
    let names = archive.member_names();
    assert!(
        names.len() >= 2,
        "should have at least 2 entries, got: {:?}",
        names
    );
}

// -- Solid archives -----------------------------------------------------------

#[test]
fn test_rar5_solid_metadata() {
    let archive = open_single("rar5", "rar5_solid.rar");
    assert!(archive.is_solid(), "archive should be marked solid");
    let names = archive.member_names();
    assert_eq!(names, vec!["sample.mkv", "file1.txt", "file2.txt"]);
}

#[test]
fn test_rar5_solid_chunked_extraction_preserves_solid_continuation() {
    let fixture = fixture("rar5", "rar5_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_first = expected_archive.extract_member(0, &options, None).unwrap();
    let expected_second = expected_archive.extract_member(1, &options, None).unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();

    let first_chunk_dir = temp_dir.path().join("first");
    let first_chunks = archive
        .extract_member_solid_chunked(0, &options, |volume_index| {
            let path = first_chunk_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    assert!(!first_chunks.is_empty());
    let mut actual_first = Vec::new();
    for (volume_index, bytes_written) in &first_chunks {
        let data = std::fs::read(first_chunk_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_first.extend_from_slice(&data);
    }
    assert_eq!(actual_first, expected_first);

    let second_chunk_dir = temp_dir.path().join("second");
    let second_chunks = archive
        .extract_member_solid_chunked(1, &options, |volume_index| {
            let path = second_chunk_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    assert!(!second_chunks.is_empty());
    let mut actual_second = Vec::new();
    for (volume_index, bytes_written) in &second_chunks {
        let data =
            std::fs::read(second_chunk_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_second.extend_from_slice(&data);
    }
    assert_eq!(actual_second, expected_second);
}

#[test]
fn test_rar5_solid_streaming_extracts_all_members_sequentially() {
    let fixture = fixture("rar5", "rar5_solid.rar");
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture.clone()]);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_first = expected_archive.extract_member(0, &options, None).unwrap();
    let expected_second = expected_archive.extract_member(1, &options, None).unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let mut first = Vec::new();
    archive
        .extract_member_streaming(0, &options, &provider, &mut first)
        .unwrap();
    assert_eq!(first, expected_first);

    let mut second = Vec::new();
    archive
        .extract_member_streaming(1, &options, &provider, &mut second)
        .unwrap();
    assert_eq!(second, expected_second);
}

#[test]
fn test_rar5_solid_streaming_chunked_preserves_solid_continuation() {
    let fixture = fixture("rar5", "rar5_solid.rar");
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture.clone()]);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_first = expected_archive.extract_member(0, &options, None).unwrap();
    let expected_second = expected_archive.extract_member(1, &options, None).unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();

    let first_dir = temp_dir.path().join("streaming-first");
    let first_chunks = archive
        .extract_member_streaming_chunked(0, &options, &provider, |volume_index| {
            let path = first_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    let mut actual_first = Vec::new();
    for (volume_index, bytes_written) in &first_chunks {
        let data = std::fs::read(first_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_first.extend_from_slice(&data);
    }
    assert_eq!(actual_first, expected_first);

    let second_dir = temp_dir.path().join("streaming-second");
    let second_chunks = archive
        .extract_member_streaming_chunked(1, &options, &provider, |volume_index| {
            let path = second_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    let mut actual_second = Vec::new();
    for (volume_index, bytes_written) in &second_chunks {
        let data = std::fs::read(second_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_second.extend_from_slice(&data);
    }
    assert_eq!(actual_second, expected_second);
}

#[test]
fn test_rar5_solid_reopen_archive_for_later_member() {
    let fixture = fixture("rar5", "rar5_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_second = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let mut reopened_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let actual_second = reopened_archive.extract_member(1, &options, None).unwrap();

    assert_eq!(actual_second.to_bytes().unwrap(), expected_second);
}

#[test]
fn test_rar5_solid_encrypted_extract_all_members_sequentially() {
    let fixture = fixture("rar5", "rar5_solid_encrypted.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };

    let mut archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&fixture).unwrap(),
        "e2e-test-password",
    )
    .unwrap();

    let names = archive.member_names();
    assert_eq!(names.len(), 2);

    let first = archive.extract_member(0, &options, None).unwrap();
    assert!(
        !first.is_empty(),
        "first encrypted solid member should extract"
    );

    let second = archive.extract_member(1, &options, None).unwrap();
    let second_info = archive.member_info(1).unwrap();
    assert_eq!(second.len() as u64, second_info.unpacked_size.unwrap());
    assert!(
        !second.is_empty(),
        "second encrypted solid member should extract"
    );
}

#[test]
fn test_rar5_solid_to_writer_uses_per_call_password() {
    let fixture = fixture("rar5", "rar5_solid_encrypted.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };

    let mut expected_archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&fixture).unwrap(),
        "e2e-test-password",
    )
    .unwrap();
    let expected_first = expected_archive
        .extract_member(0, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();
    let expected_second = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let mut first = Vec::new();
    let first_written = archive
        .extract_member_solid_to_writer(0, &options, &mut first)
        .unwrap();
    assert_eq!(first_written, first.len() as u64);
    assert_eq!(first, expected_first);

    let mut second = Vec::new();
    let second_written = archive
        .extract_member_solid_to_writer(1, &options, &mut second)
        .unwrap();
    assert_eq!(second_written, second.len() as u64);
    assert_eq!(second, expected_second);
}

#[test]
fn test_rar5_solid_encrypted_chunked_preserves_solid_continuation() {
    let fixture = fixture("rar5", "rar5_solid_encrypted.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };

    let mut expected_archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&fixture).unwrap(),
        "e2e-test-password",
    )
    .unwrap();
    let expected_first = expected_archive.extract_member(0, &options, None).unwrap();
    let expected_second = expected_archive.extract_member(1, &options, None).unwrap();

    let mut archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&fixture).unwrap(),
        "e2e-test-password",
    )
    .unwrap();
    let temp_dir = tempfile::tempdir().unwrap();

    let first_chunk_dir = temp_dir.path().join("first");
    let first_chunks = archive
        .extract_member_solid_chunked(0, &options, |volume_index| {
            let path = first_chunk_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    assert!(!first_chunks.is_empty());
    let mut actual_first = Vec::new();
    for (volume_index, bytes_written) in &first_chunks {
        let data = std::fs::read(first_chunk_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_first.extend_from_slice(&data);
    }
    assert_eq!(actual_first, expected_first);

    let second_chunk_dir = temp_dir.path().join("second");
    let second_chunks = archive
        .extract_member_solid_chunked(1, &options, |volume_index| {
            let path = second_chunk_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();
    assert!(!second_chunks.is_empty());
    let mut actual_second = Vec::new();
    for (volume_index, bytes_written) in &second_chunks {
        let data =
            std::fs::read(second_chunk_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_second.extend_from_slice(&data);
    }
    assert_eq!(actual_second, expected_second);
}

#[test]
fn test_rar5_solid_encrypted_later_member_uses_per_call_password_for_skip() {
    let fixture = fixture("rar5", "rar5_solid_encrypted.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };

    let mut expected_archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&fixture).unwrap(),
        "e2e-test-password",
    )
    .unwrap();
    let expected_second = expected_archive.extract_member(1, &options, None).unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let actual_second = archive.extract_member(1, &options, None).unwrap();

    assert_eq!(
        actual_second.to_bytes().unwrap(),
        expected_second.to_bytes().unwrap()
    );
}

#[test]
fn test_rar5_solid_encrypted_streaming_chunked_later_member_uses_per_call_password_for_skip() {
    let fixture = fixture("rar5", "rar5_solid_encrypted.rar");
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture.clone()]);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: Some("e2e-test-password".into()),
        restore_owners: false,
    };

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_size = archive.member_info(1).unwrap().unpacked_size.unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let chunk_dir = temp_dir.path().join("per-call-password-second");

    let chunks = archive
        .extract_member_streaming_chunked(1, &options, &provider, |volume_index| {
            let path = chunk_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();

    let actual_size: u64 = chunks.iter().map(|(_, bytes)| *bytes).sum();
    assert_eq!(actual_size, expected_size);
}

#[test]
fn test_rar4_solid_metadata() {
    let archive = open_single("rar4", "rar4_solid.rar");
    assert!(archive.is_solid(), "archive should be marked solid");
    let names = archive.member_names();
    assert_eq!(names, vec!["sample.mkv", "file1.txt", "file2.txt"]);
}

#[test]
fn test_rar4_solid_reopen_archive_for_later_member() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_second = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let mut reopened_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let actual_second = reopened_archive.extract_member(1, &options, None).unwrap();

    assert_eq!(actual_second, expected_second);
}

#[test]
fn test_rar4_solid_to_writer_reopens_to_later_member() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_second = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let mut actual_second = Vec::new();
    let written = archive
        .extract_member_solid_to_writer(1, &options, &mut actual_second)
        .unwrap();

    assert_eq!(written, actual_second.len() as u64);
    assert_eq!(actual_second, expected_second);
}

#[test]
fn test_rar4_solid_extracts_all_members_sequentially() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let metadata = archive.metadata().clone();

    for (member_index, member) in metadata.members.iter().enumerate() {
        let extracted = archive
            .extract_member(member_index, &options, None)
            .unwrap();
        let expected_size = member.unpacked_size.unwrap_or(0);
        assert_eq!(
            extracted.len() as u64,
            expected_size,
            "member index {member_index}"
        );
    }
}

#[test]
fn test_rar4_solid_chunked_extraction_preserves_solid_continuation() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let metadata = expected_archive.metadata().clone();
    let expected_outputs = (0..metadata.members.len())
        .map(|member_index| {
            expected_archive
                .extract_member(member_index, &options, None)
                .unwrap()
                .to_bytes()
                .unwrap()
        })
        .collect::<Vec<_>>();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();

    for (member_index, expected) in expected_outputs.iter().enumerate() {
        let member_dir = temp_dir.path().join(format!("member-{member_index}"));
        let chunks = archive
            .extract_member_solid_chunked(member_index, &options, |volume_index| {
                let path = member_dir.join(format!("{volume_index:05}.chunk"));
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
                }
                let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
                Ok(Box::new(file))
            })
            .unwrap();
        assert!(!chunks.is_empty(), "member index {member_index}");

        let mut actual = Vec::new();
        for (volume_index, bytes_written) in &chunks {
            let data = std::fs::read(member_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
            assert_eq!(
                data.len() as u64,
                *bytes_written,
                "member index {member_index}"
            );
            actual.extend_from_slice(&data);
        }
        assert_eq!(actual, *expected, "member index {member_index}");
    }
}

#[test]
fn test_rar4_solid_streaming_extracts_all_members_sequentially() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(vec![fixture.clone()]);
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let metadata = expected_archive.metadata().clone();
    let expected_outputs = (0..metadata.members.len())
        .map(|member_index| {
            expected_archive
                .extract_member(member_index, &options, None)
                .unwrap()
                .to_bytes()
                .unwrap()
        })
        .collect::<Vec<_>>();

    let mut archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    for (member_index, expected) in expected_outputs.iter().enumerate() {
        let mut actual = Vec::new();
        archive
            .extract_member_streaming(member_index, &options, &provider, &mut actual)
            .unwrap();
        assert_eq!(actual, *expected, "member index {member_index}");
    }
}

#[test]
fn test_rar4_solid_chunked_reopen_from_cached_headers_for_later_member() {
    let fixture = fixture("rar4", "rar4_solid.rar");
    let options = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };

    let mut expected_archive =
        unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let expected_second = expected_archive
        .extract_member(1, &options, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let archive = unrar_rs::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
    let headers = archive.serialize_headers();
    let mut reopened =
        unrar_rs::RarArchive::deserialize_headers_with_password(&headers, None::<String>).unwrap();
    reopened.attach_volume_reader(0, Box::new(std::fs::File::open(&fixture).unwrap()));

    let temp_dir = tempfile::tempdir().unwrap();
    let member_dir = temp_dir.path().join("second");
    let chunks = reopened
        .extract_member_solid_chunked(1, &options, |volume_index| {
            let path = member_dir.join(format!("{volume_index:05}.chunk"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(unrar_rs::RarError::Io)?;
            }
            let file = std::fs::File::create(&path).map_err(unrar_rs::RarError::Io)?;
            Ok(Box::new(file))
        })
        .unwrap();

    let mut actual_second = Vec::new();
    for (volume_index, bytes_written) in &chunks {
        let data = std::fs::read(member_dir.join(format!("{volume_index:05}.chunk"))).unwrap();
        assert_eq!(data.len() as u64, *bytes_written);
        actual_second.extend_from_slice(&data);
    }
    assert_eq!(actual_second, expected_second);
}

// -- Recovery record archives -------------------------------------------------

#[test]
fn test_rar5_recovery_record_parses() {
    let archive = open_single("rar5", "rar5_recovery.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt", "second.txt"]);
}

#[test]
fn test_rar5_recovery_record_extract() {
    let mut archive = open_single("rar5", "rar5_recovery.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(r0, original("hello.txt"));
    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("second.txt"));
}

#[test]
fn test_rar4_recovery_record_parses() {
    let archive = open_single("rar4", "rar4_recovery.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt", "second.txt"]);
}

#[test]
fn test_rar4_recovery_record_extract() {
    let mut archive = open_single("rar4", "rar4_recovery.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let r0 = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(r0, original("hello.txt"));
    let r1 = archive.extract_member(1, &opts, None).unwrap();
    assert_eq!(r1, original("second.txt"));
}

#[test]
fn test_rar5_recovery_volumes_restore_missing_part() {
    let temp_dir = tempfile::tempdir().unwrap();
    let present = [
        "rar5_recovery_volumes.part01.rar",
        "rar5_recovery_volumes.part02.rar",
        "rar5_recovery_volumes.part03.rar",
        "rar5_recovery_volumes.part04.rar",
        "rar5_recovery_volumes.part06.rar",
        "rar5_recovery_volumes.part07.rar",
        "rar5_recovery_volumes.part08.rar",
        "rar5_recovery_volumes.part09.rar",
        "rar5_recovery_volumes.part10.rar",
        "rar5_recovery_volumes.part01.rev",
        "rar5_recovery_volumes.part02.rev",
    ];

    let mut paths = Vec::new();
    for name in present {
        let src = fixture("rar5", name);
        let dst = temp_dir.path().join(name);
        std::fs::copy(src, &dst).unwrap();
        paths.push(dst);
    }

    let expected_path = temp_dir.path().join("rar5_recovery_volumes.part05.rar");
    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(temp_dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_eq!(report.format, unrar_rs::ArchiveFormat::Rar5);
    assert_eq!(report.missing_volume_numbers, vec![4]);
    assert_eq!(report.restored_paths, vec![expected_path.clone()]);
    assert_eq!(report.used_recovery_paths.len(), 2);

    let expected = std::fs::read(fixture("rar5", "rar5_recovery_volumes.part05.rar")).unwrap();
    let restored = std::fs::read(expected_path).unwrap();
    assert_eq!(restored, expected);

    let mut expected_archive = open_multi(
        "rar5",
        &[
            "rar5_recovery_volumes.part01.rar",
            "rar5_recovery_volumes.part02.rar",
            "rar5_recovery_volumes.part03.rar",
            "rar5_recovery_volumes.part04.rar",
            "rar5_recovery_volumes.part05.rar",
            "rar5_recovery_volumes.part06.rar",
            "rar5_recovery_volumes.part07.rar",
            "rar5_recovery_volumes.part08.rar",
            "rar5_recovery_volumes.part09.rar",
            "rar5_recovery_volumes.part10.rar",
        ],
    );
    let expected_payload = expected_archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    let restored_paths: Vec<_> = (1..=10)
        .map(|volume| {
            temp_dir
                .path()
                .join(format!("rar5_recovery_volumes.part{volume:02}.rar"))
        })
        .collect();
    let mut restored_archive = open_multi_paths(&restored_paths);
    assert_eq!(restored_archive.member_names(), vec!["payload.bin"]);
    let restored_payload = restored_archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    assert_eq!(
        restored_payload.to_bytes().unwrap(),
        expected_payload.to_bytes().unwrap()
    );
}

/// The `-hp` twin of the set above. With encrypted headers the probe cannot
/// read a volume's number, so before 0.9.1 every present volume was treated
/// as missing and the restore refused with "insufficient RAR5 recovery
/// volumes: need 5, have 2". The layout name places each slot now, and the
/// `.rev` table's size and CRC32 decide whether it is really present.
#[test]
fn test_rar5_encrypted_headers_recovery_volumes_restore_two_missing_parts() {
    if !fixture("rar5", "rar5_hp_recovery_volumes.part1.rev").exists() {
        eprintln!("skipping test: rar57 rar5_hp_recovery_volumes fixtures not present");
        return;
    }

    let temp_dir = tempfile::tempdir().unwrap();
    let present = [
        "rar5_hp_recovery_volumes.part1.rar",
        "rar5_hp_recovery_volumes.part3.rar",
        "rar5_hp_recovery_volumes.part5.rar",
        "rar5_hp_recovery_volumes.part1.rev",
        "rar5_hp_recovery_volumes.part2.rev",
    ];

    let mut paths = Vec::new();
    for name in present {
        let dst = temp_dir.path().join(name);
        std::fs::copy(fixture("rar5", name), &dst).unwrap();
        paths.push(dst);
    }

    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(temp_dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_eq!(report.format, unrar_rs::ArchiveFormat::Rar5);
    assert_eq!(report.missing_volume_numbers, vec![1, 3]);
    assert_eq!(report.used_recovery_paths.len(), 2);
    let expected_paths = [
        temp_dir.path().join("rar5_hp_recovery_volumes.part2.rar"),
        temp_dir.path().join("rar5_hp_recovery_volumes.part4.rar"),
    ];
    assert_eq!(report.restored_paths, expected_paths);
    for (restored, name) in expected_paths.iter().zip([
        "rar5_hp_recovery_volumes.part2.rar",
        "rar5_hp_recovery_volumes.part4.rar",
    ]) {
        assert_eq!(
            std::fs::read(restored).unwrap(),
            std::fs::read(fixture("rar5", name)).unwrap(),
            "{name} was not restored byte for byte"
        );
    }

    // The rebuilt set opens under the corpus HP password and yields the
    // recipe's ramp, so the restored bytes are volumes, not just matching CRCs.
    let volume_paths: Vec<_> = (1..=5)
        .map(|volume| {
            temp_dir
                .path()
                .join(format!("rar5_hp_recovery_volumes.part{volume}.rar"))
        })
        .collect();
    let mut archive = unrar_rs::RarArchive::open_with_password(
        std::fs::File::open(&volume_paths[0]).unwrap(),
        "secretpass",
    )
    .unwrap();
    for (index, path) in volume_paths.iter().enumerate().skip(1) {
        archive
            .add_volume(index, Box::new(std::fs::File::open(path).unwrap()))
            .unwrap();
    }
    assert_eq!(archive.member_names(), vec!["payload.bin"]);
    let payload = archive
        .extract_member(
            0,
            &unrar_rs::ExtractOptions {
                verify: true,
                password: Some("secretpass".to_string()),
                restore_owners: false,
            },
            None,
        )
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(payload.len(), 16384);
    assert!(
        payload
            .iter()
            .enumerate()
            .all(|(index, &byte)| byte == (index as u8).wrapping_mul(13).wrapping_add(5)),
        "restored payload is not the recipe's ramp"
    );
}

#[test]
fn test_rar3_recovery_volumes_restore_missing_part() {
    let temp_dir = tempfile::tempdir().unwrap();
    let present = [
        "rar3_recovery_volumes.part1.rar",
        "rar3_recovery_volumes.part2.rar",
        "rar3_recovery_volumes.part4.rar",
        "rar3_recovery_volumes.part5.rar",
        "rar3_recovery_volumes.part1.rev",
        "rar3_recovery_volumes.part2.rev",
    ];

    let mut paths = Vec::new();
    for name in present {
        let src = fixture("rar4", name);
        let dst = temp_dir.path().join(name);
        std::fs::copy(src, &dst).unwrap();
        paths.push(dst);
    }

    let expected_path = temp_dir.path().join("rar3_recovery_volumes.part3.rar");
    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(temp_dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_eq!(report.format, unrar_rs::ArchiveFormat::Rar4);
    assert_eq!(report.missing_volume_numbers, vec![2]);
    assert_eq!(report.restored_paths, vec![expected_path.clone()]);
    assert_eq!(report.used_recovery_paths.len(), 2);

    let expected = std::fs::read(fixture("rar4", "rar3_recovery_volumes.part3.rar")).unwrap();
    let restored = std::fs::read(expected_path).unwrap();
    assert_eq!(restored, expected);

    let mut expected_archive = open_multi(
        "rar4",
        &[
            "rar3_recovery_volumes.part1.rar",
            "rar3_recovery_volumes.part2.rar",
            "rar3_recovery_volumes.part3.rar",
            "rar3_recovery_volumes.part4.rar",
            "rar3_recovery_volumes.part5.rar",
        ],
    );
    let expected_payload = expected_archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    let restored_paths: Vec<_> = (1..=5)
        .map(|volume| {
            temp_dir
                .path()
                .join(format!("rar3_recovery_volumes.part{volume}.rar"))
        })
        .collect();
    let mut restored_archive = open_multi_paths(&restored_paths);
    assert_eq!(restored_archive.member_names(), vec!["payload.bin"]);
    let restored_payload = restored_archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap();
    assert_eq!(
        restored_payload.to_bytes().unwrap(),
        expected_payload.to_bytes().unwrap()
    );
}

/// The last data volume is the one case with a read after the write: RAR pads
/// every recovery column to the longest volume, so the restored final volume
/// carries zero padding past its end-of-archive header that has to be read
/// back and trimmed. Restoring it used to fail with a bad file descriptor,
/// because the output was opened write-only and the trim read through it.
#[test]
fn test_rar3_recovery_volumes_restore_missing_last_part() {
    let temp_dir = tempfile::tempdir().unwrap();
    let present = [
        "rar3_recovery_volumes.part1.rar",
        "rar3_recovery_volumes.part2.rar",
        "rar3_recovery_volumes.part3.rar",
        "rar3_recovery_volumes.part4.rar",
        "rar3_recovery_volumes.part1.rev",
        "rar3_recovery_volumes.part2.rev",
    ];
    let mut paths = Vec::new();
    for name in present {
        let dst = temp_dir.path().join(name);
        std::fs::copy(fixture("rar4", name), &dst).unwrap();
        paths.push(dst);
    }

    let expected_path = temp_dir.path().join("rar3_recovery_volumes.part5.rar");
    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(temp_dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();
    assert_eq!(report.format, unrar_rs::ArchiveFormat::Rar4);
    assert_eq!(report.missing_volume_numbers, vec![4]);
    assert_eq!(report.restored_paths, vec![expected_path.clone()]);

    let expected = std::fs::read(fixture("rar4", "rar3_recovery_volumes.part5.rar")).unwrap();
    let restored = std::fs::read(&expected_path).unwrap();
    assert_eq!(
        restored.len(),
        expected.len(),
        "restored last volume kept its recovery padding"
    );
    assert_eq!(restored, expected);
}

/// The same restore at a size that matters: 1 MiB volumes, two of them missing,
/// so one reconstruction pass decodes about a million byte columns through
/// rayon's split recursion with the coder reused across each split's columns.
/// This is the shape whose restore aborted an embedder with a stack overflow
/// under fat LTO before 0.5.3 — the 1 KiB set above decodes 1024 columns and
/// never gets there — and the run that proves the reused coder decodes every
/// column of a real set correctly, byte for byte against RARLAB's originals.
#[test]
fn test_rar3_recovery_volumes_large_restore_two_missing_parts() {
    let temp_dir = tempfile::tempdir().unwrap();
    let present = [
        "rar3_recovery_volumes_large.part1.rar",
        "rar3_recovery_volumes_large.part4.rar",
        "rar3_recovery_volumes_large.part1.rev",
        "rar3_recovery_volumes_large.part2.rev",
    ];
    let mut paths = Vec::new();
    for name in present {
        let dst = temp_dir.path().join(name);
        std::fs::copy(fixture("rar4", name), &dst).unwrap();
        paths.push(dst);
    }

    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(temp_dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();
    assert_eq!(report.format, unrar_rs::ArchiveFormat::Rar4);
    assert_eq!(report.missing_volume_numbers, vec![1, 2]);
    assert_eq!(report.used_recovery_paths.len(), 2);
    assert_eq!(
        report.restored_paths,
        vec![
            temp_dir
                .path()
                .join("rar3_recovery_volumes_large.part2.rar"),
            temp_dir
                .path()
                .join("rar3_recovery_volumes_large.part3.rar"),
        ]
    );
    for volume in [2, 3] {
        let name = format!("rar3_recovery_volumes_large.part{volume}.rar");
        let restored = std::fs::read(temp_dir.path().join(&name)).unwrap();
        let expected = std::fs::read(fixture("rar4", &name)).unwrap();
        assert_eq!(restored.len(), expected.len(), "{name}: length");
        assert!(
            restored == expected,
            "{name}: bytes differ from RARLAB's original"
        );
    }

    // 3.5 MiB of (i * 29 + 7) mod 256, exactly what the recipe stored.
    let restored_paths: Vec<_> = (1..=4)
        .map(|volume| {
            temp_dir
                .path()
                .join(format!("rar3_recovery_volumes_large.part{volume}.rar"))
        })
        .collect();
    let mut restored_archive = open_multi_paths(&restored_paths);
    assert_eq!(restored_archive.member_names(), vec!["payload.bin"]);
    let payload = restored_archive
        .extract_member(0, &unrar_rs::ExtractOptions::default(), None)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(payload.len(), 7 * 512 * 1024);
    assert!(
        payload
            .iter()
            .enumerate()
            .all(|(index, &byte)| byte == (index as u8).wrapping_mul(29).wrapping_add(7)),
        "restored payload is not the recipe's ramp"
    );
}

/// Every way each RARLAB recovery set can be short of data volumes and still
/// be restorable: each set of one or more missing data volumes, up to the
/// recovery count, with every set of recovery volumes large enough to cover
/// it. Each restored volume must equal RARLAB's original byte for byte.
#[test]
fn test_recovery_volumes_restore_every_recoverable_loss() {
    struct Set {
        directory: &'static str,
        data: Vec<String>,
        recovery: Vec<String>,
    }
    let names = |stem: &str, count: usize, width: usize, ext: &str| {
        (1..=count)
            .map(|volume| format!("{stem}.part{volume:0width$}.{ext}"))
            .collect::<Vec<_>>()
    };
    let sets = [
        Set {
            directory: "rar4",
            data: names("rar3_recovery_volumes", 5, 1, "rar"),
            recovery: names("rar3_recovery_volumes", 2, 1, "rev"),
        },
        Set {
            directory: "rar4",
            data: names("rar3_recovery_volumes_large", 4, 1, "rar"),
            recovery: names("rar3_recovery_volumes_large", 2, 1, "rev"),
        },
        Set {
            directory: "rar5",
            data: names("rar5_recovery_volumes", 10, 2, "rar"),
            recovery: names("rar5_recovery_volumes", 2, 2, "rev"),
        },
        Set {
            directory: "rar5",
            data: names("rar5_hp_recovery_volumes", 5, 1, "rar"),
            recovery: names("rar5_hp_recovery_volumes", 2, 1, "rev"),
        },
    ];

    let subsets = |count: usize| (1u32..(1 << count)).collect::<Vec<_>>();
    for set in &sets {
        for missing_mask in subsets(set.data.len()) {
            let missing = missing_mask.count_ones() as usize;
            if missing > set.recovery.len() {
                continue;
            }
            for kept_mask in subsets(set.recovery.len()) {
                if (kept_mask.count_ones() as usize) < missing {
                    continue;
                }
                let temp_dir = tempfile::tempdir().unwrap();
                let mut paths = Vec::new();
                let mut expected = Vec::new();
                for (index, name) in set.data.iter().enumerate() {
                    let dst = temp_dir.path().join(name);
                    if missing_mask & (1 << index) != 0 {
                        expected.push(dst);
                        continue;
                    }
                    std::fs::copy(fixture(set.directory, name), &dst).unwrap();
                    paths.push(dst);
                }
                for (index, name) in set.recovery.iter().enumerate() {
                    if kept_mask & (1 << index) != 0 {
                        let dst = temp_dir.path().join(name);
                        std::fs::copy(fixture(set.directory, name), &dst).unwrap();
                        paths.push(dst);
                    }
                }
                let options = unrar_rs::RecoveryOptions {
                    output_dir: Some(temp_dir.path().to_path_buf()),
                    overwrite_existing: false,
                    verify_restored: true,
                };
                let case = format!(
                    "{} missing {missing_mask:#b} recovery kept {kept_mask:#b}",
                    set.data[0]
                );
                let report = unrar_rs::restore_volumes_from_paths(&paths, &options)
                    .unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(report.restored_paths, expected, "{case}");
                for path in &expected {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    assert!(
                        std::fs::read(path).unwrap()
                            == std::fs::read(fixture(set.directory, name)).unwrap(),
                        "{case}: {name} differs from RARLAB's volume"
                    );
                }
            }
        }
    }
}

/// Copy the 10+2 RAR5 recovery set into a fresh directory, leaving out the
/// data volumes in `drop`, and return the directory with the copied paths.
fn rar5_recovery_set_without(drop: &[usize]) -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let names = (1..=10)
        .filter(|volume| !drop.contains(volume))
        .map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rar"))
        .chain(["part01", "part02"].map(|rev| format!("rar5_recovery_volumes.{rev}.rev")));
    let paths = names
        .map(|name| {
            let dst = dir.path().join(&name);
            std::fs::copy(fixture("rar5", &name), &dst).unwrap();
            dst
        })
        .collect();
    (dir, paths)
}

fn rar5_volume(dir: &tempfile::TempDir, volume: usize) -> std::path::PathBuf {
    dir.path()
        .join(format!("rar5_recovery_volumes.part{volume:02}.rar"))
}

/// Flip one byte of a present volume, keeping its size.
fn corrupt_in_place(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x5A;
    std::fs::write(path, bytes).unwrap();
}

/// Names in `dir` other than the RAR set's own volumes and backups: a
/// restore must leave no partial files behind.
fn stray_files(dir: &tempfile::TempDir) -> Vec<String> {
    std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.') || name.ends_with(".partial"))
        .collect()
}

/// Restore into `dir`, verifying every rebuilt volume and replacing no
/// file. Nothing in it is particular to RAR5; the RAR3 tests use it too.
fn rar5_restore_options(dir: &tempfile::TempDir) -> unrar_rs::RecoveryOptions {
    unrar_rs::RecoveryOptions {
        output_dir: Some(dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    }
}

/// A missing volume plus a same-size volume with a damaged byte. The decode
/// that trusts the volume's size finds its CRC32 wrong, so the restore falls
/// back to the checked path: the damaged volume becomes `.bad`, both are
/// rebuilt as RARLAB wrote them, and no partial file is left.
#[test]
fn test_rar5_restore_redoes_when_a_same_size_volume_fails_its_crc() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let damaged = rar5_volume(&dir, 3);
    corrupt_in_place(&damaged);
    let damaged_bytes = std::fs::read(&damaged).unwrap();

    let report = unrar_rs::restore_volumes_from_paths(&paths, &rar5_restore_options(&dir)).unwrap();

    assert_eq!(report.missing_volume_numbers, vec![2, 4]);
    assert_eq!(
        report.restored_paths,
        vec![rar5_volume(&dir, 3), rar5_volume(&dir, 5)]
    );
    for volume in [3, 5] {
        let name = format!("rar5_recovery_volumes.part{volume:02}.rar");
        assert!(
            std::fs::read(rar5_volume(&dir, volume)).unwrap()
                == std::fs::read(fixture("rar5", &name)).unwrap(),
            "{name} differs from RARLAB's volume"
        );
    }
    let backup = dir.path().join("rar5_recovery_volumes.part03.rar.bad");
    assert!(std::fs::read(backup).unwrap() == damaged_bytes);
    assert_eq!(stray_files(&dir), Vec::<String>::new());
}

/// A link at a missing volume's name, in a restore that falls back to the
/// checked path and may replace what is there: the link itself is replaced by
/// the rebuilt volume, and the file it names outside the set keeps its bytes.
/// Without `overwrite_existing` the link is refused and left.
#[cfg(unix)]
#[test]
fn test_rar5_checked_restore_does_not_write_through_a_symlinked_output() {
    for overwrite_existing in [true, false] {
        let (dir, paths) = rar5_recovery_set_without(&[1]);
        corrupt_in_place(&rar5_volume(&dir, 3));
        let elsewhere = tempfile::tempdir().unwrap();
        let victim = elsewhere.path().join("victim.bin");
        std::fs::write(&victim, b"keep these bytes").unwrap();
        let output = rar5_volume(&dir, 1);
        std::os::unix::fs::symlink(&victim, &output).unwrap();
        let options = unrar_rs::RecoveryOptions {
            overwrite_existing,
            ..rar5_restore_options(&dir)
        };

        let result = unrar_rs::restore_volumes_from_paths(&paths, &options);

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep these bytes");
        assert_eq!(stray_files(&dir), Vec::<String>::new());
        let file_type = std::fs::symlink_metadata(&output).unwrap().file_type();
        if !overwrite_existing {
            let error = result.expect_err("a taken output name is refused");
            assert!(
                error
                    .to_string()
                    .contains("refusing to overwrite existing restored volume"),
                "{error}"
            );
            assert!(file_type.is_symlink());
            continue;
        }
        let report = result.unwrap();
        assert_eq!(report.missing_volume_numbers, vec![0, 2]);
        assert!(file_type.is_file());
        for volume in [1, 3] {
            let name = format!("rar5_recovery_volumes.part{volume:02}.rar");
            assert!(
                std::fs::read(rar5_volume(&dir, volume)).unwrap()
                    == std::fs::read(fixture("rar5", &name)).unwrap(),
                "{name} differs from RARLAB's volume"
            );
        }
    }
}

/// A missing volume plus two damaged same-size ones is more than two
/// recovery volumes cover. The refusal must match the checked path's: the
/// full count, no `.bad` rename, nothing restored and nothing left behind,
/// even though the decode trusting sizes had already written its outputs.
#[test]
fn test_rar5_restore_refuses_unchanged_when_crc_failures_exceed_recovery() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    for volume in [3, 7] {
        corrupt_in_place(&rar5_volume(&dir, volume));
    }

    let error = unrar_rs::restore_volumes_from_paths(&paths, &rar5_restore_options(&dir))
        .expect_err("three losses exceed two recovery volumes");

    assert!(
        error
            .to_string()
            .contains("insufficient RAR5 recovery volumes: need 3, have 2"),
        "{error}"
    );
    assert!(!rar5_volume(&dir, 5).exists());
    for volume in [3, 7] {
        assert!(rar5_volume(&dir, volume).exists());
        assert!(
            !dir.path()
                .join(format!("rar5_recovery_volumes.part{volume:02}.rar.bad"))
                .exists()
        );
    }
    assert_eq!(stray_files(&dir), Vec::<String>::new());
}

/// A truncated volume is bad by size alone, so the decode trusting the
/// other sizes stands: it is renamed to `.bad` and rebuilt with the missing
/// one, byte for byte, with no partial file left.
#[test]
fn test_rar5_restore_renames_a_short_volume_and_rebuilds_it() {
    let (dir, paths) = rar5_recovery_set_without(&[8]);
    let short = rar5_volume(&dir, 2);
    let bytes = std::fs::read(&short).unwrap();
    std::fs::write(&short, &bytes[..bytes.len() - 100]).unwrap();

    let report = unrar_rs::restore_volumes_from_paths(&paths, &rar5_restore_options(&dir)).unwrap();

    assert_eq!(report.missing_volume_numbers, vec![1, 7]);
    for volume in [2, 8] {
        let name = format!("rar5_recovery_volumes.part{volume:02}.rar");
        assert!(
            std::fs::read(rar5_volume(&dir, volume)).unwrap()
                == std::fs::read(fixture("rar5", &name)).unwrap(),
            "{name} differs from RARLAB's volume"
        );
    }
    assert!(
        dir.path()
            .join("rar5_recovery_volumes.part02.rar.bad")
            .exists()
    );
    assert_eq!(stray_files(&dir), Vec::<String>::new());
}

#[test]
fn test_recovery_restore_is_idempotent_for_complete_sets() {
    let rar5_names = (1..=10)
        .map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rar"))
        .chain([
            "rar5_recovery_volumes.part01.rev".to_string(),
            "rar5_recovery_volumes.part02.rev".to_string(),
        ])
        .collect::<Vec<_>>();
    let rar3_names = (1..=5)
        .map(|volume| format!("rar3_recovery_volumes.part{volume}.rar"))
        .chain([
            "rar3_recovery_volumes.part1.rev".to_string(),
            "rar3_recovery_volumes.part2.rev".to_string(),
        ])
        .collect::<Vec<_>>();

    for (directory, names, format) in [
        ("rar5", rar5_names, unrar_rs::ArchiveFormat::Rar5),
        ("rar4", rar3_names, unrar_rs::ArchiveFormat::Rar4),
    ] {
        let paths = names
            .iter()
            .map(|name| fixture(directory, name))
            .collect::<Vec<_>>();
        let report =
            unrar_rs::restore_volumes_from_paths(&paths, &unrar_rs::RecoveryOptions::default())
                .unwrap();
        assert_eq!(report.format, format);
        assert!(report.missing_volume_numbers.is_empty());
        assert!(report.restored_paths.is_empty());
        assert!(report.used_recovery_paths.is_empty());
    }
}

/// Every file in `dir` by name, with its bytes. A plan must leave it exactly
/// as it found it.
fn dir_snapshot(dir: &tempfile::TempDir) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// The restore did what the plan said it would: the same volumes rebuilt, at
/// the planned output paths, from the usable recovery volumes in slot order
/// (these sets hold one `.rev` per slot).
fn assert_restore_matches_plan(plan: &unrar_rs::RestorePlan, report: &unrar_rs::RecoveryReport) {
    assert_eq!(report.format, plan.format);
    assert_eq!(report.missing_volume_numbers, plan.missing_volume_numbers());
    let planned_outputs = plan
        .missing_volume_numbers()
        .iter()
        .map(|&index| plan.data_volumes[index].output_path.clone())
        .collect::<Vec<_>>();
    assert_eq!(report.restored_paths, planned_outputs);
    let mut usable = plan
        .recovery_volumes
        .iter()
        .filter(|volume| volume.usable)
        .collect::<Vec<_>>();
    usable.sort_by_key(|volume| volume.slot);
    let usable = usable
        .into_iter()
        .map(|volume| volume.path.clone())
        .collect::<Vec<_>>();
    assert_eq!(report.used_recovery_paths, usable);
}

fn rar5_rev(dir: &tempfile::TempDir, volume: usize) -> std::path::PathBuf {
    dir.path()
        .join(format!("rar5_recovery_volumes.part{volume:02}.rev"))
}

/// A data volume plan entry as a tuple, `(index, path, status, output_path,
/// set_aside_path)`. The plan types are `#[non_exhaustive]`, so code outside
/// the crate reads them field by field.
type DataVolumeView = (
    usize,
    Option<std::path::PathBuf>,
    unrar_rs::DataVolumeStatus,
    std::path::PathBuf,
    Option<std::path::PathBuf>,
);

fn data_volume_view(volume: &unrar_rs::DataVolumePlan) -> DataVolumeView {
    (
        volume.index,
        volume.path.clone(),
        volume.status.clone(),
        volume.output_path.clone(),
        volume.set_aside_path.clone(),
    )
}

fn data_volume_views(plan: &unrar_rs::RestorePlan) -> Vec<DataVolumeView> {
    plan.data_volumes.iter().map(data_volume_view).collect()
}

fn valid_data_volume(index: usize, path: std::path::PathBuf) -> DataVolumeView {
    (
        index,
        Some(path.clone()),
        unrar_rs::DataVolumeStatus::Valid,
        path,
        None,
    )
}

/// A recovery volume plan entry as a tuple, `(slot, volume_number, path,
/// status, usable)`.
type RecoveryVolumeView = (
    usize,
    usize,
    std::path::PathBuf,
    unrar_rs::RevTestStatus,
    bool,
);

fn recovery_volume_view(volume: &unrar_rs::RecoveryVolumePlan) -> RecoveryVolumeView {
    (
        volume.slot,
        volume.volume_number,
        volume.path.clone(),
        volume.status.clone(),
        volume.usable,
    )
}

fn recovery_volume_views(plan: &unrar_rs::RestorePlan) -> Vec<RecoveryVolumeView> {
    plan.recovery_volumes
        .iter()
        .map(recovery_volume_view)
        .collect()
}

/// A usable `.rev` in recovery `slot`, volume `volume_number` of its set.
fn usable_rev(slot: usize, volume_number: usize, path: std::path::PathBuf) -> RecoveryVolumeView {
    (slot, volume_number, path, unrar_rs::RevTestStatus::Ok, true)
}

/// A test result as a tuple, `(path, format, status)`.
type RevTestView = (
    std::path::PathBuf,
    Option<unrar_rs::ArchiveFormat>,
    unrar_rs::RevTestStatus,
);

fn rev_test_views(results: &[unrar_rs::RevTestResult]) -> Vec<RevTestView> {
    results
        .iter()
        .map(|result| (result.path.clone(), result.format, result.status.clone()))
        .collect()
}

#[test]
fn test_plan_volume_restore_reports_a_complete_rar5_set_without_writing() {
    let (dir, paths) = rar5_recovery_set_without(&[]);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &rar5_restore_options(&dir)).unwrap();

    assert_eq!(plan.format, unrar_rs::ArchiveFormat::Rar5);
    assert_eq!((plan.data_count, plan.recovery_count), (10, 2));
    assert_eq!(plan.output_dir, dir.path());
    let expected = (1..=10)
        .map(|volume| valid_data_volume(volume - 1, rar5_volume(&dir, volume)))
        .collect::<Vec<_>>();
    assert_eq!(data_volume_views(&plan), expected);
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            usable_rev(0, 10, rar5_rev(&dir, 1)),
            usable_rev(1, 11, rar5_rev(&dir, 2))
        ]
    );
    assert_eq!(plan.missing_volume_numbers(), Vec::<usize>::new());
    assert_eq!(plan.needed(), 0);
    assert_eq!(plan.usable_recovery_count(), 2);
    assert!(plan.is_complete());
    assert!(plan.is_sufficient());
    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(stray_files(&dir), Vec::<String>::new());
}

/// A missing volume and a same-size one with a damaged byte. The plan names
/// both, sets the damaged one aside under `.bad` because it sits at its own
/// output name, and writes nothing; the restore then rebuilds exactly those
/// volumes at exactly those paths.
#[test]
fn test_plan_volume_restore_predicts_the_rar5_restore_of_a_missing_and_a_damaged_volume() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let damaged = rar5_volume(&dir, 3);
    corrupt_in_place(&damaged);
    let damaged_bytes = std::fs::read(&damaged).unwrap();
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.missing_volume_numbers(), vec![2, 4]);
    assert_eq!(plan.needed(), 2);
    assert_eq!(plan.usable_recovery_count(), 2);
    assert!(!plan.is_complete());
    assert!(plan.is_sufficient());
    let bad = dir.path().join("rar5_recovery_volumes.part03.rar.bad");
    assert_eq!(
        data_volume_view(&plan.data_volumes[2]),
        (
            2,
            Some(damaged.clone()),
            unrar_rs::DataVolumeStatus::CrcMismatch,
            damaged.clone(),
            Some(bad.clone()),
        )
    );
    assert_eq!(
        data_volume_view(&plan.data_volumes[4]),
        (
            4,
            None,
            unrar_rs::DataVolumeStatus::Missing,
            rar5_volume(&dir, 5),
            None,
        )
    );
    for volume in [1, 2, 4, 6, 7, 8, 9, 10] {
        assert_eq!(
            data_volume_view(&plan.data_volumes[volume - 1]),
            valid_data_volume(volume - 1, rar5_volume(&dir, volume))
        );
    }

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(std::fs::read(&bad).unwrap() == damaged_bytes);
    for volume in [3, 5] {
        let name = format!("rar5_recovery_volumes.part{volume:02}.rar");
        assert!(
            std::fs::read(rar5_volume(&dir, volume)).unwrap()
                == std::fs::read(fixture("rar5", &name)).unwrap(),
            "{name} differs from RARLAB's volume"
        );
    }
}

/// Three losses against two recovery volumes. The plan reports the shortfall
/// with the counts instead of failing, writes nothing, and the restore's
/// refusal carries the same counts.
#[test]
fn test_plan_volume_restore_reports_an_insufficient_rar5_set_without_failing() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    for volume in [3, 7] {
        corrupt_in_place(&rar5_volume(&dir, volume));
    }
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.missing_volume_numbers(), vec![2, 4, 6]);
    assert_eq!(plan.needed(), 3);
    assert_eq!(plan.usable_recovery_count(), 2);
    assert!(!plan.is_sufficient());

    let error = unrar_rs::restore_volumes_from_paths(&paths, &options)
        .expect_err("three losses exceed two recovery volumes");
    assert!(
        error.to_string().contains(&format!(
            "insufficient RAR5 recovery volumes: need {}, have {}",
            plan.needed(),
            plan.usable_recovery_count()
        )),
        "{error}"
    );
    assert_eq!(dir_snapshot(&dir), before);
}

/// A truncated volume is reported by its size against the `.rev` table, with
/// both lengths, and the restore rebuilds it where the plan said.
#[test]
fn test_plan_volume_restore_reports_a_short_rar5_volume_by_size() {
    let (dir, paths) = rar5_recovery_set_without(&[]);
    let short = rar5_volume(&dir, 2);
    let bytes = std::fs::read(&short).unwrap();
    std::fs::write(&short, &bytes[..bytes.len() - 100]).unwrap();
    let options = rar5_restore_options(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(
        plan.data_volumes[1].status,
        unrar_rs::DataVolumeStatus::WrongSize {
            expected: bytes.len() as u64,
            actual: bytes.len() as u64 - 100,
        }
    );
    assert_eq!(
        plan.data_volumes[1].set_aside_path,
        Some(dir.path().join("rar5_recovery_volumes.part02.rar.bad"))
    );
    assert_eq!(plan.missing_volume_numbers(), vec![1]);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(std::fs::read(&short).unwrap() == bytes);
}

/// With an output directory that does not exist yet, the plan names outputs
/// inside it without creating it. A damaged volume is not at its output name
/// there, so it has no `.bad` name: the restore leaves it where it is.
#[test]
fn test_plan_volume_restore_creates_no_output_directory() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let damaged = rar5_volume(&dir, 3);
    corrupt_in_place(&damaged);
    let damaged_bytes = std::fs::read(&damaged).unwrap();
    let out = dir.path().join("restored");
    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(out.clone()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert!(!out.exists());
    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.output_dir, out);
    assert_eq!(plan.missing_volume_numbers(), vec![2, 4]);
    assert_eq!(
        plan.data_volumes[2].output_path,
        out.join("rar5_recovery_volumes.part03.rar")
    );
    assert_eq!(plan.data_volumes[2].path, Some(damaged.clone()));
    assert_eq!(plan.data_volumes[2].set_aside_path, None);
    assert_eq!(
        plan.data_volumes[4].output_path,
        out.join("rar5_recovery_volumes.part05.rar")
    );

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(std::fs::read(&damaged).unwrap() == damaged_bytes);
    assert!(
        !dir.path()
            .join("rar5_recovery_volumes.part03.rar.bad")
            .exists()
    );
}

/// The `-hp` set, whose volume numbers sit behind the header encryption: the
/// plan places each volume by its name, as the restore does, and the
/// removed one is the only one to rebuild.
#[test]
fn test_plan_volume_restore_places_header_encrypted_rar5_volumes_by_name() {
    if !fixture("rar5", "rar5_hp_recovery_volumes.part1.rev").exists() {
        eprintln!("skipping test: rar57 rar5_hp_recovery_volumes fixtures not present");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let present = [
        "rar5_hp_recovery_volumes.part1.rar",
        "rar5_hp_recovery_volumes.part2.rar",
        "rar5_hp_recovery_volumes.part4.rar",
        "rar5_hp_recovery_volumes.part5.rar",
        "rar5_hp_recovery_volumes.part1.rev",
        "rar5_hp_recovery_volumes.part2.rev",
    ];
    let mut paths = Vec::new();
    for name in present {
        let dst = dir.path().join(name);
        std::fs::copy(fixture("rar5", name), &dst).unwrap();
        paths.push(dst);
    }
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.format, unrar_rs::ArchiveFormat::Rar5);
    assert_eq!((plan.data_count, plan.recovery_count), (5, 2));
    let hp_volume = |volume: usize| {
        dir.path()
            .join(format!("rar5_hp_recovery_volumes.part{volume}.rar"))
    };
    for volume in [1, 2, 4, 5] {
        assert_eq!(
            data_volume_view(&plan.data_volumes[volume - 1]),
            valid_data_volume(volume - 1, hp_volume(volume))
        );
    }
    assert_eq!(
        data_volume_view(&plan.data_volumes[2]),
        (
            2,
            None,
            unrar_rs::DataVolumeStatus::Missing,
            hp_volume(3),
            None,
        )
    );
    assert_eq!(plan.usable_recovery_count(), 2);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(
        std::fs::read(hp_volume(3)).unwrap()
            == std::fs::read(fixture("rar5", "rar5_hp_recovery_volumes.part3.rar")).unwrap()
    );
}

/// Copy the 5+2 RAR3 recovery set into a fresh directory, leaving out the
/// data volumes in `drop`, and return the directory with the copied paths.
fn rar3_recovery_set_without(drop: &[usize]) -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let names = (1..=5)
        .filter(|volume| !drop.contains(volume))
        .map(|volume| format!("rar3_recovery_volumes.part{volume}.rar"))
        .chain([1, 2].map(|rev| format!("rar3_recovery_volumes.part{rev}.rev")));
    let paths = names
        .map(|name| {
            let dst = dir.path().join(&name);
            std::fs::copy(fixture("rar4", &name), &dst).unwrap();
            dst
        })
        .collect();
    (dir, paths)
}

fn rar3_volume(dir: &tempfile::TempDir, volume: usize) -> std::path::PathBuf {
    dir.path()
        .join(format!("rar3_recovery_volumes.part{volume}.rar"))
}

/// A RAR3 data volume is judged by its headers and by the data CRC32 in its
/// end-of-archive header. RAR 3.x writes that CRC into every volume of a
/// multivolume set, so a volume with one damaged byte is `CrcMismatch`, not
/// `Valid`, and the plan names it for rebuilding as it names a missing one.
/// The restore then rebuilds exactly those volumes at exactly those paths.
#[test]
fn test_plan_volume_restore_predicts_the_rar3_restore() {
    let options = |dir: &tempfile::TempDir| unrar_rs::RecoveryOptions {
        output_dir: Some(dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let revs = |dir: &tempfile::TempDir| {
        vec![
            usable_rev(0, 5, dir.path().join("rar3_recovery_volumes.part1.rev")),
            usable_rev(1, 6, dir.path().join("rar3_recovery_volumes.part2.rev")),
        ]
    };

    let (dir, paths) = rar3_recovery_set_without(&[3]);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options(&dir)).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.format, unrar_rs::ArchiveFormat::Rar4);
    assert_eq!((plan.data_count, plan.recovery_count), (5, 2));
    assert_eq!(
        data_volume_view(&plan.data_volumes[2]),
        (
            2,
            None,
            unrar_rs::DataVolumeStatus::Missing,
            rar3_volume(&dir, 3),
            None,
        )
    );
    for volume in [1, 2, 4, 5] {
        assert_eq!(
            data_volume_view(&plan.data_volumes[volume - 1]),
            valid_data_volume(volume - 1, rar3_volume(&dir, volume))
        );
    }
    assert_eq!(recovery_volume_views(&plan), revs(&dir));
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options(&dir)).unwrap();

    assert_restore_matches_plan(&plan, &report);

    let (dir, paths) = rar3_recovery_set_without(&[]);
    let damaged = rar3_volume(&dir, 2);
    corrupt_in_place(&damaged);
    let damaged_bytes = std::fs::read(&damaged).unwrap();
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options(&dir)).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    let bad = dir.path().join("rar3_recovery_volumes.part2.rar.bad");
    assert_eq!(
        data_volume_view(&plan.data_volumes[1]),
        (
            1,
            Some(damaged.clone()),
            unrar_rs::DataVolumeStatus::CrcMismatch,
            damaged.clone(),
            Some(bad.clone()),
        )
    );
    assert_eq!(plan.missing_volume_numbers(), vec![1]);
    assert_eq!(recovery_volume_views(&plan), revs(&dir));
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options(&dir)).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(std::fs::read(&bad).unwrap() == damaged_bytes);
    assert!(
        std::fs::read(&damaged).unwrap()
            == std::fs::read(fixture("rar4", "rar3_recovery_volumes.part2.rar")).unwrap()
    );
}

/// A `.rev` whose payload fails its CRC32 is listed, unusable, in its slot;
/// the other one covers the single loss, and the restore uses only that one.
#[test]
fn test_plan_volume_restore_marks_a_damaged_rev_unusable() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let damaged = rar5_rev(&dir, 2);
    corrupt_in_place(&damaged);
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(plan.recovery_volumes.len(), 2);
    assert_eq!(
        recovery_volume_view(&plan.recovery_volumes[0]),
        usable_rev(0, 10, rar5_rev(&dir, 1))
    );
    let unusable = &plan.recovery_volumes[1];
    assert_eq!(
        (unusable.slot, unusable.volume_number, &unusable.path),
        (1, 11, &damaged)
    );
    assert!(!unusable.usable);
    assert!(
        matches!(
            unusable.status,
            unrar_rs::RevTestStatus::CrcMismatch { expected, actual } if expected != actual
        ),
        "{:?}",
        unusable.status
    );
    assert_eq!(plan.usable_recovery_count(), 1);
    assert_eq!(plan.missing_volume_numbers(), vec![4]);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert_eq!(report.used_recovery_paths, vec![rar5_rev(&dir, 1)]);
}

#[test]
fn test_recovery_volumes_reports_every_fixture_rev_ok() {
    use unrar_rs::ArchiveFormat::{Rar4, Rar5};
    let mut cases = vec![
        ("rar5", "rar5_recovery_volumes.part01.rev", Rar5),
        ("rar5", "rar5_recovery_volumes.part02.rev", Rar5),
        ("rar4", "rar3_recovery_volumes.part1.rev", Rar4),
        ("rar4", "rar3_recovery_volumes.part2.rev", Rar4),
        ("rar4", "rar3_recovery_volumes_large.part1.rev", Rar4),
        ("rar4", "rar3_recovery_volumes_large.part2.rev", Rar4),
    ];
    if fixture("rar5", "rar5_hp_recovery_volumes.part1.rev").exists() {
        cases.push(("rar5", "rar5_hp_recovery_volumes.part1.rev", Rar5));
        cases.push(("rar5", "rar5_hp_recovery_volumes.part2.rev", Rar5));
    } else {
        eprintln!("skipping the -hp revs: rar57 rar5_hp_recovery_volumes fixtures not present");
    }
    let paths = cases
        .iter()
        .map(|(directory, name, _)| fixture(directory, name))
        .collect::<Vec<_>>();

    let results = unrar_rs::test_recovery_volumes(&paths).unwrap();

    let expected = cases
        .iter()
        .zip(&paths)
        .map(|((_, _, format), path)| (path.clone(), Some(*format), unrar_rs::RevTestStatus::Ok))
        .collect::<Vec<_>>();
    assert_eq!(rev_test_views(&results), expected);
}

/// One result per path, in order, for damaged recovery volumes and for paths
/// that are not recovery volumes at all. A damaged payload reports both
/// CRC32s: the one the volume states and the one its bytes hash to.
#[test]
fn test_recovery_volumes_classifies_damaged_and_foreign_paths() {
    let dir = tempfile::tempdir().unwrap();
    let copy = |directory: &str, name: &str| {
        let dst = dir.path().join(name);
        std::fs::copy(fixture(directory, name), &dst).unwrap();
        dst
    };

    // RAR5: the payload starts after the 16-byte prefix and the header size
    // it states, and the header's CRC32 is the intact payload's.
    let rar5 = copy("rar5", "rar5_recovery_volumes.part01.rev");
    let intact = std::fs::read(&rar5).unwrap();
    let data_offset = 16 + u32::from_le_bytes(intact[12..16].try_into().unwrap()) as usize;
    corrupt_in_place(&rar5);
    let damaged = std::fs::read(&rar5).unwrap();
    let rar5_crcs = (
        crc32fast::hash(&intact[data_offset..]),
        crc32fast::hash(&damaged[data_offset..]),
    );

    // RAR3: the CRC32 is the last four bytes, over everything before them.
    let rar3 = copy("rar4", "rar3_recovery_volumes.part1.rev");
    corrupt_in_place(&rar3);
    let damaged = std::fs::read(&rar3).unwrap();
    let (covered, stated) = damaged.split_at(damaged.len() - 4);
    let rar3_crcs = (
        u32::from_le_bytes(stated.try_into().unwrap()),
        crc32fast::hash(covered),
    );

    // Cut inside the RAR5 header, after the prefix.
    let truncated = copy("rar5", "rar5_recovery_volumes.part02.rev");
    let bytes = std::fs::read(&truncated).unwrap();
    std::fs::write(&truncated, &bytes[..20]).unwrap();

    let data = copy("rar5", "rar5_recovery_volumes.part01.rar");
    let gone = dir.path().join("rar5_recovery_volumes.part03.rev");
    // A RAR 3.0 name states the set and the format carries no checksum, so
    // the file's contents cannot be tested.
    let old_style = dir.path().join("set_5_2_1.rev");
    std::fs::write(&old_style, b"").unwrap();

    let paths = vec![
        rar5.clone(),
        rar3.clone(),
        truncated.clone(),
        data.clone(),
        gone.clone(),
        old_style.clone(),
    ];
    let results = unrar_rs::test_recovery_volumes(&paths).unwrap();

    assert_ne!(rar5_crcs.0, rar5_crcs.1);
    assert_ne!(rar3_crcs.0, rar3_crcs.1);
    let result = |path: &std::path::PathBuf, format, status| (path.clone(), format, status);
    assert_eq!(
        rev_test_views(&results),
        vec![
            result(
                &rar5,
                Some(unrar_rs::ArchiveFormat::Rar5),
                unrar_rs::RevTestStatus::CrcMismatch {
                    expected: rar5_crcs.0,
                    actual: rar5_crcs.1,
                },
            ),
            result(
                &rar3,
                Some(unrar_rs::ArchiveFormat::Rar4),
                unrar_rs::RevTestStatus::CrcMismatch {
                    expected: rar3_crcs.0,
                    actual: rar3_crcs.1,
                },
            ),
            result(&truncated, None, unrar_rs::RevTestStatus::InvalidHeader),
            result(&data, None, unrar_rs::RevTestStatus::NotRecoveryVolume),
            result(&gone, None, unrar_rs::RevTestStatus::Missing),
            result(
                &old_style,
                Some(unrar_rs::ArchiveFormat::Rar4),
                unrar_rs::RevTestStatus::Unverifiable,
            ),
        ]
    );
    assert!(!gone.exists());
}

/// Copy fixture `directory`/`name` into `dir` as `as_name`.
fn copy_fixture_as(
    dir: &std::path::Path,
    directory: &str,
    name: &str,
    as_name: &str,
) -> std::path::PathBuf {
    let dst = dir.join(as_name);
    std::fs::copy(fixture(directory, name), &dst).unwrap();
    dst
}

/// The RAR5 set (`"rar5"`) or the RAR3 one (`"rar4"`), as
/// [`rar5_recovery_set_without`] and [`rar3_recovery_set_without`] copy them.
fn recovery_set_without(
    directory: &str,
    drop: &[usize],
) -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
    match directory {
        "rar5" => rar5_recovery_set_without(drop),
        _ => rar3_recovery_set_without(drop),
    }
}

/// Plan and restore both refuse `paths`, with the same error, which says
/// `needle`, and leave every file in `dirs` as they found it. The restore
/// writes to the first of `dirs`.
fn assert_plan_and_restore_refuse(
    dirs: &[&tempfile::TempDir],
    paths: &[std::path::PathBuf],
    needle: &str,
) {
    let options = rar5_restore_options(dirs[0]);
    let snapshots = || dirs.iter().map(|dir| dir_snapshot(dir)).collect::<Vec<_>>();
    let before = snapshots();

    let planned = unrar_rs::plan_volume_restore(paths, &options)
        .expect_err("the plan refuses the paths")
        .to_string();
    let restored = unrar_rs::restore_volumes_from_paths(paths, &options)
        .expect_err("the restore refuses the paths")
        .to_string();

    assert_eq!(planned, restored);
    assert!(
        planned.contains(needle),
        "{planned}\ndoes not say\n{needle}"
    );
    assert!(snapshots() == before, "the refusal changed a file");
}

/// Set the volume number a RAR5 `.rev`'s header states, and the header's
/// CRC32 to match, so the header still reads.
fn set_rar5_rev_number(bytes: &mut [u8], number: u16) {
    // The signature, the header's CRC32 and its size come first; the CRC32
    // covers the size and the header. The header starts with its version,
    // then the data count, the recovery count and this volume's number,
    // two bytes each.
    let size = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    bytes[21..23].copy_from_slice(&number.to_le_bytes());
    let crc = crc32fast::hash(&bytes[12..16 + size]);
    bytes[8..12].copy_from_slice(&crc.to_le_bytes());
}

/// Set the length a RAR5 `.rev`'s data volume table gives zero-based data
/// volume `index`, and the header's CRC32 to match, so the header still
/// reads.
fn set_rar5_rev_volume_size(bytes: &mut [u8], index: usize, len: u64) {
    // The table follows the header's fixed fields at byte 27: for each data
    // volume its length, eight bytes, then its CRC32.
    let size = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let at = 27 + 12 * index;
    bytes[at..at + 8].copy_from_slice(&len.to_le_bytes());
    let crc = crc32fast::hash(&bytes[12..16 + size]);
    bytes[8..12].copy_from_slice(&crc.to_le_bytes());
}

/// A RAR5 table, under a header CRC32 that matches, that gives a data
/// volume more bytes than the `.rev`s' recovery data holds is not the set's:
/// plan and restore refuse it, naming the `.rev`, the volume and both
/// lengths, and write nothing.
#[test]
fn test_recovery_refuses_a_rar5_table_longer_than_the_recovery_data() {
    let (dir, paths) = rar5_recovery_set_without(&[10]);
    for rev in ["part01", "part02"] {
        let path = dir.path().join(format!("rar5_recovery_volumes.{rev}.rev"));
        let mut bytes = std::fs::read(&path).unwrap();
        set_rar5_rev_volume_size(&mut bytes, 9, 4 << 20);
        std::fs::write(&path, bytes).unwrap();
    }
    assert_plan_and_restore_refuse(
        &[&dir],
        &paths,
        &format!(
            "RAR5 recovery volume {} carries 1024 bytes of recovery data, fewer than the 4194304 bytes the set's table gives data volume 10",
            dir.path()
                .join("rar5_recovery_volumes.part01.rev")
                .display()
        ),
    );
}

/// A given path that is not named as one of the set's volumes is refused by
/// the plan and the restore alike, naming the path and the volume the set's
/// name came from: another set's volume, an archive that is no volume at
/// all, and another set's `.rev`, in both formats. Nothing is renamed or
/// written.
#[test]
fn test_recovery_refuses_a_given_path_not_named_as_the_sets() {
    for (directory, name, as_name) in [
        (
            "rar5",
            "rar5_mv_solid_pair.part02.rar",
            "rar5_mv_solid_pair.part02.rar",
        ),
        (
            "rar5",
            "rar5_recovery_volumes.part02.rev",
            "other_set.part02.rev",
        ),
        ("rar4", "rar4_store.rar", "rar4_store.rar"),
        (
            "rar4",
            "rar4_tiny_volumes.part2.rar",
            "rar4_tiny_volumes.part2.rar",
        ),
        (
            "rar4",
            "rar3_recovery_volumes_large.part1.rev",
            "rar3_recovery_volumes_large.part1.rev",
        ),
    ] {
        let missing = if directory == "rar5" { 5 } else { 3 };
        let (dir, mut paths) = recovery_set_without(directory, &[missing]);
        let set_name = paths[0].clone();
        let other = tempfile::tempdir().unwrap();
        let foreign = copy_fixture_as(other.path(), directory, name, as_name);
        paths.push(foreign.clone());

        assert_plan_and_restore_refuse(
            &[&dir, &other],
            &paths,
            &format!(
                "{} is not named as a volume of the recovery set of {}",
                foreign.display(),
                set_name.display()
            ),
        );
    }
}

/// Beside the given paths, only files named in the set's numbering are its
/// volumes. A copy of volume 3 whose name prints the number at another
/// width is passed over and left as it is, and volume 3 is rebuilt at its
/// own name; given, the same copy is refused. A second file for a volume
/// the set already has, from another directory, is refused naming both, for
/// a data volume and a `.rev` in both formats, while the same file reached
/// by a second name is taken once.
#[test]
fn test_recovery_takes_only_the_sets_numbering_and_one_file_per_volume() {
    for (directory, own_name, other_width) in [
        (
            "rar5",
            "rar5_recovery_volumes.part03.rar",
            "rar5_recovery_volumes.part3.rar",
        ),
        (
            "rar4",
            "rar3_recovery_volumes.part3.rar",
            "rar3_recovery_volumes.part03.rar",
        ),
    ] {
        let (dir, mut paths) = recovery_set_without(directory, &[3]);
        let stray = copy_fixture_as(dir.path(), directory, own_name, other_width);
        let own = dir.path().join(own_name);
        let original = std::fs::read(fixture(directory, own_name)).unwrap();
        let options = rar5_restore_options(&dir);

        let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

        assert_eq!(
            data_volume_view(&plan.data_volumes[2]),
            (
                2,
                None,
                unrar_rs::DataVolumeStatus::Missing,
                own.clone(),
                None,
            ),
            "{other_width}"
        );
        assert_eq!(plan.missing_volume_numbers(), vec![2]);

        let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

        assert_restore_matches_plan(&plan, &report);
        assert!(
            std::fs::read(&own).unwrap() == original,
            "{own_name} differs from RARLAB's volume"
        );
        assert!(
            std::fs::read(&stray).unwrap() == original,
            "{other_width} was changed"
        );
        assert!(!dir.path().join(format!("{other_width}.bad")).exists());
        assert_eq!(stray_files(&dir), Vec::<String>::new());

        paths.push(stray.clone());
        assert_plan_and_restore_refuse(
            &[&dir],
            &paths,
            &format!(
                "{} is not named as a volume of the recovery set of {}",
                stray.display(),
                paths[0].display()
            ),
        );
    }

    for (directory, data_name, rev_name) in [
        (
            "rar5",
            "rar5_recovery_volumes.part04.rar",
            "rar5_recovery_volumes.part02.rev",
        ),
        (
            "rar4",
            "rar3_recovery_volumes.part4.rar",
            "rar3_recovery_volumes.part2.rev",
        ),
    ] {
        let (dir, paths) = recovery_set_without(directory, &[3]);
        for (name, volume) in [
            (data_name, "data volume 4"),
            (rev_name, "recovery volume 2"),
        ] {
            let elsewhere = tempfile::tempdir().unwrap();
            let second = copy_fixture_as(elsewhere.path(), directory, name, name);
            let mut given = paths.clone();
            given.push(second.clone());

            assert_plan_and_restore_refuse(
                &[&dir, &elsewhere],
                &given,
                &format!(
                    "{} and {} both claim {volume} of the recovery set",
                    dir.path().join(name).display(),
                    second.display()
                ),
            );
        }

        #[cfg(unix)]
        {
            let elsewhere = tempfile::tempdir().unwrap();
            let alias = elsewhere.path().join(data_name);
            std::os::unix::fs::symlink(dir.path().join(data_name), &alias).unwrap();
            let mut given = paths.clone();
            given.push(alias);

            let plan = unrar_rs::plan_volume_restore(&given, &rar5_restore_options(&dir)).unwrap();

            assert_eq!(
                data_volume_view(&plan.data_volumes[3]),
                valid_data_volume(3, dir.path().join(data_name))
            );
            assert_eq!(plan.missing_volume_numbers(), vec![2]);
        }
    }
}

/// A RAR3 volume cut short inside its main header, its file header, its
/// packed data, or its end-of-archive header, and one whose end-of-archive
/// header numbers it as another volume, are invalid where they stand: the
/// plan names each with its path, and the restore, verifying what it
/// rebuilds, sets it aside as `.bad`, rebuilds it as RARLAB wrote it and
/// leaves nothing else behind.
#[test]
fn test_rar3_restore_rebuilds_cut_short_and_misnumbered_volumes() {
    let original = std::fs::read(fixture("rar4", "rar3_recovery_volumes.part2.rar")).unwrap();
    let fourth = std::fs::read(fixture("rar4", "rar3_recovery_volumes.part4.rar")).unwrap();
    // The main header is at 7, the file header at 20 with its data from 68,
    // and the end-of-archive header at 1004: seven bytes of type, flags and
    // size, then the data CRC32, the volume number and reserved bytes.
    let mut damages = [10, 40, 500, 1007, 1012, 1016, 1020]
        .map(|len| (format!("cut at {len}"), original[..len].to_vec()))
        .to_vec();
    damages.push(("volume 4 at volume 2's name".to_string(), fourth));

    for (case, damaged_bytes) in damages {
        let (dir, paths) = rar3_recovery_set_without(&[]);
        let damaged = rar3_volume(&dir, 2);
        std::fs::write(&damaged, &damaged_bytes).unwrap();
        let options = rar5_restore_options(&dir);
        let before = dir_snapshot(&dir);

        let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

        assert!(
            dir_snapshot(&dir) == before,
            "{case}: the plan changed a file"
        );
        let bad = dir.path().join("rar3_recovery_volumes.part2.rar.bad");
        assert_eq!(
            data_volume_view(&plan.data_volumes[1]),
            (
                1,
                Some(damaged.clone()),
                unrar_rs::DataVolumeStatus::InvalidHeaders,
                damaged.clone(),
                Some(bad.clone()),
            ),
            "{case}"
        );
        assert_eq!(plan.missing_volume_numbers(), vec![1], "{case}");
        assert!(plan.is_sufficient(), "{case}");

        let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

        assert_restore_matches_plan(&plan, &report);
        assert!(
            std::fs::read(&damaged).unwrap() == original,
            "{case}: the rebuilt volume differs from RARLAB's"
        );
        assert!(
            std::fs::read(&bad).unwrap() == damaged_bytes,
            "{case}: the .bad file is not the damaged volume"
        );
        assert_eq!(stray_files(&dir), Vec::<String>::new(), "{case}");
    }
}

/// With `verify_restored`, each rebuilt RAR3 volume is judged as a data
/// volume in its slot is, before anything is moved. Volume 3 rebuilt from a
/// `.rev` whose recovery data has a damaged byte, under a footer CRC32
/// recomputed to match, fails its data CRC32: the restore refuses it, and
/// installs, renames and leaves behind nothing. Without the check, the same
/// restore installs the wrong bytes.
#[test]
fn test_rar3_restore_verifies_rebuilt_volumes_before_installing_them() {
    let (dir, mut paths) = rar3_recovery_set_without(&[3]);
    let dropped = dir.path().join("rar3_recovery_volumes.part2.rev");
    std::fs::remove_file(&dropped).unwrap();
    paths.retain(|path| *path != dropped);
    let rev = dir.path().join("rar3_recovery_volumes.part1.rev");
    corrupt_in_place(&rev);
    let mut bytes = std::fs::read(&rev).unwrap();
    let covered = bytes.len() - 4;
    let crc = crc32fast::hash(&bytes[..covered]);
    bytes[covered..].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&rev, &bytes).unwrap();
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(
        recovery_volume_views(&plan),
        vec![usable_rev(0, 5, rev.clone())]
    );
    assert_eq!(plan.missing_volume_numbers(), vec![2]);
    assert!(plan.is_sufficient());

    let error = unrar_rs::restore_volumes_from_paths(&paths, &options)
        .expect_err("the rebuilt volume fails its data CRC32");

    let output = rar3_volume(&dir, 3);
    assert!(
        error.to_string().contains(&format!(
            "restored RAR3 volume {} failed verification (CrcMismatch)",
            output.display()
        )),
        "{error}"
    );
    assert!(
        dir_snapshot(&dir) == before,
        "the refused restore changed a file"
    );

    let unchecked = unrar_rs::RecoveryOptions {
        verify_restored: false,
        ..options
    };
    let report = unrar_rs::restore_volumes_from_paths(&paths, &unchecked).unwrap();

    assert_eq!(report.restored_paths, vec![output.clone()]);
    assert!(
        std::fs::read(&output).unwrap()
            != std::fs::read(fixture("rar4", "rar3_recovery_volumes.part3.rar")).unwrap()
    );
}

/// A restore checks every `.bad` name it would move a damaged volume to
/// before it moves the first one, so one that stops on a taken name leaves
/// every volume where it was, and nothing else behind.
#[test]
fn test_rar3_restore_refuses_a_taken_backup_before_moving_any_volume() {
    let (dir, paths) = rar3_recovery_set_without(&[]);
    corrupt_in_place(&rar3_volume(&dir, 2));
    corrupt_in_place(&rar3_volume(&dir, 3));
    let taken = dir.path().join("rar3_recovery_volumes.part3.rar.bad");
    std::fs::write(&taken, b"an earlier backup").unwrap();
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();
    assert_eq!(plan.missing_volume_numbers(), vec![1, 2]);
    assert!(plan.is_sufficient());

    let error = unrar_rs::restore_volumes_from_paths(&paths, &options)
        .expect_err("the third volume's backup name is taken");

    assert!(
        error.to_string().contains(&format!(
            "refusing to overwrite existing bad-volume backup {}",
            taken.display()
        )),
        "{error}"
    );
    assert!(
        dir_snapshot(&dir) == before,
        "the refused restore changed a file"
    );
}

/// [`test_rar3_restore_refuses_a_taken_backup_before_moving_any_volume`]
/// for a RAR5 set.
#[test]
fn test_rar5_restore_refuses_a_taken_backup_before_moving_any_volume() {
    let (dir, paths) = rar5_recovery_set_without(&[]);
    corrupt_in_place(&rar5_volume(&dir, 3));
    corrupt_in_place(&rar5_volume(&dir, 7));
    let taken = dir.path().join("rar5_recovery_volumes.part07.rar.bad");
    std::fs::write(&taken, b"an earlier backup").unwrap();
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();
    assert_eq!(plan.missing_volume_numbers(), vec![2, 6]);
    assert!(plan.is_sufficient());

    let error = unrar_rs::restore_volumes_from_paths(&paths, &options)
        .expect_err("the seventh volume's backup name is taken");

    assert!(
        error.to_string().contains(&format!(
            "refusing to overwrite existing bad-volume backup {}",
            taken.display()
        )),
        "{error}"
    );
    assert!(
        dir_snapshot(&dir) == before,
        "the refused restore changed a file"
    );
}

/// A RAR3 header whose CRC16 fails is damage, whatever the volume's data
/// CRC says: the volume is `InvalidHeaders`, never input to a rebuild, and
/// is rebuilt itself. The byte flipped here is the low byte of the main
/// header's CRC16, right after the 7-byte signature.
#[test]
fn test_rar3_volume_with_a_failed_header_crc16_is_invalid() {
    let (dir, paths) = rar3_recovery_set_without(&[]);
    let volume = rar3_volume(&dir, 2);
    let mut bytes = std::fs::read(&volume).unwrap();
    bytes[7] ^= 0xFF;
    std::fs::write(&volume, &bytes).unwrap();
    let options = rar5_restore_options(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();
    assert_eq!(
        plan.data_volumes[1].status,
        unrar_rs::DataVolumeStatus::InvalidHeaders
    );
    assert_eq!(plan.missing_volume_numbers(), vec![1]);

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();
    assert_eq!(report.restored_paths, vec![volume.clone()]);
    assert_eq!(
        std::fs::read(&volume).unwrap(),
        std::fs::read(fixture("rar4", "rar3_recovery_volumes.part2.rar")).unwrap()
    );
}

/// A first volume whose main header is zeroed cannot name the set, so the
/// naming comes from the next volume that can, as reference UnRAR takes it
/// from the first volume it opens. The first volume is rebuilt at its own
/// name, its damaged bytes kept as `.bad`, and the missing third one at the
/// name the naming gives it.
#[test]
fn test_rar3_restore_takes_the_naming_from_a_later_volume() {
    let (dir, paths) = rar3_recovery_set_without(&[3]);
    let first = rar3_volume(&dir, 1);
    let mut damaged_bytes = std::fs::read(&first).unwrap();
    // The main header, between the signature and the file header.
    damaged_bytes[7..20].fill(0);
    std::fs::write(&first, &damaged_bytes).unwrap();
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert!(dir_snapshot(&dir) == before, "the plan changed a file");
    let bad = dir.path().join("rar3_recovery_volumes.part1.rar.bad");
    assert_eq!(
        data_volume_view(&plan.data_volumes[0]),
        (
            0,
            Some(first.clone()),
            unrar_rs::DataVolumeStatus::InvalidHeaders,
            first.clone(),
            Some(bad.clone()),
        )
    );
    assert_eq!(
        data_volume_view(&plan.data_volumes[2]),
        (
            2,
            None,
            unrar_rs::DataVolumeStatus::Missing,
            rar3_volume(&dir, 3),
            None,
        )
    );
    assert_eq!(plan.missing_volume_numbers(), vec![0, 2]);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    for volume in [1, 3] {
        let name = format!("rar3_recovery_volumes.part{volume}.rar");
        assert!(
            std::fs::read(rar3_volume(&dir, volume)).unwrap()
                == std::fs::read(fixture("rar4", &name)).unwrap(),
            "{name} differs from RARLAB's volume"
        );
    }
    assert!(std::fs::read(&bad).unwrap() == damaged_bytes);
    assert_eq!(stray_files(&dir), Vec::<String>::new());
}

/// RAR5 data volumes are placed by the number their names print, as
/// reference UnRAR places them, without reading their headers. One whose
/// headers are zeroed and one too short to hold any are judged, like any
/// other, by size and CRC32 against the `.rev` table, then set aside as
/// `.bad` and rebuilt.
#[test]
fn test_rar5_restore_places_unreadable_volumes_by_name() {
    let size = std::fs::metadata(fixture("rar5", "rar5_recovery_volumes.part07.rar"))
        .unwrap()
        .len();
    for (volume, status) in [
        (3, unrar_rs::DataVolumeStatus::CrcMismatch),
        (
            7,
            unrar_rs::DataVolumeStatus::WrongSize {
                expected: size,
                actual: 3,
            },
        ),
    ] {
        let (dir, paths) = rar5_recovery_set_without(&[5]);
        let damaged = rar5_volume(&dir, volume);
        let original = std::fs::read(&damaged).unwrap();
        let mut damaged_bytes = original.clone();
        if volume == 3 {
            damaged_bytes[..64].fill(0);
        } else {
            damaged_bytes.truncate(3);
        }
        std::fs::write(&damaged, &damaged_bytes).unwrap();
        let options = rar5_restore_options(&dir);
        let before = dir_snapshot(&dir);

        let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

        assert!(dir_snapshot(&dir) == before, "the plan changed a file");
        let bad = dir
            .path()
            .join(format!("rar5_recovery_volumes.part{volume:02}.rar.bad"));
        assert_eq!(
            data_volume_view(&plan.data_volumes[volume - 1]),
            (
                volume - 1,
                Some(damaged.clone()),
                status,
                damaged.clone(),
                Some(bad.clone()),
            )
        );
        let mut missing = vec![volume - 1, 4];
        missing.sort_unstable();
        assert_eq!(plan.missing_volume_numbers(), missing);
        assert!(plan.is_sufficient());

        let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

        assert_restore_matches_plan(&plan, &report);
        assert!(std::fs::read(&damaged).unwrap() == original);
        assert!(std::fs::read(&bad).unwrap() == damaged_bytes);
        assert!(
            std::fs::read(rar5_volume(&dir, 5)).unwrap()
                == std::fs::read(fixture("rar5", "rar5_recovery_volumes.part05.rar")).unwrap()
        );
        assert_eq!(stray_files(&dir), Vec::<String>::new());
    }
}

/// A path that cannot be read gets its own result, with the kind of error,
/// and the paths beside it are tested as usual.
#[test]
fn test_recovery_volumes_reports_an_unreadable_path_in_its_own_result() {
    let dir = tempfile::tempdir().unwrap();
    let rev = copy_fixture_as(
        dir.path(),
        "rar5",
        "rar5_recovery_volumes.part01.rev",
        "rar5_recovery_volumes.part01.rev",
    );
    let directory = dir.path().join("rar5_recovery_volumes.part02.rev");
    std::fs::create_dir(&directory).unwrap();
    let gone = dir.path().join("rar5_recovery_volumes.part03.rev");

    let results =
        unrar_rs::test_recovery_volumes(&[rev.clone(), directory.clone(), gone.clone()]).unwrap();

    let views = rev_test_views(&results);
    assert_eq!(views.len(), 3);
    assert_eq!(
        views[0],
        (
            rev,
            Some(unrar_rs::ArchiveFormat::Rar5),
            unrar_rs::RevTestStatus::Ok
        )
    );
    assert_eq!((&views[1].0, views[1].1), (&directory, None));
    assert!(
        matches!(views[1].2, unrar_rs::RevTestStatus::Unreadable { .. }),
        "{:?}",
        views[1].2
    );
    #[cfg(unix)]
    assert_eq!(
        views[1].2,
        unrar_rs::RevTestStatus::Unreadable {
            kind: std::io::ErrorKind::IsADirectory
        }
    );
    assert_eq!(views[2], (gone, None, unrar_rs::RevTestStatus::Missing));
}

/// A RAR3 set whose every `.rev` fails its CRC32 is still a plan, as a RAR5
/// one is: each `.rev` listed in its slot, unusable, with both CRC32s, and
/// the shortfall in the counts. The restore refuses it with the same counts
/// and changes nothing.
#[test]
fn test_plan_volume_restore_lists_every_failed_rar3_rev() {
    let (dir, paths) = rar3_recovery_set_without(&[3]);
    let revs = [1, 2].map(|rev| {
        dir.path()
            .join(format!("rar3_recovery_volumes.part{rev}.rev"))
    });
    for rev in &revs {
        corrupt_in_place(rev);
    }
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert!(dir_snapshot(&dir) == before, "the plan changed a file");
    let listed = recovery_volume_views(&plan);
    assert_eq!(listed.len(), 2);
    for (position, (slot, volume_number, path, status, usable)) in listed.into_iter().enumerate() {
        assert_eq!(
            (slot, volume_number, &path, usable),
            (position, 5 + position, &revs[position], false)
        );
        assert!(
            matches!(
                status,
                unrar_rs::RevTestStatus::CrcMismatch { expected, actual } if expected != actual
            ),
            "{status:?}"
        );
    }
    assert_eq!(plan.usable_recovery_count(), 0);
    assert_eq!(plan.needed(), 1);
    assert!(!plan.is_sufficient());

    let error = unrar_rs::restore_volumes_from_paths(&paths, &options)
        .expect_err("no usable recovery volume");

    assert!(
        error
            .to_string()
            .contains("insufficient RAR3 recovery volumes: need 1, have 0"),
        "{error}"
    );
    assert!(dir_snapshot(&dir) == before, "the refusal changed a file");
}

/// Names with upper-case extensions are the set's, as RAR takes them on a
/// file system that ignores case, and a rebuilt volume's extension is
/// spelled as the set spells it, in both formats.
#[test]
fn test_recovery_restores_upper_case_extensions_in_their_case() {
    let rar5_names = (1..=10)
        .filter(|&volume| volume != 5)
        .map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rar"))
        .chain([1, 2].map(|rev| format!("rar5_recovery_volumes.part{rev:02}.rev")))
        .collect::<Vec<_>>();
    let rar3_names = (1..=5)
        .filter(|&volume| volume != 3)
        .map(|volume| format!("rar3_recovery_volumes.part{volume}.rar"))
        .chain([1, 2].map(|rev| format!("rar3_recovery_volumes.part{rev}.rev")))
        .collect::<Vec<_>>();

    for (directory, names, missing, rebuilt) in [
        ("rar5", rar5_names, 4, "rar5_recovery_volumes.part05"),
        ("rar4", rar3_names, 2, "rar3_recovery_volumes.part3"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = names
            .iter()
            .map(|name| {
                let (stem, ext) = name.rsplit_once('.').unwrap();
                let upper = format!("{stem}.{}", ext.to_ascii_uppercase());
                copy_fixture_as(dir.path(), directory, name, &upper)
            })
            .collect::<Vec<_>>();
        let options = rar5_restore_options(&dir);

        let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

        let output = dir.path().join(format!("{rebuilt}.RAR"));
        assert_eq!(plan.missing_volume_numbers(), vec![missing]);
        assert_eq!(plan.data_volumes[missing].output_path, output);
        assert_eq!(plan.usable_recovery_count(), 2);

        let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

        assert_restore_matches_plan(&plan, &report);
        // A listing spells each name as it was created, whether or not the
        // file system ignores case.
        let listed = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(listed.contains(&format!("{rebuilt}.RAR")), "{listed:?}");
        assert!(!listed.contains(&format!("{rebuilt}.rar")), "{listed:?}");
        assert!(
            std::fs::read(&output).unwrap()
                == std::fs::read(fixture(directory, &format!("{rebuilt}.rar"))).unwrap(),
            "{rebuilt} differs from RARLAB's volume"
        );
        assert_eq!(stray_files(&dir), Vec::<String>::new());
    }
}

/// A RAR5 `.rev` whose header numbers it 0 is refused, as reference UnRAR's
/// header reader refuses it by returning 0: it tests as an invalid header,
/// the plan does not list it, and the other `.rev` restores the set alone.
#[test]
fn test_recovery_passes_over_a_rar5_rev_numbered_zero() {
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let zero = rar5_rev(&dir, 1);
    let mut bytes = std::fs::read(&zero).unwrap();
    set_rar5_rev_number(&mut bytes, 0);
    std::fs::write(&zero, &bytes).unwrap();
    let options = rar5_restore_options(&dir);

    let results = unrar_rs::test_recovery_volumes(std::slice::from_ref(&zero)).unwrap();

    assert_eq!(
        rev_test_views(&results),
        vec![(zero.clone(), None, unrar_rs::RevTestStatus::InvalidHeader)]
    );

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(
        recovery_volume_views(&plan),
        vec![usable_rev(1, 11, rar5_rev(&dir, 2))]
    );
    assert_eq!(plan.missing_volume_numbers(), vec![4]);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(
        std::fs::read(rar5_volume(&dir, 5)).unwrap()
            == std::fs::read(fixture("rar5", "rar5_recovery_volumes.part05.rar")).unwrap()
    );
}

/// Every RAR 3.0-style name is untestable, numbers RAR could not have
/// written included: the name is all such a volume states, and the format
/// has no checksum to test.
#[test]
fn test_recovery_volumes_reports_every_old_style_name_untestable() {
    let dir = tempfile::tempdir().unwrap();
    let paths = [
        "set_5_2_1.rev",
        "set_200_100_1.rev",
        "set_5_0_1.rev",
        "set_999_1_1.rev",
    ]
    .map(|name| {
        let path = dir.path().join(name);
        std::fs::write(&path, b"").unwrap();
        path
    });

    let results = unrar_rs::test_recovery_volumes(&paths).unwrap();

    let expected = paths
        .iter()
        .map(|path| {
            (
                path.clone(),
                Some(unrar_rs::ArchiveFormat::Rar4),
                unrar_rs::RevTestStatus::Unverifiable,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(rev_test_views(&results), expected);
}

/// A `.rev` numbered outside its set's recovery slots is listed, unusable,
/// with the number it states, and the restore uses the others: a RAR3 one
/// whose footer states position 3 of 2, and a RAR5 one whose header numbers
/// it among the data volumes. Each footer or header is rewritten with a
/// CRC32 to match, so the volume itself tests as sound.
#[test]
fn test_plan_volume_restore_lists_a_rev_numbered_outside_the_recovery_slots() {
    // RAR3: the footer is the data count, the recovery count and the
    // position, each less one, then the CRC32 of everything before it.
    let (dir, paths) = rar3_recovery_set_without(&[3]);
    let outside = dir.path().join("rar3_recovery_volumes.part2.rev");
    let mut bytes = std::fs::read(&outside).unwrap();
    let footer = bytes.len() - 7;
    assert!(bytes[footer..footer + 3] == [4, 1, 1]);
    bytes[footer + 2] = 2;
    let crc = crc32fast::hash(&bytes[..footer + 3]);
    bytes[footer + 3..].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&outside, &bytes).unwrap();
    let options = rar5_restore_options(&dir);

    let results = unrar_rs::test_recovery_volumes(std::slice::from_ref(&outside)).unwrap();

    assert_eq!(
        rev_test_views(&results),
        vec![(
            outside.clone(),
            Some(unrar_rs::ArchiveFormat::Rar4),
            unrar_rs::RevTestStatus::Ok
        )]
    );

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    let first = dir.path().join("rar3_recovery_volumes.part1.rev");
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            usable_rev(0, 5, first.clone()),
            (2, 7, outside.clone(), unrar_rs::RevTestStatus::Ok, false),
        ]
    );
    assert_eq!(plan.usable_recovery_count(), 1);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert_eq!(report.used_recovery_paths, vec![first]);
    assert!(
        std::fs::read(rar3_volume(&dir, 3)).unwrap()
            == std::fs::read(fixture("rar4", "rar3_recovery_volumes.part3.rar")).unwrap()
    );

    // RAR5: the second `.rev` is volume 11 of 12; renumbered 3, it states
    // one of the data volumes.
    let (dir, paths) = rar5_recovery_set_without(&[5]);
    let outside = rar5_rev(&dir, 2);
    let original = std::fs::read(&outside).unwrap();
    let mut bytes = original.clone();
    set_rar5_rev_number(&mut bytes, 11);
    assert!(
        bytes == original,
        "the rewrite changes the number field only"
    );
    set_rar5_rev_number(&mut bytes, 3);
    std::fs::write(&outside, &bytes).unwrap();
    let options = rar5_restore_options(&dir);

    let results = unrar_rs::test_recovery_volumes(std::slice::from_ref(&outside)).unwrap();

    assert_eq!(
        rev_test_views(&results),
        vec![(
            outside.clone(),
            Some(unrar_rs::ArchiveFormat::Rar5),
            unrar_rs::RevTestStatus::Ok
        )]
    );

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    let first = rar5_rev(&dir, 1);
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            usable_rev(0, 10, first.clone()),
            (0, 3, outside.clone(), unrar_rs::RevTestStatus::Ok, false),
        ]
    );
    assert_eq!(plan.usable_recovery_count(), 1);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert_eq!(report.used_recovery_paths, vec![first]);
    assert!(
        std::fs::read(rar5_volume(&dir, 5)).unwrap()
            == std::fs::read(fixture("rar5", "rar5_recovery_volumes.part05.rar")).unwrap()
    );
}

/// With no data volume to name them after, missing RAR5 volumes are named
/// after the longest `.rev` name, at its digit width, as reference UnRAR
/// names them, so the numbers have room.
#[test]
fn test_plan_volume_restore_names_rar5_volumes_after_the_longest_rev() {
    let dir = tempfile::tempdir().unwrap();
    let paths = vec![
        copy_fixture_as(
            dir.path(),
            "rar5",
            "rar5_recovery_volumes.part01.rev",
            "movie.part11.rev",
        ),
        copy_fixture_as(
            dir.path(),
            "rar5",
            "rar5_recovery_volumes.part02.rev",
            "movie.part0000000012.rev",
        ),
    ];
    let options = rar5_restore_options(&dir);
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert!(dir_snapshot(&dir) == before, "the plan changed a file");
    let expected = (1..=10)
        .map(|volume| {
            (
                volume - 1,
                None,
                unrar_rs::DataVolumeStatus::Missing,
                dir.path().join(format!("movie.part{volume:010}.rar")),
                None,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(data_volume_views(&plan), expected);
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            usable_rev(0, 10, paths[0].clone()),
            usable_rev(1, 11, paths[1].clone())
        ]
    );
    assert_eq!(plan.needed(), 10);
    assert!(!plan.is_sufficient());
}

// -- Comment archives ---------------------------------------------------------

#[test]
fn test_rar5_comment_archive_parses() {
    let archive = open_single("rar5", "rar5_comment.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt"]);
}

#[test]
fn test_rar5_comment_archive_extract() {
    let mut archive = open_single("rar5", "rar5_comment.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("hello.txt"));
}

#[test]
fn test_rar4_comment_archive_parses() {
    let archive = open_single("rar4", "rar4_comment.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt"]);
}

#[test]
fn test_rar4_comment_archive_extract() {
    let mut archive = open_single("rar4", "rar4_comment.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("hello.txt"));
}

#[test]
fn test_rar4_modern_comment_service_is_read() {
    let comment = b"RAR4 modern CMT service comment";
    let crc = crc32fast::hash(comment);
    let archive_bytes = build_rar4_comment_service_archive(comment, crc);

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    assert!(archive.member_names().is_empty());
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("RAR4 modern CMT service comment")
    );
}

#[test]
fn test_rar4_unicode_comment_service_uses_raw_utf16le() {
    let archive_bytes = build_rar4_unicode_comment_service_archive("Résumé 日本語 comment");

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    assert!(archive.member_names().is_empty());
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("Résumé 日本語 comment")
    );
}

#[test]
fn test_rar4_old_embedded_comment_is_read() {
    let comment = b"RAR4 old embedded archive comment";
    let crc16 = (crc32fast::hash(comment) & 0xffff) as u16;
    let archive_bytes = build_rar4_old_comment_archive(comment, crc16);

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    assert!(archive.member_names().is_empty());
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("RAR4 old embedded archive comment")
    );
}

#[test]
fn test_rar4_old_compressed_comment_uses_rar20_decoder() {
    let rar20 = std::fs::read(fixture("rar4", "rar20_lz.rar")).unwrap();
    let (packed, unpacked_size, unpack_version, method) = first_rar4_file_payload(&rar20);
    assert_eq!(unpack_version, 20);
    assert_eq!(method, 0x35);

    let expected = original("boat_modern_english.wav");
    assert_eq!(expected.len(), unpacked_size as usize);
    let crc16 = (crc32fast::hash(&expected) & 0xffff) as u16;
    let archive_bytes = build_rar4_old_compressed_comment_archive(
        &packed,
        unpacked_size,
        unpack_version,
        method,
        crc16,
    );

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let comment = archive.comment().unwrap().unwrap();
    assert!(
        comment.starts_with("RIFF"),
        "decoded WAV comment should begin with RIFF, got {comment:?}"
    );
}

#[test]
fn test_rar4_old_embedded_comment_crc_mismatch_is_rejected() {
    let comment = b"RAR4 old embedded comment with bad CRC";
    let archive_bytes = build_rar4_old_comment_archive(comment, 0xBEEF);

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let err = archive.comment().unwrap_err();
    assert!(
        matches!(err, unrar_rs::RarError::DataCrcMismatch { .. }),
        "expected DataCrcMismatch, got {err:?}"
    );
}

#[test]
fn test_rar4_split_modern_comment_service_is_read() {
    let comment = b"RAR4 split modern CMT service comment across volumes";
    let (vol0, vol1) = build_two_volume_rar4_comment_service_archive(comment, 22);
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    assert!(archive.member_names().is_empty());
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some("RAR4 split modern CMT service comment across volumes")
    );
}

#[test]
fn test_rar4_split_modern_comment_pack_crc_mismatch_fails() {
    let comment = b"RAR4 split modern CMT service should verify first packed CRC";
    let split_at = 25;
    let wrong_first_packed_crc = crc32fast::hash(&comment[..split_at]) ^ 0x1357_2468;
    let (vol0, vol1) = build_two_volume_rar4_comment_service_archive_ex(
        comment,
        split_at,
        Some(wrong_first_packed_crc),
    );
    let readers: Vec<Box<dyn unrar_rs::ReadSeek>> =
        vec![Box::new(Cursor::new(vol0)), Box::new(Cursor::new(vol1))];
    let mut archive = unrar_rs::RarArchive::open_volumes(readers).unwrap();

    let err = archive.comment().unwrap_err();
    assert!(matches!(
        err,
        unrar_rs::RarError::PackedDataCrcMismatch {
            member,
            volume: 0,
            expected,
            actual,
        } if member == "CMT" && expected == wrong_first_packed_crc && actual != expected
    ));
}

#[test]
fn test_rar4_modern_comment_service_crc_mismatch_is_rejected() {
    let comment = b"RAR4 comment with bad CRC";
    let archive_bytes = build_rar4_comment_service_archive(comment, 0xDEADBEEF);

    let mut archive = unrar_rs::RarArchive::open(Cursor::new(archive_bytes)).unwrap();
    let err = archive.comment().unwrap_err();
    assert!(
        matches!(err, unrar_rs::RarError::DataCrcMismatch { .. }),
        "expected DataCrcMismatch, got {err:?}"
    );
}

// -- Tiny multi-volume (5 × 1KB volumes) --------------------------------------

#[test]
fn test_rar5_tiny_volumes_batch() {
    let vol_names = [
        "rar5_tiny_volumes.part1.rar",
        "rar5_tiny_volumes.part2.rar",
        "rar5_tiny_volumes.part3.rar",
        "rar5_tiny_volumes.part4.rar",
        "rar5_tiny_volumes.part5.rar",
    ];
    let mut archive = open_multi("rar5", &vol_names);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("random_4k.bin"));
}

#[test]
fn test_rar5_tiny_volumes_streaming() {
    let vol_names = [
        "rar5_tiny_volumes.part1.rar",
        "rar5_tiny_volumes.part2.rar",
        "rar5_tiny_volumes.part3.rar",
        "rar5_tiny_volumes.part4.rar",
        "rar5_tiny_volumes.part5.rar",
    ];
    let mut archive = open_multi("rar5", &vol_names);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let paths: Vec<_> = vol_names.iter().map(|n| fixture("rar5", n)).collect();
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths);
    let mut out = Vec::new();
    archive
        .extract_member_streaming(0, &opts, &provider, &mut out)
        .unwrap();
    assert_eq!(out, original("random_4k.bin"));
}

#[test]
fn test_rar4_tiny_volumes_batch() {
    let vol_names = [
        "rar4_tiny_volumes.part1.rar",
        "rar4_tiny_volumes.part2.rar",
        "rar4_tiny_volumes.part3.rar",
        "rar4_tiny_volumes.part4.rar",
        "rar4_tiny_volumes.part5.rar",
    ];
    let mut archive = open_multi("rar4", &vol_names);
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("random_4k.bin"));
}

// -- Shapes rar makes after writing: rn, rc, -si ------------------------------

/// The volumes `<stem>.part1.rar` to `<stem>.part<count>.rar`, or `None` when
/// the set is not hydrated: these sets are pending first publication.
fn volume_set(dir: &str, stem: &str, count: usize) -> Option<Vec<std::path::PathBuf>> {
    let paths: Vec<_> = (1..=count)
        .map(|part| fixture(dir, &format!("{stem}.part{part}.rar")))
        .collect();
    if paths.iter().all(|path| path.exists()) {
        Some(paths)
    } else {
        let bundle = if dir == "rar4" { "rar34" } else { "rar57" };
        eprintln!("skipping test: {bundle} {stem} fixtures not present");
        None
    }
}

fn copy_attached(archive: &mut unrar_rs::RarArchive, index: usize) -> Vec<u8> {
    let mut out = Vec::new();
    archive.by_index(index).unwrap().copy_to(&mut out).unwrap();
    out
}

/// Member `index` read through a provider by an archive opened on the first
/// volume alone, so every later volume is one the provider opens.
fn copy_via(paths: &[std::path::PathBuf], password: Option<&str>, index: usize) -> Vec<u8> {
    let first = std::fs::File::open(&paths[0]).unwrap();
    let mut archive = match password {
        Some(password) => unrar_rs::RarArchive::open_with_password(first, password).unwrap(),
        None => unrar_rs::RarArchive::open(first).unwrap(),
    };
    let provider = unrar_rs::StaticVolumeProvider::from_ordered(paths.to_vec());
    let mut out = Vec::new();
    archive
        .by_index_via(index, &provider)
        .unwrap()
        .copy_to(&mut out)
        .unwrap();
    out
}

/// `rar a -m3 -s empty.txt hello.txt second.txt`: the solid stream's block
/// header and tables sit in the empty member's packed data, so the next member
/// decodes only if they were read (unpack50.cpp:14-16, extract.cpp:899-922).
#[test]
fn test_rar5_solid_empty_member_hands_its_tables_to_the_next_member() {
    if !fixture("rar5", "rar5_solid_empty_member.rar").exists() {
        eprintln!("skipping test: rar57 rar5_solid_empty_member fixtures not present");
        return;
    }
    let mut archive = open_single("rar5", "rar5_solid_empty_member.rar");
    assert!(archive.is_solid());
    assert_eq!(
        archive.member_names(),
        ["empty.txt", "hello.txt", "second.txt"]
    );

    for (index, name) in ["empty.txt", "hello.txt", "second.txt"].iter().enumerate() {
        assert_eq!(copy_attached(&mut archive, index), original(name), "{name}");
    }
}

/// `rar a -m3 -p -v1k -si`: a member of unknown size, whose last block is
/// followed by the AES padding of the encrypted data. Decoding stops at the
/// last block (unpack50.cpp:38-42) instead of reading the padding as a header.
#[test]
fn test_rar5_si_encrypted_split_stops_at_the_last_block() {
    let Some(paths) = volume_set("rar5", "rar5_si_encrypted", 6) else {
        return;
    };
    let mut archive = open_multi_paths(&paths);
    archive.set_password(TEST_PASSWORD);
    assert_eq!(archive.member_names(), ["random_4k.bin"]);

    assert_eq!(copy_attached(&mut archive, 0), original("random_4k.bin"));
    assert_eq!(
        copy_via(&paths, Some(TEST_PASSWORD), 0),
        original("random_4k.bin")
    );
}

/// `rar rn` renames a split member in the volume it is given only, so the later
/// volumes carry the old name. The continuation is the next volume's first
/// split file header, whatever its name (volume.cpp:158-159).
fn assert_renamed_split_reads(dir: &str, stem: &str) {
    let Some(paths) = volume_set(dir, stem, 5) else {
        return;
    };
    let mut archive = open_multi_paths(&paths);
    assert_eq!(archive.member_names(), ["hello.txt", "renamed_4k.bin"]);

    assert_eq!(copy_attached(&mut archive, 1), original("random_4k.bin"));
    assert_eq!(copy_via(&paths, None, 1), original("random_4k.bin"));
}

#[test]
fn test_rar5_split_renamed_in_its_first_volume_reads_on() {
    assert_renamed_split_reads("rar5", "rar5_renamed_split");
}

#[test]
fn test_rar4_split_renamed_in_its_first_volume_reads_on() {
    assert_renamed_split_reads("rar4", "rar4_renamed_split");
}

/// A RAR4 `-hp` set whose part3 `rar rc` rebuilt from the .rev files. The
/// rebuilt volume ends in zeroes, so its encrypted end-of-archive header fails
/// its CRC; UnRAR accepts it because it states REV_SPACE (arcread.cpp:524-535).
#[test]
fn test_rar4_hp_volume_rebuilt_by_rc_opens() {
    let Some(paths) = volume_set("rar4", "rar4_hp_rc_rebuilt", 5) else {
        return;
    };
    let rebuilt = std::fs::read(&paths[2]).unwrap();
    assert!(rebuilt.ends_with(&[0; 7]), "part3 is not the rebuilt shape");
    let payload: Vec<u8> = (0..16384usize)
        .map(|index| (index as u8).wrapping_mul(13).wrapping_add(5))
        .collect();

    let first = std::fs::File::open(&paths[0]).unwrap();
    let mut archive = unrar_rs::RarArchive::open_with_password(first, "secretpass").unwrap();
    for (index, path) in paths.iter().enumerate().skip(1) {
        archive
            .add_volume(index, Box::new(std::fs::File::open(path).unwrap()))
            .unwrap();
    }
    assert_eq!(archive.member_names(), ["payload.bin"]);
    assert_eq!(copy_attached(&mut archive, 0), payload);
    assert_eq!(copy_via(&paths, Some("secretpass"), 0), payload);
}

// -- Long filenames (200 chars) -----------------------------------------------

#[test]
fn test_rar5_longname() {
    let archive = open_single("rar5", "rar5_longname.rar");
    let names = archive.member_names();
    assert_eq!(names.len(), 1);
    let long_name = &names[0];
    assert!(
        long_name.len() >= 200,
        "filename should be >= 200 chars, got {}",
        long_name.len()
    );
    assert!(long_name.starts_with("aaa"), "should be all a's");
    assert!(long_name.ends_with(".txt"));
}

#[test]
fn test_rar5_longname_extract() {
    let mut archive = open_single("rar5", "rar5_longname.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"long filename test\n");
}

#[test]
fn test_rar4_longname() {
    let archive = open_single("rar4", "rar4_longname.rar");
    let names = archive.member_names();
    assert_eq!(names.len(), 1);
    let long_name = &names[0];
    assert!(
        long_name.len() >= 200,
        "filename should be >= 200 chars, got {}",
        long_name.len()
    );
}

#[test]
fn test_rar4_longname_extract() {
    let mut archive = open_single("rar4", "rar4_longname.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, b"long filename test\n");
}

// -- Symlink archives (RAR5 only) ---------------------------------------------

#[test]
fn test_rar5_symlink_metadata() {
    let archive = open_single("rar5", "rar5_symlink.rar");
    let names = archive.member_names();
    assert_eq!(names.len(), 2);

    // Find the symlink member
    let mut found_symlink = false;
    for (i, _) in names.iter().enumerate() {
        let info = archive.member_info(i).unwrap();
        if info.is_symlink {
            found_symlink = true;
            assert!(
                info.link_target.is_some(),
                "symlink should have a link target"
            );
        }
    }
    assert!(found_symlink, "should have a symlink member");
}

// -- Best compression level ---------------------------------------------------

#[test]
fn test_rar5_best_compression_extract() {
    let mut archive = open_single("rar5", "rar5_best.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result, original("zeros_64k.bin"));
}

// -- Multi-file LZ compression ------------------------------------------------

#[test]
fn test_rar5_multifile_lz_list() {
    let archive = open_single("rar5", "rar5_multifile_lz.rar");
    let names = archive.member_names();
    assert_eq!(names, vec!["hello.txt", "second.txt", "zeros_64k.bin"]);
}

// -- RAR4 PPMd model-restart lockstep -----------------------------------------

/// Regression test for the PPMd sub-allocator restart-lockstep bug: the model
/// must exhaust its arena and restart at exactly the same symbol as the
/// reference encoder, or decode desyncs right after the first mid-stream
/// restart ("RAR4: missing LD table" via the corrupt-PPM LZ fallback).
///
/// Fixture: 1,600,000 bytes of deterministic base64 text compressed with a
/// deliberately small 1 MB PPMd heap so several restarts occur.
/// Created with `rar 6.24`: `rar a -ma4 -m5 -mc16:1t+ -md4m -ep`
/// (`bench/rarpar-bench/internal/testcorpus/ppmd_solid.go`).
#[test]
fn test_rar4_ppmd_solid_restart_lockstep() {
    let mut archive = open_single("rar4", "rar4_ppm_solid_restart.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result.len(), 1_600_000);
    let bytes = result.to_bytes().unwrap();
    // The payload is base64 text over the recipe's deterministic byte stream.
    // Its exact bytes are a property of the corpus revision (the recipe's
    // stream, not the decoder), so the assertion is on the shape: every byte is
    // base64 alphabet or a newline, and `verify: true` above has already held
    // the whole member to the archive's CRC. A restart desync would corrupt
    // the tail into non-base64 garbage long before the CRC check.
    assert!(
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\n')),
        "PPMd restart payload is not base64 text"
    );
}

/// Large order-16 performance corpus. The hash pins the deterministic payload
/// independently of RAR header metadata emitted by the fixture generator.
#[test]
fn test_rar4_ppmd_order16_32m_payload() {
    use sha2::{Digest, Sha256};

    let mut archive = open_single("rar4", "rar4_ppm_order16_32m.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result.len(), 32 * 1024 * 1024);
    let bytes = result.to_bytes().unwrap();
    let digest = Sha256::digest(&bytes);
    assert_eq!(
        &digest[..],
        &[
            0xfe, 0xd0, 0x04, 0x27, 0x61, 0xd0, 0xc6, 0x52, 0xcc, 0xdd, 0x8a, 0xc4, 0x65, 0xde,
            0x03, 0xea, 0xfc, 0x30, 0x13, 0xf5, 0x81, 0xa0, 0x62, 0x27, 0xc4, 0xe1, 0x7e, 0x2c,
            0xd1, 0x84, 0xef, 0x8b,
        ]
    );
}

/// SHA-256 of the 256 KiB member of the `rar4_ppm_oldmv` volume set.
const RAR4_PPM_OLDMV_SHA256: [u8; 32] = [
    0xc8, 0xf9, 0x58, 0x6b, 0xdf, 0xd5, 0x97, 0x68, 0xd2, 0x67, 0xe8, 0xa8, 0xeb, 0xb8, 0xd9, 0x6e,
    0x35, 0x06, 0xe4, 0xbe, 0x7f, 0x6c, 0x3c, 0x8a, 0x5a, 0x99, 0xa6, 0x9a, 0xd8, 0x26, 0x05, 0xb0,
];

/// The model arena the `rar4_ppm_oldmv` member's PPMd block header declares:
/// its memory-size byte is 15, so `(15 + 1) << 20` bytes.
const RAR4_PPM_OLDMV_ARENA: u64 = 16 << 20;

fn open_rar4_ppm_oldmv() -> unrar_rs::RarArchive {
    open_multi(
        "rar4",
        &[
            "rar4_ppm_oldmv.rar",
            "rar4_ppm_oldmv.r00",
            "rar4_ppm_oldmv.r01",
            "rar4_ppm_oldmv.r02",
        ],
    )
}

fn assert_rar4_ppm_oldmv_payload(archive: &mut unrar_rs::RarArchive) {
    use sha2::{Digest, Sha256};

    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let result = archive.extract_member(0, &opts, None).unwrap();
    assert_eq!(result.len(), 256 * 1024);
    let bytes = result.to_bytes().unwrap();
    assert_eq!(Sha256::digest(&bytes)[..], RAR4_PPM_OLDMV_SHA256);
}

/// Classic `.rar`/`.r00` volumes exercise PPMd range decoding across reader
/// boundaries as well as old-style volume ordering.
#[test]
fn test_rar4_ppmd_classic_multivolume_payload() {
    let mut archive = open_rar4_ppm_oldmv();
    assert_rar4_ppm_oldmv_payload(&mut archive);
}

/// A PPMd block header declaring more model arena than
/// `Limits::max_ppmd_arena_size` fails the member with the limit error.
#[test]
fn test_archive_limits_reject_ppmd_arena_above_limit() {
    let mut archive = open_rar4_ppm_oldmv();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_ppmd_arena_size = RAR4_PPM_OLDMV_ARENA - 1;
        limits
    });

    let result = archive.extract_member(0, &unrar_rs::ExtractOptions::default(), None);

    assert!(
        matches!(
            &result,
            Err(unrar_rs::RarError::ResourceLimit {
                kind: unrar_rs::LimitKind::PpmdArena,
                ..
            })
        ),
        "{:?}",
        result.err()
    );
}

/// A limit equal to the declared arena admits it, and the member decodes to
/// the same bytes as under the default limit.
#[test]
fn test_archive_limits_ppmd_arena_at_declared_size_decodes_unchanged() {
    let mut archive = open_rar4_ppm_oldmv();
    archive.set_limits({
        let mut limits = unrar_rs::Limits::default();
        limits.max_ppmd_arena_size = RAR4_PPM_OLDMV_ARENA;
        limits
    });
    assert_rar4_ppm_oldmv_payload(&mut archive);
}

/// Multi-member v29 solid streams end each member with an in-stream marker
/// (LZ code 256 with new-file/new-table flags) that must be consumed after
/// the member's last output symbol. Skipping it leaves stale Huffman tables
/// and members 1+ decode garbage.
///
/// Fixture: 3 x 300 KB part-random binaries, `rar 6.24`:
/// `rar a -ma4 -m3 -mct- -md1m -s -ep`.
#[test]
fn test_rar4_lz_solid_multi_member_boundaries() {
    let mut archive = open_single("rar4", "rar4_lz_solid_mv.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let expected_prefixes: [&[u8]; 3] = [
        &[0xa5, 0x4d, 0xca, 0x18, 0x25, 0x30, 0xbb, 0x1d],
        &[0x15, 0xa0, 0x84, 0x44, 0x1e, 0x46, 0xd2, 0xf9],
        &[0x27, 0xb6, 0x16, 0xe8, 0xc4, 0xf9, 0x86, 0x30],
    ];
    for (index, prefix) in expected_prefixes.iter().enumerate() {
        let result = archive.extract_member(index, &opts, None).unwrap();
        assert_eq!(result.len(), 307_200, "member {index} length");
        let bytes = result.to_bytes().unwrap();
        assert_eq!(&bytes[..8], *prefix, "member {index} prefix");
    }
}

/// PPMd variant of the solid member boundary: the end-of-file marker is the
/// in-stream `esc,2` pair, and the range coder registers persist across
/// members; only PPMd block headers re-initialize it. Re-initializing per
/// member reads 4 payload bytes as init bytes and desyncs.
///
/// Fixture: 3 x ~2.9 MB word-salad texts, `rar 6.24`:
/// `rar a -ma4 -m5 -mc16:1t+ -md4m -s -ep`
/// (`bench/rarpar-bench/internal/testcorpus/ppmd_solid.go`).
#[test]
fn test_rar4_ppmd_solid_multi_member_boundaries() {
    let mut archive = open_single("rar4", "rar4_ppm_solid_mv.rar");
    let opts = unrar_rs::ExtractOptions {
        verify: true,
        password: None,
        restore_owners: false,
    };
    let expected: [(usize, &[u8]); 3] = [
        (2_881_486, b"usenet weaver stream sol"),
        (2_880_210, b"solid archive boundary w"),
        (2_881_867, b"window boundary solid de"),
    ];
    for (index, (len, prefix)) in expected.iter().enumerate() {
        let result = archive.extract_member(index, &opts, None).unwrap();
        assert_eq!(result.len(), *len, "member {index} length");
        let bytes = result.to_bytes().unwrap();
        assert_eq!(&bytes[..prefix.len()], *prefix, "member {index} prefix");
    }
}

/// The `-s2` grouped-solid RAR4 PPMd fixture: members 0 and 2 are group
/// leaders (per-file SOLID clear, a mid-archive reset at member 2) while the
/// archive-level solid flag is set. Guards two properties of
/// `member_is_solid` folding the archive flag (the duplicate-member-decode
/// fix): group leaders route through the SHARED solid decoder and prime
/// their group (full-archive extraction is exact and single-pass), and the
/// reset at member 2 still happens inside the shared slot (its output is
/// exact even though it dispatched down the solid path).
#[test]
fn rar4_grouped_solid_members_extract_exactly_through_the_shared_decoder() {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rar4/rar4_ppm_s2groups.rar");
    if !fixture.exists() {
        eprintln!("skipping test: rar34 fixtures not present");
        return;
    }

    // Pinned payload SHA-256 (generate_ppmd_perf.py build_s2_group_set —
    // deterministic streams, printed at generation time).
    const EXPECTED: [(&str, &str); 4] = [
        (
            "ppmd-s2grp0.txt",
            "862433261f04205c032eac969055955b12dbe9db1987870c3345ba455b343db8",
        ),
        (
            "ppmd-s2grp1.txt",
            "ca815c6f4d26919ea26eb966a80591b8843ac5b56d3c791ac66f69877fff90e1",
        ),
        (
            "ppmd-s2grp2.txt",
            "9f84eda71518a055e4248c5f856e16169e79a85757285607f609eedaf6f88bae",
        ),
        (
            "ppmd-s2grp3.txt",
            "e45ff436b99abe7e3565831542a96bac8b343724e88aa49f673ac88112867feb",
        ),
    ];

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    // Sequential whole-archive extraction: one shared decoder, no duplicate
    // member decode (the perf property is asserted by construction — the
    // extraction is exact, and the solid cursor moves strictly forward).
    let file = std::fs::File::open(&fixture).unwrap();
    let mut archive = unrar_rs::RarArchive::open(file).unwrap();
    let names: Vec<String> = archive
        .member_names()
        .iter()
        .map(|name| name.to_string())
        .collect();
    assert_eq!(names.len(), 4);
    for (index, (name, expected_sha)) in EXPECTED.iter().enumerate() {
        assert_eq!(names[index], *name);
        let data = archive
            .extract_member(index, &unrar_rs::ExtractOptions::default(), None)
            .unwrap();
        assert_eq!(
            sha256_hex(&data.to_bytes().unwrap()),
            *expected_sha,
            "member {index} ({name}) diverged"
        );
    }

    // Out-of-order single-member extraction across the reset boundary:
    // member 2 is a reset point; member 3 depends on it. Fresh archive per
    // probe so each starts with a cold solid cursor.
    for (index, (name, expected_sha)) in [
        (2usize, EXPECTED[2]),
        (3usize, EXPECTED[3]),
        (1usize, EXPECTED[1]),
    ] {
        let file = std::fs::File::open(&fixture).unwrap();
        let mut archive = unrar_rs::RarArchive::open(file).unwrap();
        let data = archive
            .extract_member(index, &unrar_rs::ExtractOptions::default(), None)
            .unwrap();
        assert_eq!(
            sha256_hex(&data.to_bytes().unwrap()),
            expected_sha,
            "cold-cursor member {index} ({name}) diverged"
        );
    }
}

/// `unpack_in` lands the member at the same host-aware name the file writer
/// guards, so a backslash in a Unix-authored RAR5 name is one literal
/// component and cannot be steered through a parent symlink.
#[test]
#[cfg(unix)]
fn test_unpack_in_keeps_a_unix_backslash_name_as_one_component() {
    let archive_bytes = build_stored_archive_with_extra("link\\poc.txt", b"protected bytes", &[]);
    let cursor = Cursor::new(archive_bytes);
    let mut archive = unrar_rs::RarArchive::open(cursor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("dir");
    let outside = temp_dir.path().join("outside");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink("../outside", dir.join("link")).unwrap();

    let written = archive.by_index(0).unwrap().unpack_in(&dir).unwrap();

    assert_eq!(written, dir.join("link\\poc.txt"));
    assert_eq!(std::fs::read(&written).unwrap(), b"protected bytes");
    assert!(
        !outside.join("poc.txt").exists(),
        "the member must not be written through the parent symlink"
    );
    assert!(
        std::fs::symlink_metadata(dir.join("link"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "an unrelated symlink beside the member must be left alone"
    );
}

// =============================================================================
// Stream recovery-volume restore: `restore_volume_set` and `assess_volume_set`
// over volumes held in memory or in open files
// =============================================================================

/// One of RARLAB's recovery sets, as the stream restore tests read it.
#[derive(Clone, Copy)]
struct StreamSet {
    directory: &'static str,
    data: fn(usize) -> String,
    rev: fn(usize) -> String,
    data_count: usize,
    rec_count: usize,
}

fn stream_rar5_set() -> StreamSet {
    StreamSet {
        directory: "rar5",
        data: |index| format!("rar5_recovery_volumes.part{:02}.rar", index + 1),
        rev: |position| format!("rar5_recovery_volumes.part{:02}.rev", position + 1),
        data_count: 10,
        rec_count: 2,
    }
}

fn stream_rar5_hp_set() -> StreamSet {
    StreamSet {
        directory: "rar5",
        data: |index| format!("rar5_hp_recovery_volumes.part{}.rar", index + 1),
        rev: |position| format!("rar5_hp_recovery_volumes.part{}.rev", position + 1),
        data_count: 5,
        rec_count: 2,
    }
}

fn stream_rar3_set() -> StreamSet {
    StreamSet {
        directory: "rar4",
        data: |index| format!("rar3_recovery_volumes.part{}.rar", index + 1),
        rev: |position| format!("rar3_recovery_volumes.part{}.rev", position + 1),
        data_count: 5,
        rec_count: 2,
    }
}

fn stream_rar3_large_set() -> StreamSet {
    StreamSet {
        directory: "rar4",
        data: |index| format!("rar3_recovery_volumes_large.part{}.rar", index + 1),
        rev: |position| format!("rar3_recovery_volumes_large.part{}.rev", position + 1),
        data_count: 4,
        rec_count: 2,
    }
}

impl StreamSet {
    fn data_path(&self, index: usize) -> std::path::PathBuf {
        fixture(self.directory, &(self.data)(index))
    }

    fn rev_path(&self, position: usize) -> std::path::PathBuf {
        fixture(self.directory, &(self.rev)(position))
    }

    fn present(&self) -> bool {
        (0..self.data_count).all(|index| self.data_path(index).exists())
            && (0..self.rec_count).all(|position| self.rev_path(position).exists())
    }

    /// Every data volume's bytes, then every `.rev`'s.
    fn load(&self) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let data = (0..self.data_count)
            .map(|index| std::fs::read(self.data_path(index)).unwrap())
            .collect();
        let recovery = (0..self.rec_count)
            .map(|position| std::fs::read(self.rev_path(position)).unwrap())
            .collect();
        (data, recovery)
    }
}

/// Volumes in memory, counting the bytes each one gives.
struct CountingSource {
    inner: unrar_rs::SliceVolumeSource,
    data_bytes: Vec<u64>,
    rec_bytes: Vec<u64>,
}

impl CountingSource {
    fn new(data: Vec<Option<Vec<u8>>>, recovery: Vec<Option<Vec<u8>>>) -> Self {
        let (data_bytes, rec_bytes) = (vec![0; data.len()], vec![0; recovery.len()]);
        Self {
            inner: unrar_rs::SliceVolumeSource::new(data, recovery),
            data_bytes,
            rec_bytes,
        }
    }

    /// The whole set but the data volumes in `drop`.
    fn without(data: &[Vec<u8>], recovery: &[Vec<u8>], drop: &[usize]) -> Self {
        Self::new(
            data.iter()
                .enumerate()
                .map(|(index, bytes)| (!drop.contains(&index)).then(|| bytes.clone()))
                .collect(),
            recovery.iter().cloned().map(Some).collect(),
        )
    }

    fn set(&self) -> unrar_rs::RestoreSet {
        self.inner.restore_set()
    }
}

impl unrar_rs::VolumeSource for CountingSource {
    fn read_data(&mut self, index: usize, offset: u64, into: &mut [u8]) -> std::io::Result<usize> {
        let count = unrar_rs::VolumeSource::read_data(&mut self.inner, index, offset, into)?;
        self.data_bytes[index] += count as u64;
        Ok(count)
    }

    fn read_recovery(
        &mut self,
        position: usize,
        offset: u64,
        into: &mut [u8],
    ) -> std::io::Result<usize> {
        let count = unrar_rs::VolumeSource::read_recovery(&mut self.inner, position, offset, into)?;
        self.rec_bytes[position] += count as u64;
        Ok(count)
    }
}

/// Options that hold the rebuilt volumes whole, so each data volume is read
/// once.
fn whole_options(workers: usize) -> unrar_rs::StreamRestoreOptions {
    let mut options = unrar_rs::StreamRestoreOptions::default();
    options.workers = workers;
    options.memory_bytes = 64 << 20;
    options
}

/// Options too small to hold a rebuilt volume: a check pass, then a decode a
/// slice at a time.
fn sliced_options(workers: usize) -> unrar_rs::StreamRestoreOptions {
    let mut options = unrar_rs::StreamRestoreOptions::default();
    options.workers = workers;
    options.memory_bytes = 3000;
    options
}

/// A stream restore's report, with what its sink received: each rebuilt
/// volume's bytes, by index. Fails the test unless each volume's offsets run
/// on from 0 without a gap and the report matches what the sink received.
fn stream_restore(
    source: &mut dyn unrar_rs::VolumeSource,
    set: &unrar_rs::RestoreSet,
    known_bad: &[usize],
    options: &unrar_rs::StreamRestoreOptions,
) -> Result<
    (
        unrar_rs::VolumeRestoreReport,
        std::collections::BTreeMap<usize, Vec<u8>>,
    ),
    unrar_rs::VolumeRestoreError,
> {
    let mut sunk = std::collections::BTreeMap::<usize, Vec<u8>>::new();
    let report = unrar_rs::restore_volume_set(
        set,
        source,
        known_bad,
        options,
        &mut |index, offset, bytes| {
            let volume = sunk.entry(index).or_default();
            assert_eq!(
                offset,
                volume.len() as u64,
                "volume {index}: offsets run on"
            );
            assert!(
                !bytes.is_empty(),
                "volume {index}: the sink is handed bytes"
            );
            volume.extend_from_slice(bytes);
            Ok(())
        },
    )?;
    assert_eq!(
        sunk.keys().copied().collect::<Vec<_>>(),
        rebuilt_indices(&report),
        "the sink received exactly the rebuilt volumes"
    );
    for restored in &report.restored {
        let bytes = &sunk[&restored.index];
        assert_eq!(
            restored.len,
            bytes.len() as u64,
            "volume {}",
            restored.index
        );
        assert_eq!(
            restored.crc32,
            crc32fast::hash(bytes),
            "volume {}",
            restored.index
        );
    }
    Ok((report, sunk))
}

fn rebuilt_indices(report: &unrar_rs::VolumeRestoreReport) -> Vec<usize> {
    report
        .restored
        .iter()
        .map(|restored| restored.index)
        .collect()
}

/// Flip the middle byte of an in-memory copy of a volume.
fn flip_middle(bytes: &mut [u8]) {
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x5A;
}

/// Each set rebuilt with volumes missing, holding the rebuilt volumes whole
/// and a slice at a time, on one thread and on four: the sink receives
/// RARLAB's volumes, verified. Held whole, each data volume is read once;
/// sliced, twice at most; a missing one never.
#[test]
fn test_stream_restore_rebuilds_missing_volumes() {
    let mut sets = vec![
        (
            stream_rar5_set(),
            vec![vec![0], vec![9], vec![3, 9], vec![0, 1]],
        ),
        (stream_rar3_set(), vec![vec![0], vec![4], vec![1, 4]]),
        (stream_rar3_large_set(), vec![vec![3], vec![1, 2]]),
    ];
    if stream_rar5_hp_set().present() {
        sets.push((stream_rar5_hp_set(), vec![vec![2], vec![0, 4]]));
    } else {
        eprintln!("skipping the rar5_hp_recovery_volumes set: fixtures not present");
    }
    for (set, drops) in sets {
        let (data, recovery) = set.load();
        let format = if set.directory == "rar5" {
            unrar_rs::ArchiveFormat::Rar5
        } else {
            unrar_rs::ArchiveFormat::Rar4
        };
        for drop in drops {
            for (whole, options) in [
                (true, whole_options(1)),
                (true, whole_options(4)),
                (false, sliced_options(1)),
                (false, sliced_options(4)),
            ] {
                let case = format!(
                    "{} without {drop:?}, {} workers, {} bytes",
                    (set.data)(0),
                    options.workers,
                    options.memory_bytes
                );
                let mut source = CountingSource::without(&data, &recovery, &drop);
                let restore_set = source.set();
                let (report, sunk) =
                    stream_restore(&mut source, &restore_set, &[], &options).unwrap();

                assert_eq!(rebuilt_indices(&report), drop, "{case}");
                for restored in &report.restored {
                    assert!(restored.verified, "{case}: volume {}", restored.index);
                    assert!(
                        sunk[&restored.index] == data[restored.index],
                        "{case}: volume {} differs from RARLAB's",
                        restored.index
                    );
                }
                let assessment = &report.assessment;
                assert_eq!(assessment.format, format, "{case}");
                assert_eq!(
                    (assessment.missing, assessment.usable),
                    (drop.len(), set.rec_count),
                    "{case}"
                );
                for state in &assessment.data {
                    let expected = if drop.contains(&state.index) {
                        unrar_rs::DataVolumeStatus::Missing
                    } else {
                        unrar_rs::DataVolumeStatus::Valid
                    };
                    assert_eq!(state.status, expected, "{case}: volume {}", state.index);
                }
                for (index, bytes) in data.iter().enumerate() {
                    let (len, read) = (bytes.len() as u64, source.data_bytes[index]);
                    if drop.contains(&index) {
                        assert_eq!(read, 0, "{case}: missing volume {index} read");
                    } else if whole {
                        assert_eq!(read, len, "{case}: volume {index} read {read} bytes");
                    } else {
                        assert!(
                            read > len && read <= 2 * len,
                            "{case}: volume {index} of {len} bytes read {read} bytes"
                        );
                    }
                }
                for (position, bytes) in recovery.iter().enumerate() {
                    let (len, read) = (bytes.len() as u64, source.rec_bytes[position]);
                    assert!(
                        read >= len && read <= 2 * len,
                        "{case}: .rev {position} of {len} bytes read {read} bytes"
                    );
                }
            }
        }
    }
}

/// More volumes to rebuild than usable `.rev`s. When the absent ones alone
/// are too many, the restore refuses before reading a data volume; when a
/// check finds the last one too many, the rebuild it held is dropped
/// unwritten. The assessment says how many are short.
#[test]
fn test_stream_restore_refuses_more_missing_than_recovery_volumes() {
    for (set, drop) in [
        (stream_rar5_set(), vec![0, 4, 9]),
        (stream_rar3_set(), vec![0, 1, 2]),
    ] {
        let (data, recovery) = set.load();
        let mut source = CountingSource::without(&data, &recovery, &drop);
        let restore_set = source.set();
        let error = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap_err();
        assert!(
            matches!(
                error,
                unrar_rs::VolumeRestoreError::Insufficient {
                    missing: 3,
                    usable: 2
                }
            ),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "cannot rebuild 3 data volumes from 2 usable recovery volumes"
        );
        assert!(
            source.data_bytes.iter().all(|&read| read == 0),
            "{:?}",
            source.data_bytes
        );

        let mut source = CountingSource::without(&data, &recovery, &drop);
        let assessment =
            unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &whole_options(1)).unwrap();
        assert_eq!((assessment.missing, assessment.usable), (3, 2));
        assert!(!assessment.is_sufficient());
        assert!(!assessment.is_complete());
    }

    for set in [stream_rar5_set(), stream_rar3_set()] {
        let (mut data, recovery) = set.load();
        flip_middle(&mut data[3]);
        for options in [whole_options(1), sliced_options(1)] {
            let mut source = CountingSource::without(&data, &recovery, &[0, 1]);
            let restore_set = source.set();
            let error = unrar_rs::restore_volume_set(
                &restore_set,
                &mut source,
                &[],
                &options,
                &mut |index, _, _| panic!("volume {index} reached the sink"),
            )
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    unrar_rs::VolumeRestoreError::Insufficient {
                        missing: 3,
                        usable: 2
                    }
                ),
                "{error}"
            );
        }
    }
}

/// A volume the caller knows is bad is rebuilt without being read; a
/// known-bad index past the set is refused.
#[test]
fn test_stream_restore_rebuilds_known_bad_volumes_unread() {
    for set in [stream_rar5_set(), stream_rar3_set()] {
        let (data, recovery) = set.load();
        let mut source = CountingSource::without(&data, &recovery, &[]);
        let restore_set = source.set();
        let (report, sunk) =
            stream_restore(&mut source, &restore_set, &[2], &whole_options(1)).unwrap();
        assert_eq!(rebuilt_indices(&report), vec![2]);
        assert!(sunk[&2] == data[2]);
        assert!(report.restored[0].verified);
        assert_eq!(source.data_bytes[2], 0, "the known-bad volume was read");
        assert_eq!(
            report.assessment.data[2].status,
            unrar_rs::DataVolumeStatus::Missing
        );

        let past = set.data_count;
        let error =
            stream_restore(&mut source, &restore_set, &[past], &whole_options(1)).unwrap_err();
        assert!(
            matches!(error, unrar_rs::VolumeRestoreError::InconsistentSet { .. }),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "inconsistent recovery set: known-bad data volume {past} is past the set's {past} data volumes"
            )
        );
    }
}

/// A present volume that fails its check is rebuilt with the absent ones.
/// Holding the rebuild whole, the restore drops it at the failed check and
/// decodes again from the volumes that passed. The damaged volume is read
/// once, at most, and no other more than twice.
#[test]
fn test_stream_restore_rebuilds_a_damaged_volume() {
    for (set, damaged, drop) in [
        (stream_rar5_set(), 2, vec![6]),
        (stream_rar5_set(), 5, vec![]),
        (stream_rar3_set(), 1, vec![3]),
        (stream_rar3_set(), 4, vec![]),
    ] {
        let (mut data, recovery) = set.load();
        let original = data[damaged].clone();
        flip_middle(&mut data[damaged]);
        let mut rebuilt = drop.clone();
        rebuilt.push(damaged);
        rebuilt.sort_unstable();
        for options in [whole_options(1), whole_options(4), sliced_options(4)] {
            let case = format!(
                "{} damaged, without {drop:?}, {} workers, {} bytes",
                (set.data)(damaged),
                options.workers,
                options.memory_bytes
            );
            let mut source = CountingSource::without(&data, &recovery, &drop);
            let restore_set = source.set();
            let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &options).unwrap();
            assert_eq!(rebuilt_indices(&report), rebuilt, "{case}");
            assert!(sunk[&damaged] == original, "{case}");
            for &index in &drop {
                assert!(sunk[&index] == data[index], "{case}: volume {index}");
            }
            assert!(
                report.restored.iter().all(|restored| restored.verified),
                "{case}"
            );
            assert_eq!(
                report.assessment.data[damaged].status,
                unrar_rs::DataVolumeStatus::CrcMismatch,
                "{case}"
            );
            for (index, bytes) in data.iter().enumerate() {
                let (len, read) = (bytes.len() as u64, source.data_bytes[index]);
                let most = if index == damaged { len } else { 2 * len };
                assert!(read <= most, "{case}: volume {index} read {read} bytes");
            }
        }
    }
}

/// A `.rev` whose CRC fails is reported and left out; the others rebuild
/// what they can.
#[test]
fn test_stream_restore_leaves_out_a_damaged_recovery_volume() {
    for set in [stream_rar5_set(), stream_rar3_set()] {
        let (data, mut recovery) = set.load();
        flip_middle(&mut recovery[0]);
        let mut source = CountingSource::without(&data, &recovery, &[3]);
        let restore_set = source.set();
        let (report, sunk) =
            stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
        assert!(sunk[&3] == data[3]);
        let rev = &report.assessment.recovery[0];
        assert!(
            matches!(rev.status, unrar_rs::RevTestStatus::CrcMismatch { .. }),
            "{:?}",
            rev.status
        );
        assert!(!rev.usable);
        assert_eq!(report.assessment.usable, 1);
        assert_eq!(
            source.rec_bytes[0],
            recovery[0].len() as u64,
            "the damaged .rev is read once, to check it"
        );

        let mut source = CountingSource::without(&data, &recovery, &[1, 3]);
        let restore_set = source.set();
        let error = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap_err();
        assert!(
            matches!(
                error,
                unrar_rs::VolumeRestoreError::Insufficient {
                    missing: 2,
                    usable: 1
                }
            ),
            "{error}"
        );
    }
}

/// `.rev`s given at each other's positions: their RAR5 headers and RAR3
/// footers say where they belong, and the restore refuses the set before
/// reading a data volume.
#[test]
fn test_stream_restore_refuses_recovery_volumes_out_of_place() {
    for (set, reason) in [
        (
            stream_rar5_set(),
            "its header numbers it as recovery volume 1",
        ),
        (
            stream_rar3_set(),
            "its footer numbers it as recovery volume 1",
        ),
    ] {
        let (data, mut recovery) = set.load();
        recovery.swap(0, 1);
        let mut source = CountingSource::without(&data, &recovery, &[3]);
        let restore_set = source.set();
        let error = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap_err();
        match &error {
            unrar_rs::VolumeRestoreError::CorruptRecoveryVolume {
                position: 0,
                reason: given,
            } => assert_eq!(given, reason),
            other => panic!("{other}"),
        }
        assert_eq!(
            error.to_string(),
            format!("recovery volume 0 is corrupt: {reason}")
        );
        assert!(source.data_bytes.iter().all(|&read| read == 0));
    }
}

/// A set given one data slot short, or one recovery slot over, disagrees
/// with the counts its `.rev`s state.
#[test]
fn test_stream_restore_refuses_a_set_of_another_shape() {
    for (set, short_reason) in [
        (
            stream_rar5_set(),
            "recovery volume 0 belongs to a set of 10 data and 2 recovery volumes, not 9 and 2",
        ),
        (
            stream_rar3_set(),
            "recovery volume 0's footer describes a set of 5 data and 2 recovery volumes, not 4 and 2",
        ),
    ] {
        let (data, recovery) = set.load();
        let revs = recovery.iter().cloned().map(Some).collect::<Vec<_>>();
        let short = data[..data.len() - 1].iter().cloned().map(Some).collect();
        let mut source = CountingSource::new(short, revs.clone());
        let restore_set = source.set();
        let error = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("inconsistent recovery set: {short_reason}")
        );

        let mut over = revs;
        over.push(None);
        let mut source = CountingSource::new(data.iter().cloned().map(Some).collect(), over);
        let restore_set = source.set();
        let error = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap_err();
        assert!(
            matches!(error, unrar_rs::VolumeRestoreError::InconsistentSet { .. }),
            "{error}"
        );
    }
}

/// RAR 3.0 `.rev`s carry no footer. With the footers of RARLAB's `.rev`s
/// zeroed in memory, nothing is checked on them and every one is used, and
/// the rebuild still lands on RARLAB's volumes, the last one cut at its
/// end-of-archive block. A damaged one goes unnoticed until the volume
/// rebuilt from it fails its check.
#[test]
fn test_stream_restore_rebuilds_a_rar30_set() {
    let set = stream_rar3_set();
    let (data, mut recovery) = set.load();
    for rev in &mut recovery {
        let len = rev.len();
        rev[len - 7..].fill(0);
    }
    for drop in [vec![2], vec![1, 4]] {
        let mut source = CountingSource::without(&data, &recovery, &drop);
        let restore_set = source.set();
        let (report, sunk) =
            stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
        for &index in &drop {
            assert!(sunk[&index] == data[index], "volume {index}");
        }
        assert!(report.restored.iter().all(|restored| restored.verified));
        assert!(
            report
                .assessment
                .recovery
                .iter()
                .all(|rev| { rev.status == unrar_rs::RevTestStatus::Unverifiable && rev.usable })
        );
    }

    flip_middle(&mut recovery[0]);
    let mut source = CountingSource::without(&data, &recovery, &[2]);
    let restore_set = source.set();
    let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
    assert!(sunk[&2] != data[2]);
    assert!(!report.restored[0].verified);
}

/// RAR writes a RAR 3.0 `.rev` as long as the longest data volume, so one
/// cut shorter is unusable rather than read as zeros past its end: with
/// RARLAB's footers zeroed and one `.rev` cut by 100 bytes, the restore
/// leaves it out, reads it only to check it, and rebuilds RARLAB's volume
/// from the other.
#[test]
fn test_stream_restore_leaves_out_a_cut_rar30_recovery_volume() {
    let set = stream_rar3_set();
    let (data, mut recovery) = set.load();
    for rev in &mut recovery {
        let len = rev.len();
        rev[len - 7..].fill(0);
    }
    recovery[0].truncate(924);
    let restore_set = unrar_rs::RestoreSet::new(
        data.iter()
            .enumerate()
            .map(|(index, bytes)| (index != 2).then_some(bytes.len() as u64))
            .collect(),
        recovery.iter().map(|rev| Some(rev.len() as u64)).collect(),
    );

    let mut source = CountingSource::without(&data, &recovery, &[2]);
    assert_eq!(restore_set, source.set());
    let assessment =
        unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &whole_options(1)).unwrap();
    assert_eq!(
        assessment.recovery[0].status,
        unrar_rs::RevTestStatus::InvalidHeader
    );
    assert!(!assessment.recovery[0].usable);
    assert_eq!(
        assessment.recovery[1].status,
        unrar_rs::RevTestStatus::Unverifiable
    );
    assert!(assessment.recovery[1].usable);
    assert!(assessment.is_sufficient());

    for options in [whole_options(1), sliced_options(1)] {
        let mut source = CountingSource::without(&data, &recovery, &[2]);
        let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &options).unwrap();
        assert!(sunk[&2] == data[2]);
        assert!(report.restored[0].verified);
        assert_eq!(source.rec_bytes[0], 924, "the cut .rev is only checked");
    }
}

/// A RAR5 set whose every `.rev` lost its signature shows no format in its
/// `.rev`s, and none shows a RAR 3.10 footer. Its data volumes start with
/// the RAR5 signature, so it is a RAR5 set without a `.rev` header to read,
/// not a RAR 3.0 set to rebuild garbage from, as are its volumes given in
/// more slots than a RAR3 set can have.
#[test]
fn test_stream_restore_takes_a_set_without_rev_signatures_by_its_data_volumes() {
    let set = stream_rar5_set();
    let (data, mut recovery) = set.load();
    for rev in &mut recovery {
        rev[..8].fill(0);
    }
    let mut spread = data
        .iter()
        .enumerate()
        .map(|(index, bytes)| (index != 3).then(|| bytes.clone()))
        .collect::<Vec<_>>();
    spread.resize(300, None);
    let sources = [
        CountingSource::without(&data, &recovery, &[3]),
        CountingSource::new(spread, recovery.iter().cloned().map(Some).collect()),
    ];
    for mut source in sources {
        let restore_set = source.set();
        let error = unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &whole_options(1))
            .unwrap_err();
        assert!(
            matches!(error, unrar_rs::VolumeRestoreError::NoRecoveryVolumes),
            "{error}"
        );
        let error = unrar_rs::restore_volume_set(
            &restore_set,
            &mut source,
            &[],
            &whole_options(1),
            &mut |index, _, _| panic!("volume {index} was rebuilt"),
        )
        .unwrap_err();
        assert!(
            matches!(error, unrar_rs::VolumeRestoreError::NoRecoveryVolumes),
            "{error}"
        );
    }
}

/// With RARLAB's RAR3 footers zeroed nothing in the `.rev`s says the set is
/// RAR3, so a data volume must: a RAR 3.0 set none of whose data volumes,
/// present and not known bad, has a main header that reads is refused, by
/// the assessment and the restore alike, before anything is rebuilt.
#[test]
fn test_stream_restore_refuses_a_rar30_set_without_a_rar3_data_volume() {
    let set = stream_rar3_set();
    let (data, mut recovery) = set.load();
    for rev in &mut recovery {
        let len = rev.len();
        rev[len - 7..].fill(0);
    }
    // The RAR 1.5-4.x signature zeroed: no main header reads.
    let unsigned = data
        .iter()
        .cloned()
        .map(|mut volume| {
            volume[..7].fill(0);
            volume
        })
        .collect::<Vec<_>>();
    let unread = "inconsistent recovery set: no recovery volume shows a RAR 3.10 footer, and none of the 4 data volumes read has a RAR 1.5-4.x main header that marks it a volume";
    let none = "inconsistent recovery set: no recovery volume shows a RAR 3.10 footer, and no data volume that is present and not known bad has a RAR 1.5-4.x main header to read";
    for (data, drop, known_bad, reason) in [
        (&unsigned, &[2][..], &[][..], unread),
        (&data, &[][..], &[0, 1, 2, 3, 4][..], none),
    ] {
        let mut source = CountingSource::without(data, &recovery, drop);
        let restore_set = source.set();
        let error =
            unrar_rs::assess_volume_set(&restore_set, &mut source, known_bad, &whole_options(1))
                .unwrap_err();
        assert!(
            matches!(error, unrar_rs::VolumeRestoreError::InconsistentSet { .. }),
            "{error}"
        );
        assert_eq!(error.to_string(), reason);
        let error = unrar_rs::restore_volume_set(
            &restore_set,
            &mut source,
            known_bad,
            &whole_options(1),
            &mut |index, _, _| panic!("volume {index} was rebuilt"),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), reason);
    }
}

/// A RAR5 table, under a header CRC32 that matches, that gives a data
/// volume more bytes than the `.rev`s' recovery data holds is not the set's:
/// the assessment and the restore refuse it from the `.rev`s alone, naming
/// the volume and both lengths, and nothing reaches the sink.
#[test]
fn test_stream_restore_refuses_a_table_longer_than_the_recovery_data() {
    let set = stream_rar5_set();
    let (data, mut recovery) = set.load();
    for rev in &mut recovery {
        set_rar5_rev_volume_size(rev, 9, 4 << 20);
    }
    let reason = "the data volume table gives data volume 9 4194304 bytes, more than the 1024 bytes of recovery data recovery volume 0 carries";
    for options in [whole_options(1), sliced_options(1)] {
        let mut source = CountingSource::without(&data, &recovery, &[9]);
        let restore_set = source.set();
        let error =
            unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &options).unwrap_err();
        match &error {
            unrar_rs::VolumeRestoreError::InconsistentSet { reason: given } => {
                assert_eq!(given, reason)
            }
            other => panic!("{other}"),
        }
        let error = unrar_rs::restore_volume_set(
            &restore_set,
            &mut source,
            &[],
            &options,
            &mut |index, _, _| panic!("volume {index} was rebuilt"),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("inconsistent recovery set: {reason}")
        );
        assert!(source.data_bytes.iter().all(|&read| read == 0));
    }
}

/// A sink that fails stops the restore, naming the volume it was handed.
#[test]
fn test_stream_restore_reports_a_failing_sink() {
    let set = stream_rar5_set();
    let (data, recovery) = set.load();
    for options in [whole_options(1), sliced_options(1)] {
        let mut source = CountingSource::without(&data, &recovery, &[3, 7]);
        let restore_set = source.set();
        let mut calls = 0;
        let error = unrar_rs::restore_volume_set(
            &restore_set,
            &mut source,
            &[],
            &options,
            &mut |_, _, _| {
                calls += 1;
                Err(std::io::Error::other("disk full"))
            },
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        match &error {
            unrar_rs::VolumeRestoreError::Io {
                volume: unrar_rs::VolumeRef::Output(3),
                source,
            } => assert_eq!(source.to_string(), "disk full"),
            other => panic!("{other}"),
        }
        assert_eq!(
            error.to_string(),
            "I/O error on the sink for rebuilt data volume 3: disk full"
        );
    }
}

/// A whole set: nothing rebuilt, the sink never called, each volume read
/// once.
#[test]
fn test_stream_restore_of_a_whole_set_rebuilds_nothing() {
    for set in [stream_rar5_set(), stream_rar3_set()] {
        let (data, recovery) = set.load();
        let mut source = CountingSource::without(&data, &recovery, &[]);
        let restore_set = source.set();
        let (report, sunk) =
            stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
        assert!(report.restored.is_empty());
        assert!(sunk.is_empty());
        assert!(report.assessment.is_complete());
        for (index, bytes) in data.iter().enumerate() {
            assert_eq!(
                source.data_bytes[index],
                bytes.len() as u64,
                "volume {index}"
            );
        }
        for (position, bytes) in recovery.iter().enumerate() {
            assert_eq!(
                source.rec_bytes[position],
                bytes.len() as u64,
                ".rev {position}"
            );
        }
    }
}

/// Over open files, the stream restore hands its sink exactly the bytes the
/// path restore writes.
#[test]
fn test_stream_restore_over_files_matches_the_path_restore() {
    let mut cases = vec![
        (stream_rar5_set(), vec![2, 9]),
        (stream_rar3_set(), vec![0, 4]),
        (stream_rar3_large_set(), vec![1, 2]),
    ];
    if stream_rar5_hp_set().present() {
        cases.push((stream_rar5_hp_set(), vec![1, 4]));
    } else {
        eprintln!("skipping the rar5_hp_recovery_volumes set: fixtures not present");
    }
    for (set, drop) in cases {
        let dir = tempfile::tempdir().unwrap();
        let copy = |from: std::path::PathBuf| {
            let to = dir.path().join(from.file_name().unwrap());
            std::fs::copy(&from, &to).unwrap();
            to
        };
        let paths = (0..set.data_count)
            .filter(|index| !drop.contains(index))
            .map(|index| copy(set.data_path(index)))
            .chain((0..set.rec_count).map(|position| copy(set.rev_path(position))))
            .collect::<Vec<_>>();
        unrar_rs::restore_volumes_from_paths(&paths, &rar5_restore_options(&dir)).unwrap();

        let open = |path: std::path::PathBuf| std::fs::File::open(path).unwrap();
        let mut source = unrar_rs::FileVolumeSource::new(
            (0..set.data_count)
                .map(|index| (!drop.contains(&index)).then(|| open(set.data_path(index))))
                .collect(),
            (0..set.rec_count)
                .map(|position| Some(open(set.rev_path(position))))
                .collect(),
        );
        let restore_set = source.restore_set().unwrap();
        let options = unrar_rs::StreamRestoreOptions::default();
        let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &options).unwrap();
        assert_eq!(rebuilt_indices(&report), drop);
        for restored in &report.restored {
            let written = std::fs::read(dir.path().join((set.data)(restored.index))).unwrap();
            assert!(
                sunk[&restored.index] == written,
                "{}: the stream restore differs from the path restore",
                (set.data)(restored.index)
            );
            assert_eq!(restored.crc32, crc32fast::hash(&written));
            assert!(restored.verified);
        }
    }
}

/// The assessment reads each present volume once, skips the known-bad ones,
/// and reports every volume.
#[test]
fn test_assess_volume_set_reports_every_volume() {
    let set = stream_rar5_set();
    let (original, recovery_original) = set.load();
    let (mut data, mut recovery) = (original.clone(), recovery_original.clone());
    flip_middle(&mut data[7]);
    flip_middle(&mut recovery[1]);
    let mut source = CountingSource::without(&data, &recovery, &[1]);
    let restore_set = source.set();
    let assessment =
        unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &whole_options(1)).unwrap();
    assert_eq!(assessment.format, unrar_rs::ArchiveFormat::Rar5);
    assert_eq!((assessment.data_count, assessment.recovery_count), (10, 2));
    for state in &assessment.data {
        let status = match state.index {
            1 => unrar_rs::DataVolumeStatus::Missing,
            7 => unrar_rs::DataVolumeStatus::CrcMismatch,
            _ => unrar_rs::DataVolumeStatus::Valid,
        };
        assert_eq!(state.status, status, "volume {}", state.index);
        let bytes = &original[state.index];
        assert_eq!(state.expected_len, Some(bytes.len() as u64));
        assert_eq!(state.crc32, Some(crc32fast::hash(bytes)));
    }
    assert_eq!(assessment.recovery[0].status, unrar_rs::RevTestStatus::Ok);
    assert!(assessment.recovery[0].usable);
    assert!(matches!(
        assessment.recovery[1].status,
        unrar_rs::RevTestStatus::CrcMismatch { .. }
    ));
    assert!(!assessment.recovery[1].usable);
    assert_eq!((assessment.missing, assessment.usable), (2, 1));
    assert!(!assessment.is_sufficient());
    for (index, bytes) in data.iter().enumerate() {
        let read = if index == 1 { 0 } else { bytes.len() as u64 };
        assert_eq!(source.data_bytes[index], read, "volume {index}");
    }
    for (position, bytes) in recovery.iter().enumerate() {
        assert_eq!(
            source.rec_bytes[position],
            bytes.len() as u64,
            ".rev {position}"
        );
    }

    let set = stream_rar3_set();
    let (mut data, recovery) = set.load();
    flip_middle(&mut data[2]);
    let mut source = CountingSource::without(&data, &recovery, &[0]);
    let restore_set = source.set();
    let assessment =
        unrar_rs::assess_volume_set(&restore_set, &mut source, &[4], &whole_options(1)).unwrap();
    assert_eq!(assessment.format, unrar_rs::ArchiveFormat::Rar4);
    for state in &assessment.data {
        let status = match state.index {
            0 | 4 => unrar_rs::DataVolumeStatus::Missing,
            2 => unrar_rs::DataVolumeStatus::CrcMismatch,
            _ => unrar_rs::DataVolumeStatus::Valid,
        };
        assert_eq!(state.status, status, "volume {}", state.index);
        assert_eq!((state.expected_len, state.crc32), (None, None));
    }
    assert!(
        assessment
            .recovery
            .iter()
            .all(|rev| { rev.status == unrar_rs::RevTestStatus::Ok && rev.usable })
    );
    assert_eq!((assessment.missing, assessment.usable), (3, 2));
    assert_eq!((source.data_bytes[0], source.data_bytes[4]), (0, 0));
    assert!(source.data_bytes[2] <= data[2].len() as u64);
    for index in [1, 3] {
        assert_eq!(source.data_bytes[index], data[index].len() as u64);
    }
}

/// An interrupted read is asked again; a read that claims more bytes than
/// it was given room for is refused.
#[test]
fn test_stream_restore_retries_interrupted_reads_and_refuses_overlong_ones() {
    struct Flaky {
        inner: CountingSource,
        calls: usize,
        overlong: bool,
    }

    impl Flaky {
        fn read(
            &mut self,
            into: &mut [u8],
            read: impl FnOnce(&mut CountingSource, &mut [u8]) -> std::io::Result<usize>,
        ) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls % 2 == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let count = read(&mut self.inner, into)?;
            Ok(if self.overlong { into.len() + 1 } else { count })
        }
    }

    impl unrar_rs::VolumeSource for Flaky {
        fn read_data(
            &mut self,
            index: usize,
            offset: u64,
            into: &mut [u8],
        ) -> std::io::Result<usize> {
            self.read(into, |inner, into| {
                unrar_rs::VolumeSource::read_data(inner, index, offset, into)
            })
        }

        fn read_recovery(
            &mut self,
            position: usize,
            offset: u64,
            into: &mut [u8],
        ) -> std::io::Result<usize> {
            self.read(into, |inner, into| {
                unrar_rs::VolumeSource::read_recovery(inner, position, offset, into)
            })
        }
    }

    let set = stream_rar5_set();
    let (data, recovery) = set.load();
    for overlong in [false, true] {
        let inner = CountingSource::without(&data, &recovery, &[3]);
        let restore_set = inner.set();
        let mut source = Flaky {
            inner,
            calls: 0,
            overlong,
        };
        let restored = stream_restore(&mut source, &restore_set, &[], &whole_options(1));
        if !overlong {
            let (_, sunk) = restored.unwrap();
            assert!(sunk[&3] == data[3]);
            continue;
        }
        let error = restored.unwrap_err();
        match &error {
            unrar_rs::VolumeRestoreError::Io {
                volume: unrar_rs::VolumeRef::Recovery(0),
                source,
            } => assert_eq!(source.kind(), std::io::ErrorKind::InvalidData),
            other => panic!("{other}"),
        }
        assert_eq!(
            error.to_string(),
            "I/O error on recovery volume 0: the source reported 17 bytes read into a 16-byte buffer"
        );
    }
}

/// A source that holds less of a volume than the set says, or a set that
/// gives a data volume another length than the `.rev` table: the data
/// volume is rebuilt, the `.rev` is unreadable, and a volume that passed its
/// check and then reads short stops the restore.
#[test]
fn test_stream_restore_judges_volumes_against_the_lengths_given() {
    let set = stream_rar5_set();
    let (data, recovery) = set.load();
    let revs = || recovery.iter().cloned().map(Some).collect::<Vec<_>>();
    let len = |bytes: &Vec<u8>| bytes.len() as u64;

    let mut slots = data.iter().cloned().map(Some).collect::<Vec<_>>();
    slots[3].as_mut().unwrap().truncate(600);
    let mut source = CountingSource::new(slots, revs());
    let mut restore_set = source.set();
    restore_set.data[3] = Some(len(&data[3]));
    let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
    assert_eq!(
        report.assessment.data[3].status,
        unrar_rs::DataVolumeStatus::WrongSize {
            expected: len(&data[3]),
            actual: 600
        }
    );
    assert!(sunk[&3] == data[3]);

    let mut source = CountingSource::without(&data, &recovery, &[]);
    let mut restore_set = source.set();
    restore_set.data[5] = Some(len(&data[5]) - 24);
    let (report, sunk) = stream_restore(&mut source, &restore_set, &[], &whole_options(1)).unwrap();
    assert_eq!(
        report.assessment.data[5].status,
        unrar_rs::DataVolumeStatus::WrongSize {
            expected: len(&data[5]),
            actual: len(&data[5]) - 24
        }
    );
    assert!(sunk[&5] == data[5]);
    assert_eq!(
        source.data_bytes[5], 0,
        "a volume of the wrong length was read"
    );

    let mut short_revs = revs();
    short_revs[1].as_mut().unwrap().truncate(500);
    let mut source = CountingSource::new(data.iter().cloned().map(Some).collect(), short_revs);
    let mut restore_set = source.set();
    restore_set.recovery[1] = Some(len(&recovery[1]));
    let assessment =
        unrar_rs::assess_volume_set(&restore_set, &mut source, &[], &whole_options(1)).unwrap();
    assert_eq!(
        assessment.recovery[1].status,
        unrar_rs::RevTestStatus::Unreadable {
            kind: std::io::ErrorKind::UnexpectedEof
        }
    );
    assert!(!assessment.recovery[1].usable);

    struct Fading {
        inner: CountingSource,
        len: u64,
    }

    impl unrar_rs::VolumeSource for Fading {
        fn read_data(
            &mut self,
            index: usize,
            offset: u64,
            into: &mut [u8],
        ) -> std::io::Result<usize> {
            if index == 0 && self.inner.data_bytes[0] >= self.len {
                return Ok(0);
            }
            unrar_rs::VolumeSource::read_data(&mut self.inner, index, offset, into)
        }

        fn read_recovery(
            &mut self,
            position: usize,
            offset: u64,
            into: &mut [u8],
        ) -> std::io::Result<usize> {
            unrar_rs::VolumeSource::read_recovery(&mut self.inner, position, offset, into)
        }
    }

    let inner = CountingSource::without(&data, &recovery, &[5]);
    let restore_set = inner.set();
    let mut source = Fading {
        inner,
        len: len(&data[0]),
    };
    let error = stream_restore(&mut source, &restore_set, &[], &sliced_options(1)).unwrap_err();
    match &error {
        unrar_rs::VolumeRestoreError::Io {
            volume: unrar_rs::VolumeRef::Data(0),
            source,
        } => assert_eq!(source.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("{other}"),
    }
    assert_eq!(
        error.to_string(),
        "I/O error on data volume 0: the volume ended at byte 0 when read again, short of the 1024 bytes it held when checked"
    );
}

/// A RAR 3.0 `.rev` carries no footer, so its length is all the plan can
/// hold it to: RAR writes each as long as the longest data volume. With
/// RARLAB's `.rev`s under RAR 3.0's `name<d>_<r>_<p>.rev` names and their
/// footers zeroed, both are usable and `Unverifiable`. One cut by 100 bytes
/// is `InvalidHeader` and unusable, as the stream restore lists it; the
/// other still covers the single loss, and the restore rebuilds RARLAB's
/// volume from it alone.
#[test]
fn test_plan_volume_restore_holds_a_rar30_rev_to_the_longest_data_volume() {
    let (dir, mut paths) = rar3_recovery_set_without(&[3]);
    let revs = [1, 2].map(|position| {
        let footered = dir
            .path()
            .join(format!("rar3_recovery_volumes.part{position}.rev"));
        let old_style = dir
            .path()
            .join(format!("rar3_recovery_volumes.part5_2_{position}.rev"));
        let mut bytes = std::fs::read(&footered).unwrap();
        let len = bytes.len();
        bytes[len - 7..].fill(0);
        std::fs::write(&old_style, bytes).unwrap();
        std::fs::remove_file(&footered).unwrap();
        old_style
    });
    paths.retain(|path| path.extension().is_some_and(|ext| ext != "rev"));
    paths.extend(revs.iter().cloned());
    let options = unrar_rs::RecoveryOptions {
        output_dir: Some(dir.path().to_path_buf()),
        overwrite_existing: false,
        verify_restored: true,
    };
    let view = |position: usize, status, usable| {
        (
            position,
            5 + position,
            revs[position].clone(),
            status,
            usable,
        )
    };

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            view(0, unrar_rs::RevTestStatus::Unverifiable, true),
            view(1, unrar_rs::RevTestStatus::Unverifiable, true),
        ]
    );
    assert_eq!(plan.usable_recovery_count(), 2);

    let len = std::fs::metadata(&revs[0]).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&revs[0])
        .unwrap()
        .set_len(len - 100)
        .unwrap();
    let before = dir_snapshot(&dir);

    let plan = unrar_rs::plan_volume_restore(&paths, &options).unwrap();

    assert_eq!(dir_snapshot(&dir), before);
    assert_eq!(
        recovery_volume_views(&plan),
        vec![
            view(0, unrar_rs::RevTestStatus::InvalidHeader, false),
            view(1, unrar_rs::RevTestStatus::Unverifiable, true),
        ]
    );
    assert_eq!(plan.usable_recovery_count(), 1);
    assert_eq!(plan.missing_volume_numbers(), vec![2]);
    assert!(plan.is_sufficient());

    let report = unrar_rs::restore_volumes_from_paths(&paths, &options).unwrap();

    assert_restore_matches_plan(&plan, &report);
    assert!(
        std::fs::read(rar3_volume(&dir, 3)).unwrap()
            == std::fs::read(fixture("rar4", "rar3_recovery_volumes.part3.rar")).unwrap()
    );
}
