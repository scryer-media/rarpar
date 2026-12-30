use super::*;
use std::sync::Arc;

impl RarArchive {
    pub(super) fn file_encryption_info(
        params: crate::header::FileEncryptionParams,
    ) -> FileEncryptionInfo {
        FileEncryptionInfo {
            version: params.version,
            kdf_count: params.kdf_count,
            salt: params.salt,
            iv: params.iv,
            check_data: params.check_data,
            psw_check_present: params.psw_check_present,
            use_hash_mac: params.use_hash_mac,
        }
    }

    pub(super) fn open_boxed_inner(
        reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
    ) -> RarResult<Self> {
        Self::open_boxed_with_scan(
            reader,
            password,
            kdf_cache,
            crate::short_read::HeaderScan::ForDecode,
        )
    }

    pub(super) fn open_boxed_with_scan(
        reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        scan: crate::short_read::HeaderScan,
    ) -> RarResult<Self> {
        Self::open_boxed_at_prefix(
            reader,
            password,
            kdf_cache,
            scan,
            None,
            MetadataBudget::default(),
        )
    }

    pub(super) fn open_boxed_at_prefix(
        mut reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        scan: crate::short_read::HeaderScan,
        resume: Option<PrefixCursor>,
        budget: MetadataBudget,
    ) -> RarResult<Self> {
        let format = if let Some(cursor) = &resume {
            reader
                .seek(SeekFrom::Start(cursor.offset))
                .map_err(RarError::from)?;
            match cursor.metadata {
                PrefixMetadata::Rar4(_) => ArchiveFormat::Rar4,
                PrefixMetadata::Rar5 { .. } => ArchiveFormat::Rar5,
            }
        } else {
            reader.seek(SeekFrom::Start(0)).map_err(RarError::from)?;
            signature::read_signature(&mut reader)?
        };
        let headers_start = reader.stream_position().map_err(RarError::from)?;
        tracing::debug!("detected format: {:?}", format);

        // Dispatch based on format.
        if format == ArchiveFormat::Rar14 {
            if matches!(scan, crate::short_read::HeaderScan::ThroughFile(_)) {
                return Err(RarError::CorruptArchive {
                    detail: "physical header prefixes are supported only for RAR4 and RAR5".into(),
                });
            }
            return Self::open_rar14(reader, password, kdf_cache, budget);
        }
        if format == ArchiveFormat::Rar4 {
            if scan == crate::short_read::HeaderScan::ForDecode {
                return Self::open_rar4(reader, password, kdf_cache, budget);
            }
            let previous_header = resume.as_ref().and_then(|cursor| match &cursor.metadata {
                PrefixMetadata::Rar4(header) => Some(header.clone()),
                _ => None,
            });
            let parsed = crate::rar4::resume_rar4_headers(
                &mut reader,
                password,
                &kdf_cache,
                scan,
                &mut None,
                previous_header,
                budget,
            )?;
            let cursor = Self::next_prefix_cursor(
                &mut reader,
                scan,
                resume.as_ref(),
                parsed.files.len(),
                parsed
                    .files
                    .last()
                    .map(|file| (file.data_offset, file.packed_size)),
                PrefixMetadata::Rar4(parsed.archive_header.clone()),
                0,
            )?;
            let mut archive = Self::open_rar4_parsed(reader, password, kdf_cache, format, parsed)?;
            archive.prefix_cursor = cursor;
            return Ok(archive);
        }

        let prefix = matches!(scan, crate::short_read::HeaderScan::ThroughFile(_));
        let mut parsed = if let Some(PrefixCursor {
            metadata: PrefixMetadata::Rar5 { main, encryption },
            ..
        }) = &resume
        {
            header::resume_headers_with_scan(
                &mut reader,
                password,
                &kdf_cache,
                scan,
                main.clone(),
                encryption.clone(),
                budget,
            )?
        } else {
            header::parse_headers_with_scan(
                &mut reader,
                password,
                &kdf_cache,
                header::HeaderParseOptions {
                    allow_quick_open: !prefix,
                },
                scan,
                budget,
            )?
        };

        let rr_already_parsed = parsed
            .services
            .iter()
            .any(|service| service.header.service_name() == "RR");
        if !prefix && !rr_already_parsed {
            let main = parsed.main.as_ref();
            let locator_rr = main.and_then(|m| m.recovery_record_offset);
            let mut rr_service = if let Some(rr_offset) = locator_rr {
                Self::rar5_locator_rr_service(&mut reader, rr_offset)?
            } else {
                None
            };
            if rr_service.is_none() && main.is_some_and(|m| m.has_recovery_record) {
                rr_service = Self::rar5_scan_rr_service(&mut reader, headers_start)?;
            }
            if let Some(service) = rr_service {
                parsed.services.push(service);
            }
        }

        let main = parsed.main.as_ref();
        let is_solid = main.is_some_and(|m| m.is_solid);
        let mut recovery_records = Self::rar5_recovery_records(&parsed.services);
        let has_recovery_record =
            main.is_some_and(|m| m.has_recovery_record) || !recovery_records.is_empty();
        let is_locked = main.is_some_and(|m| m.is_locked);

        let is_volume = main.is_some_and(|m| m.is_volume);

        let volume_number = match main.and_then(|m| m.volume_number) {
            Some(declared) => crate::limits::checked_volume_number(declared)?,
            None => 0,
        };

        let prefix_cursor = Self::next_prefix_cursor(
            &mut reader,
            scan,
            resume.as_ref(),
            parsed.files.len(),
            parsed
                .files
                .last()
                .map(|file| (file.header.data_offset, file.header.data_size)),
            PrefixMetadata::Rar5 {
                main: parsed.main.clone(),
                encryption: parsed.encryption.clone(),
            },
            volume_number,
        )?;

        let mut volume_set = if is_volume {
            let mut vs = VolumeSet::new();
            vs.add_volume(volume_number);
            vs
        } else {
            VolumeSet::single()
        };

        let more_volumes = parsed.end.as_ref().is_some_and(|e| e.more_volumes);

        if !more_volumes {
            volume_set.set_last_volume_seen();
        }

        // Build member entries from file headers.
        // For the first volume, each file header that doesn't have split_before
        // starts a new member. Files with split_before are continuations from
        // a previous volume (we'll reconcile when that volume is added).
        let mut members = Vec::new();

        for pf in parsed.files {
            let packed_hashes = Self::packed_hashes_for_split_segment(&pf.header, pf.hash.as_ref());
            let packed_hash_uses_mac = pf
                .file_encryption
                .as_ref()
                .is_some_and(|enc| enc.use_hash_mac);
            let segment = DataSegment::with_packed_hashes(
                volume_number,
                pf.header.data_offset,
                pf.header.data_size,
                packed_hashes,
                packed_hash_uses_mac,
            );
            let mut file_header = pf.header;
            file_header.is_encrypted = pf.is_encrypted;
            members.push(MemberEntry {
                file_header,
                is_encrypted: pf.is_encrypted,
                file_encryption: pf.file_encryption.map(Self::file_encryption_info),
                rar4_salt: None,
                hash: pf.hash,
                redirection: pf.redirection,
                owner: pf.owner,
                segments: vec![segment],
            });
        }

        let mut parsed_services = Vec::with_capacity(parsed.services.len());
        for service in parsed.services {
            let entry = {
                let packed_hashes = Self::packed_hashes_for_split_segment(
                    &service.header.inner,
                    service.hash.as_ref(),
                );
                let packed_hash_uses_mac = service
                    .file_encryption
                    .as_ref()
                    .is_some_and(|enc| enc.use_hash_mac);
                let segment = DataSegment::with_packed_hashes(
                    volume_number,
                    service.header.inner.data_offset,
                    service.header.inner.data_size,
                    packed_hashes,
                    packed_hash_uses_mac,
                );
                let mut file_header = service.header.inner;
                file_header.is_encrypted = service.is_encrypted;
                let ntfs_stream_name = (file_header.name == "STM")
                    .then(|| {
                        file_header
                            .service_subdata
                            .as_deref()
                            .map(crate::header::common::decode_utf8_prefix_until_nul)
                    })
                    .flatten();
                ServiceEntry {
                    header_offset: service.header.header_offset,
                    is_child: service.header.is_child,
                    is_inherited: service.header.is_inherited,
                    file_header,
                    is_encrypted: service.is_encrypted,
                    file_encryption: service.file_encryption.map(Self::file_encryption_info),
                    rar4_salt: None,
                    hash: service.hash,
                    comment_crc16: None,
                    ntfs_stream_name,
                    segments: vec![segment],
                }
            };
            parsed_services.push(entry);
        }
        let mut services = Vec::new();
        Self::integrate_service_entries(&mut services, volume_number, parsed_services);

        // Store the volume reader.
        let mut volumes: Vec<Option<VolumeData>> = Vec::new();
        while volumes.len() <= volume_number {
            volumes.push(None);
        }
        volumes[volume_number] = Some(VolumeData { reader });
        let mut header_metadata = HeaderMetadata::default();
        header_metadata.add(volume_number, parsed.metadata.used());

        Ok(RarArchive {
            format,
            is_solid,
            is_encrypted: parsed.is_encrypted,
            has_recovery_record,
            recovery_records: std::mem::take(&mut recovery_records),
            is_locked,
            has_authenticity_verification: false,
            has_locator: main.is_some_and(|m| m.has_locator),
            quick_open_offset: main.and_then(|m| m.quick_open_offset),
            recovery_record_offset: main.and_then(|m| m.recovery_record_offset),
            original_name: main.and_then(|m| m.original_name.clone()),
            original_name_raw: main.and_then(|m| m.original_name_raw.clone()),
            original_creation_time: main.and_then(|m| m.original_creation_time),
            volume_set,
            members,
            services,
            more_volumes,
            volumes,
            solid_decoder: None,
            solid_decoder_rar4: None,
            solid_next_index: 0,
            solid_poison: None,
            verify: true,
            restore_owners: false,
            execution: crate::decompress::policy::ExecutionPolicy::DEFAULT,
            limits: Limits::default(),
            password: password.map(String::from),
            kdf_cache,
            prefix_cursor,
            held_segments: None,
            header_metadata,
            outputs: Default::default(),
            catalog: super::chains::CatalogIndex::default(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn next_prefix_cursor(
        reader: &mut dyn ReadSeek,
        scan: crate::short_read::HeaderScan,
        previous: Option<&PrefixCursor>,
        count: usize,
        last_data: Option<(u64, u64)>,
        metadata: PrefixMetadata,
        volume: usize,
    ) -> RarResult<Option<PrefixCursor>> {
        let crate::short_read::HeaderScan::ThroughFile(requested) = scan else {
            return Ok(None);
        };
        let finished = count < requested.get();
        let offset = if !finished && let Some((offset, size)) = last_data {
            offset
                .checked_add(size)
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "RAR prefix data boundary overflow".into(),
                })?
        } else {
            reader.stream_position().map_err(RarError::from)?
        };
        let file_headers = previous
            .map_or(0, |cursor| cursor.file_headers)
            .checked_add(count)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR prefix header count overflow".into(),
            })?;
        if file_headers > crate::limits::MAX_HEADERS_PER_VOLUME {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::HeadersPerVolume,
                file_headers as u64,
                crate::limits::MAX_HEADERS_PER_VOLUME as u64,
                None,
            ));
        }
        Ok(Some(PrefixCursor {
            volume: previous.map_or(volume, |cursor| cursor.volume),
            offset,
            file_headers,
            finished,
            metadata,
        }))
    }

    /// Open a RAR4 archive.
    pub(super) fn open_rar4(
        mut reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        budget: MetadataBudget,
    ) -> RarResult<Self> {
        let parsed = crate::rar4::resume_rar4_headers(
            &mut reader,
            password,
            &kdf_cache,
            crate::short_read::HeaderScan::ForDecode,
            &mut None,
            None,
            budget,
        )?;
        Self::open_rar4_parsed(reader, password, kdf_cache, ArchiveFormat::Rar4, parsed)
    }

    /// Open a RAR 1.4 archive.
    pub(super) fn open_rar14(
        mut reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        budget: MetadataBudget,
    ) -> RarResult<Self> {
        let parsed = crate::rar4::parse_rar14_headers_within(&mut reader, budget)?;
        Self::open_rar4_parsed(reader, password, kdf_cache, ArchiveFormat::Rar14, parsed)
    }

    pub(super) fn open_rar4_parsed(
        reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        format: ArchiveFormat,
        parsed: crate::rar4::Rar4ParsedVolume,
    ) -> RarResult<Self> {
        let is_solid = parsed.archive_header.is_solid;
        let is_volume = parsed.archive_header.is_volume;
        let recovery_records = Self::rar4_recovery_records(&parsed.recovery_records);

        let mut volume_set = if is_volume {
            let mut vs = VolumeSet::new();
            vs.add_volume(0);
            vs
        } else {
            VolumeSet::single()
        };

        let more_volumes = parsed.end.as_ref().is_some_and(|e| e.more_volumes);
        if !more_volumes {
            volume_set.set_last_volume_seen();
        }

        let mut members = Vec::new();
        for fh in &parsed.files {
            let file_header = Self::rar4_to_file_header(fh, parsed.archive_header.is_solid);
            let segment = DataSegment::with_packed_hashes(
                0,
                fh.data_offset,
                fh.packed_size,
                Self::packed_hashes_for_split_segment(&file_header, None),
                false,
            );
            members.push(MemberEntry {
                file_header,
                is_encrypted: fh.is_encrypted,
                file_encryption: None,
                rar4_salt: fh.salt,
                hash: None,
                redirection: None,
                owner: fh.owner.clone(),
                segments: vec![segment],
            });
        }

        let mut services = Vec::new();
        Self::integrate_service_entries(
            &mut services,
            0,
            Self::rar4_service_entries(&parsed, format),
        );

        let volumes: Vec<Option<VolumeData>> = vec![Some(VolumeData { reader })];

        let mut archive = RarArchive {
            format,
            is_solid,
            is_encrypted: parsed.archive_header.is_encrypted,
            has_recovery_record: parsed.archive_header.has_recovery_record
                || !recovery_records.is_empty(),
            recovery_records,
            is_locked: parsed.archive_header.is_locked,
            has_authenticity_verification: parsed.archive_header.has_authenticity_verification,
            has_locator: false,
            quick_open_offset: None,
            recovery_record_offset: None,
            original_name: None,
            original_name_raw: None,
            original_creation_time: None,
            volume_set,
            members,
            services,
            more_volumes,
            volumes,
            solid_decoder: None,
            solid_decoder_rar4: None,
            solid_next_index: 0,
            solid_poison: None,
            verify: true,
            restore_owners: false,
            execution: crate::decompress::policy::ExecutionPolicy::DEFAULT,
            limits: Limits::default(),
            password: password.map(String::from),
            kdf_cache,
            prefix_cursor: None,
            held_segments: None,
            header_metadata: Default::default(),
            outputs: Default::default(),
            catalog: super::chains::CatalogIndex::default(),
        };
        archive.header_metadata.add(0, parsed.metadata.used());
        archive.hydrate_rar4_uowner_payloads();
        Ok(archive)
    }

    /// A one-volume RAR4 archive holding nothing but `reader`, for reading a
    /// service payload the headers already located: it reads that payload
    /// exactly as [`Self::open_rar4_parsed`]'s archive over the same reader
    /// does, with the same password, key cache and limits.
    pub(super) fn rar4_payload_reader(
        reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: Arc<crate::crypto::KdfCache>,
        format: ArchiveFormat,
    ) -> Self {
        RarArchive {
            format,
            is_solid: false,
            is_encrypted: false,
            has_recovery_record: false,
            recovery_records: Vec::new(),
            is_locked: false,
            has_authenticity_verification: false,
            has_locator: false,
            quick_open_offset: None,
            recovery_record_offset: None,
            original_name: None,
            original_name_raw: None,
            original_creation_time: None,
            volume_set: VolumeSet::single(),
            members: Vec::new(),
            services: Vec::new(),
            more_volumes: false,
            volumes: vec![Some(VolumeData { reader })],
            solid_decoder: None,
            solid_decoder_rar4: None,
            solid_next_index: 0,
            solid_poison: None,
            verify: true,
            restore_owners: false,
            execution: crate::decompress::policy::ExecutionPolicy::DEFAULT,
            limits: Limits::default(),
            password: password.map(String::from),
            kdf_cache,
            prefix_cursor: None,
            held_segments: None,
            header_metadata: Default::default(),
            outputs: Default::default(),
            catalog: super::chains::CatalogIndex::default(),
        }
    }

    /// One RAR4 volume's service, old-style service and comment headers as
    /// the service entries of volume 0, in the order they are integrated.
    pub(super) fn rar4_service_entries(
        parsed: &crate::rar4::Rar4ParsedVolume,
        format: ArchiveFormat,
    ) -> Vec<ServiceEntry> {
        let mut parsed_services = Vec::new();
        for fh in &parsed.services {
            let file_header = Self::rar4_to_file_header(fh, parsed.archive_header.is_solid);
            let entry = ServiceEntry {
                header_offset: fh.data_offset,
                is_child: false,
                is_inherited: false,
                segments: vec![DataSegment::with_packed_hashes(
                    0,
                    fh.data_offset,
                    fh.packed_size,
                    Self::packed_hashes_for_split_segment(&file_header, None),
                    false,
                )],
                file_header,
                is_encrypted: fh.is_encrypted,
                file_encryption: None,
                rar4_salt: fh.salt,
                hash: None,
                comment_crc16: None,
                ntfs_stream_name: None,
            };
            parsed_services.push(entry);
        }
        for old_service in &parsed.old_services {
            if let Some(entry) = Self::rar4_old_service_to_service_entry(old_service, 0, format) {
                parsed_services.push(entry);
            }
        }
        for comment in &parsed.comments {
            let entry = Self::rar4_comment_to_service_entry(comment, 0, format);
            parsed_services.push(entry);
        }
        parsed_services
    }

    fn rar5_recovery_records(services: &[crate::header::ParsedService]) -> Vec<RecoveryRecordInfo> {
        services
            .iter()
            .filter(|service| service.header.service_name() == "RR")
            .map(|service| {
                Self::rar5_recovery_record_info(
                    service.header.header_offset,
                    service.header.inner.data_offset,
                    service.header.inner.data_size,
                    service.header.inner.service_subdata.as_deref(),
                )
            })
            .collect()
    }

    fn rar5_service_entry_recovery_records(services: &[ServiceEntry]) -> Vec<RecoveryRecordInfo> {
        services
            .iter()
            .filter(|service| service.file_header.name == "RR")
            .map(|service| {
                Self::rar5_recovery_record_info(
                    service.header_offset,
                    service.file_header.data_offset,
                    service.file_header.data_size,
                    service.file_header.service_subdata.as_deref(),
                )
            })
            .collect()
    }

    fn rar5_recovery_record_info(
        header_offset: u64,
        data_offset: u64,
        data_size: u64,
        service_subdata: Option<&[u8]>,
    ) -> RecoveryRecordInfo {
        RecoveryRecordInfo {
            format: ArchiveFormat::Rar5,
            kind: RecoveryRecordKind::Rar5Service,
            offset: header_offset,
            data_offset,
            data_size,
            protected_size: Some(header_offset),
            recovery_sectors: None,
            total_blocks: None,
            recovery_percent: service_subdata
                .and_then(|data| crate::vint::read_vint(data).ok().map(|(value, _)| value)),
        }
    }

    pub(super) fn refresh_rar5_recovery_records_from_services(&mut self) {
        if self.format != ArchiveFormat::Rar5 {
            return;
        }

        self.recovery_records
            .retain(|record| record.format != ArchiveFormat::Rar5);
        let records = Self::rar5_service_entry_recovery_records(&self.services);
        if !records.is_empty() {
            self.has_recovery_record = true;
            self.recovery_records.extend(records);
        }
    }

    fn rar5_locator_rr_service(
        reader: &mut Box<dyn ReadSeek>,
        offset: u64,
    ) -> RarResult<Option<crate::header::ParsedService>> {
        let current = reader.stream_position().map_err(RarError::from)?;
        let mut parsed = None;

        if reader.seek(SeekFrom::Start(offset)).is_ok() {
            let raw_result = {
                let mut rr_reader = reader.as_mut();
                crate::header::common::read_raw_header(&mut rr_reader)
            };

            if let Ok(Some(raw)) = raw_result
                && raw.header_type == crate::header::common::HeaderType::Service
            {
                let data_offset =
                    raw.offset + 4 + raw.header_size_vint_len as u64 + raw.header_size;
                if let Ok(service) = crate::header::parse_service_from_raw(&raw, data_offset)
                    && service.header.service_name() == "RR"
                {
                    parsed = Some(service);
                }
            }
        }

        reader
            .seek(SeekFrom::Start(current))
            .map_err(RarError::from)?;
        Ok(parsed)
    }

    fn rar5_scan_rr_service(
        reader: &mut Box<dyn ReadSeek>,
        headers_start: u64,
    ) -> RarResult<Option<crate::header::ParsedService>> {
        let current = reader.stream_position().map_err(RarError::from)?;
        let mut parsed = None;

        if reader.seek(SeekFrom::Start(headers_start)).is_ok()
            && let Ok(mut window) = crate::header::window::scan_window(reader)
        {
            loop {
                let raw = crate::header::common::read_raw_header(&mut window);
                let Ok(Some(raw)) = raw else {
                    break;
                };

                if raw.header_type == crate::header::common::HeaderType::EndArchive {
                    break;
                }

                if raw.header_type == crate::header::common::HeaderType::Service {
                    let data_offset =
                        raw.offset + 4 + raw.header_size_vint_len as u64 + raw.header_size;
                    if let Ok(service) = crate::header::parse_service_from_raw(&raw, data_offset)
                        && service.header.service_name() == "RR"
                    {
                        parsed = Some(service);
                        break;
                    }
                }

                if crate::header::common::skip_data_area(&mut window, &raw).is_err() {
                    break;
                }
            }
        }

        reader
            .seek(SeekFrom::Start(current))
            .map_err(RarError::from)?;
        Ok(parsed)
    }

    fn rar4_recovery_records(
        records: &[crate::rar4::types::Rar4RecoveryRecord],
    ) -> Vec<RecoveryRecordInfo> {
        records
            .iter()
            .map(|record| RecoveryRecordInfo {
                format: ArchiveFormat::Rar4,
                kind: RecoveryRecordKind::Rar4Protect,
                offset: record.header_offset,
                data_offset: record.data_offset,
                data_size: record.data_size,
                protected_size: Some(record.header_offset),
                recovery_sectors: Some(record.recovery_sectors),
                total_blocks: Some(record.total_blocks),
                recovery_percent: None,
            })
            .collect()
    }

    pub(super) fn rar4_comment_to_service_entry(
        comment: &crate::rar4::types::Rar4CommentHeader,
        volume_index: usize,
        format: crate::types::ArchiveFormat,
    ) -> ServiceEntry {
        ServiceEntry {
            header_offset: comment.header_offset,
            is_child: false,
            is_inherited: false,
            file_header: FileHeader {
                name: "CMT".to_string(),
                name_raw: Some(b"CMT".to_vec()),
                unpacked_size: Some(comment.unpacked_size as u64),
                attributes: crate::types::FileAttributes(0),
                mtime: None,
                ctime: None,
                atime: None,
                data_crc32: None,
                data_hash: None,
                compression: crate::types::CompressionInfo {
                    format,
                    version: comment.unpack_version,
                    solid: false,
                    method: match comment.method {
                        crate::rar4::types::Rar4Method::Store => CompressionMethod::Store,
                        crate::rar4::types::Rar4Method::Fastest => CompressionMethod::Fastest,
                        crate::rar4::types::Rar4Method::Fast => CompressionMethod::Fast,
                        crate::rar4::types::Rar4Method::Normal => CompressionMethod::Normal,
                        crate::rar4::types::Rar4Method::Good => CompressionMethod::Good,
                        crate::rar4::types::Rar4Method::Best => CompressionMethod::Best,
                        crate::rar4::types::Rar4Method::Unknown(c) => CompressionMethod::Unknown(c),
                    },
                    dict_size: 0x10000,
                },
                host_os: crate::types::HostOs::Unknown(0),
                is_directory: false,
                file_flags: 0,
                data_size: comment.packed_size,
                split_before: false,
                split_after: false,
                data_offset: comment.data_offset,
                is_encrypted: false,
                version: None,
                service_subdata: None,
            },
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            comment_crc16: (format != crate::types::ArchiveFormat::Rar14).then_some(comment.crc16),
            ntfs_stream_name: None,
            segments: vec![DataSegment::new(
                volume_index,
                comment.data_offset,
                comment.packed_size,
            )],
        }
    }

    pub(super) fn rar4_old_service_to_service_entry(
        service: &crate::rar4::types::Rar4OldServiceHeader,
        volume_index: usize,
        format: crate::types::ArchiveFormat,
    ) -> Option<ServiceEntry> {
        let (
            name,
            unpacked_size,
            unpack_version,
            method,
            crc32,
            ntfs_stream_name,
            service_subdata,
            host_os,
        ) = match &service.data {
            crate::rar4::types::Rar4OldServiceData::UnixOwner => (
                "UOW",
                service.data_size.min(u64::from(u32::MAX)) as u32,
                0,
                crate::rar4::types::Rar4Method::Store,
                None,
                None,
                None,
                crate::types::HostOs::Unix,
            ),
            crate::rar4::types::Rar4OldServiceData::NtAcl {
                unpacked_size,
                unpack_version,
                method,
                crc32,
            } => (
                "ACL",
                *unpacked_size,
                *unpack_version,
                *method,
                Some(*crc32),
                None,
                None,
                crate::types::HostOs::Windows,
            ),
            crate::rar4::types::Rar4OldServiceData::Stream {
                unpacked_size,
                unpack_version,
                method,
                crc32,
                stream_name,
                stream_name_raw,
            } => (
                "STM",
                *unpacked_size,
                *unpack_version,
                *method,
                Some(*crc32),
                Some(stream_name.clone()),
                Some(stream_name_raw.clone()),
                crate::types::HostOs::Windows,
            ),
            crate::rar4::types::Rar4OldServiceData::Unknown => return None,
        };

        let method = match method {
            crate::rar4::types::Rar4Method::Store => CompressionMethod::Store,
            crate::rar4::types::Rar4Method::Fastest => CompressionMethod::Fastest,
            crate::rar4::types::Rar4Method::Fast => CompressionMethod::Fast,
            crate::rar4::types::Rar4Method::Normal => CompressionMethod::Normal,
            crate::rar4::types::Rar4Method::Good => CompressionMethod::Good,
            crate::rar4::types::Rar4Method::Best => CompressionMethod::Best,
            crate::rar4::types::Rar4Method::Unknown(c) => CompressionMethod::Unknown(c),
        };

        Some(ServiceEntry {
            header_offset: service.header_offset,
            is_child: false,
            is_inherited: false,
            file_header: FileHeader {
                name: name.to_string(),
                name_raw: Some(name.as_bytes().to_vec()),
                unpacked_size: Some(u64::from(unpacked_size)),
                attributes: crate::types::FileAttributes(0),
                mtime: None,
                ctime: None,
                atime: None,
                data_crc32: crc32,
                data_hash: None,
                compression: crate::types::CompressionInfo {
                    format,
                    version: unpack_version,
                    solid: false,
                    method,
                    dict_size: 0x10000,
                },
                host_os,
                is_directory: false,
                file_flags: 0,
                data_size: service.data_size,
                split_before: false,
                split_after: false,
                data_offset: service.data_offset,
                is_encrypted: false,
                version: None,
                service_subdata,
            },
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            comment_crc16: None,
            ntfs_stream_name,
            segments: vec![DataSegment::new(
                volume_index,
                service.data_offset,
                service.data_size,
            )],
        })
    }

    /// Convert a RAR4 file header to the unified FileHeader type.
    pub(super) fn rar4_to_file_header(
        fh: &crate::rar4::types::Rar4FileHeader,
        archive_solid: bool,
    ) -> FileHeader {
        FileHeader {
            name: fh.name.clone(),
            name_raw: fh.name_raw.clone(),
            unpacked_size: fh.unpacked_size,
            attributes: crate::types::FileAttributes(fh.attributes as u64),
            mtime: fh
                .mtime_precise
                .or_else(|| crate::rar4::dos_datetime_to_system_time(fh.mtime)),
            ctime: fh.ctime,
            atime: fh.atime,
            data_crc32: (!fh.is_rar14).then_some(fh.crc32),
            data_hash: Some(if fh.is_rar14 {
                crate::types::DataHash::Rar14(fh.crc32 as u16)
            } else {
                crate::types::DataHash::Crc32(fh.crc32)
            }),
            compression: crate::types::CompressionInfo {
                format: if fh.is_rar14 {
                    crate::types::ArchiveFormat::Rar14
                } else {
                    crate::types::ArchiveFormat::Rar4
                },
                version: fh.unpack_version,
                solid: Self::rar4_effective_solid(fh, archive_solid),
                method: match fh.method {
                    crate::rar4::types::Rar4Method::Store => CompressionMethod::Store,
                    crate::rar4::types::Rar4Method::Fastest => CompressionMethod::Fastest,
                    crate::rar4::types::Rar4Method::Fast => CompressionMethod::Fast,
                    crate::rar4::types::Rar4Method::Normal => CompressionMethod::Normal,
                    crate::rar4::types::Rar4Method::Good => CompressionMethod::Good,
                    crate::rar4::types::Rar4Method::Best => CompressionMethod::Best,
                    crate::rar4::types::Rar4Method::Unknown(c) => CompressionMethod::Unknown(c),
                },
                dict_size: fh.dict_size,
            },
            is_directory: fh.is_directory,
            host_os: match fh.host_os {
                crate::rar4::types::Rar4HostOs::Windows => crate::types::HostOs::Windows,
                crate::rar4::types::Rar4HostOs::Unix => crate::types::HostOs::Unix,
                crate::rar4::types::Rar4HostOs::MacOs => crate::types::HostOs::Darwin,
                // Only Darwin/macOS, Linux/Unix, and Windows behavior is
                // mapped. Other RAR4 host ids are legacy archive origins, not
                // supported extraction targets, so keep them intentionally
                // unmapped.
                crate::rar4::types::Rar4HostOs::MsDos => crate::types::HostOs::Unknown(0),
                crate::rar4::types::Rar4HostOs::Os2 => crate::types::HostOs::Unknown(1),
                crate::rar4::types::Rar4HostOs::BeOs => crate::types::HostOs::Unknown(5),
                crate::rar4::types::Rar4HostOs::Unknown(v) => {
                    crate::types::HostOs::Unknown(v as u64)
                }
            },
            split_before: fh.split_before,
            split_after: fh.split_after,
            file_flags: u64::from(fh.flags),
            data_size: fh.packed_size,
            data_offset: fh.data_offset,
            is_encrypted: fh.is_encrypted,
            version: fh.version,
            service_subdata: fh.service_subdata.clone(),
        }
    }

    pub(super) fn rar4_effective_solid(
        fh: &crate::rar4::types::Rar4FileHeader,
        archive_solid: bool,
    ) -> bool {
        // RAR 1.3 through RAR 1.5 use the archive-level solid flag because
        // those formats do not reliably store a per-file solid bit.
        fh.is_solid || (archive_solid && fh.unpack_version <= 15)
    }
}

#[cfg(test)]
mod tests {
    // These tests drive the pre-0.9.0 buffered entry point on purpose: it is
    // still part of the crate's surface until 0.10.0, and holding the decoder
    // to it here is what proves the wrappers stay honest.
    #![allow(deprecated)]
    use super::*;
    use crate::header::file::FileHeader as Rar5FileHeader;
    use crate::header::{ParsedService, service::ServiceHeader};
    use crate::types::{CompressionInfo, CompressionMethod, FileAttributes, HostOs};

    fn service_header(name: &str, subdata: Option<Vec<u8>>) -> ServiceHeader {
        ServiceHeader {
            header_offset: 123,
            is_child: false,
            is_inherited: false,
            inner: Rar5FileHeader {
                name: name.to_string(),
                name_raw: Some(name.as_bytes().to_vec()),
                unpacked_size: Some(0),
                attributes: FileAttributes(0),
                mtime: None,
                ctime: None,
                atime: None,
                data_crc32: None,
                data_hash: None,
                compression: CompressionInfo {
                    format: ArchiveFormat::Rar5,
                    version: 0,
                    solid: false,
                    method: CompressionMethod::Store,
                    dict_size: 0,
                },
                host_os: HostOs::Unknown(0),
                is_directory: false,
                file_flags: 0,
                data_size: 4096,
                split_before: false,
                split_after: false,
                data_offset: 456,
                is_encrypted: false,
                version: None,
                service_subdata: subdata,
            },
        }
    }

    fn parsed_service(name: &str, subdata: Option<Vec<u8>>) -> ParsedService {
        ParsedService {
            header: service_header(name, subdata),
            is_encrypted: false,
            file_encryption: None,
            hash: None,
        }
    }

    #[test]
    fn rar5_rr_service_is_exposed_as_recovery_metadata() {
        let percent = crate::vint::encode_vint(250);
        let records = RarArchive::rar5_recovery_records(&[parsed_service("RR", Some(percent))]);

        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.format, ArchiveFormat::Rar5);
        assert_eq!(record.kind, RecoveryRecordKind::Rar5Service);
        assert_eq!(record.offset, 123);
        assert_eq!(record.data_offset, 456);
        assert_eq!(record.data_size, 4096);
        assert_eq!(record.protected_size, Some(123));
        assert_eq!(record.recovery_percent, Some(250));
    }

    #[test]
    fn non_rr_service_is_not_recovery_metadata() {
        assert!(RarArchive::rar5_recovery_records(&[parsed_service("CMT", None)]).is_empty());
    }

    #[test]
    fn rar4_protect_header_is_exposed_as_recovery_metadata() {
        let records =
            RarArchive::rar4_recovery_records(&[crate::rar4::types::Rar4RecoveryRecord {
                header_offset: 1000,
                data_offset: 1026,
                data_size: 8192,
                version: 3,
                recovery_sectors: 7,
                total_blocks: 99,
                mark: *b"Protect!",
            }]);

        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.format, ArchiveFormat::Rar4);
        assert_eq!(record.kind, RecoveryRecordKind::Rar4Protect);
        assert_eq!(record.offset, 1000);
        assert_eq!(record.protected_size, Some(1000));
        assert_eq!(record.recovery_sectors, Some(7));
        assert_eq!(record.total_blocks, Some(99));
    }

    #[test]
    fn rar4_old_stream_service_becomes_ntfs_stream_entry() {
        let service = crate::rar4::types::Rar4OldServiceHeader {
            header_offset: 100,
            data_offset: 200,
            data_size: 12,
            subtype: 2,
            level: 0,
            data: crate::rar4::types::Rar4OldServiceData::Stream {
                unpacked_size: 12,
                unpack_version: 20,
                method: crate::rar4::types::Rar4Method::Store,
                crc32: 0x1234_5678,
                stream_name: ":stream".to_string(),
                stream_name_raw: b":stream".to_vec(),
            },
        };

        let entry = RarArchive::rar4_old_service_to_service_entry(&service, 2, ArchiveFormat::Rar4)
            .expect("stream service should convert");

        assert_eq!(entry.file_header.name, "STM");
        assert_eq!(entry.file_header.data_crc32, Some(0x1234_5678));
        assert_eq!(entry.file_header.unpacked_size, Some(12));
        assert_eq!(entry.file_header.compression.version, 20);
        assert_eq!(
            entry.file_header.service_subdata.as_deref(),
            Some(&b":stream"[..])
        );
        assert_eq!(entry.ntfs_stream_name.as_deref(), Some(":stream"));
        assert_eq!(entry.segments[0].volume_index, 2);
        assert_eq!(entry.segments[0].data_offset, 200);
    }

    #[test]
    fn rar4_old_uowner_service_becomes_unix_owner_entry() {
        let service = crate::rar4::types::Rar4OldServiceHeader {
            header_offset: 100,
            data_offset: 200,
            data_size: 17,
            subtype: 0x101,
            level: 0,
            data: crate::rar4::types::Rar4OldServiceData::UnixOwner,
        };

        let entry = RarArchive::rar4_old_service_to_service_entry(&service, 2, ArchiveFormat::Rar4)
            .expect("UOW service should convert");

        assert_eq!(entry.file_header.name, "UOW");
        assert_eq!(entry.file_header.data_crc32, None);
        assert_eq!(entry.file_header.unpacked_size, Some(17));
        assert_eq!(entry.file_header.compression.version, 0);
        assert_eq!(
            entry.file_header.compression.method,
            CompressionMethod::Store
        );
        assert_eq!(entry.file_header.host_os, HostOs::Unix);
        assert_eq!(entry.file_header.service_subdata, None);
        assert_eq!(entry.ntfs_stream_name, None);
        assert_eq!(entry.segments[0].volume_index, 2);
        assert_eq!(entry.segments[0].data_offset, 200);
        assert_eq!(entry.segments[0].data_size, 17);
    }

    #[test]
    fn rar4_old_acl_service_becomes_ntfs_acl_entry() {
        let service = crate::rar4::types::Rar4OldServiceHeader {
            header_offset: 100,
            data_offset: 200,
            data_size: 12,
            subtype: 1,
            level: 0,
            data: crate::rar4::types::Rar4OldServiceData::NtAcl {
                unpacked_size: 34,
                unpack_version: 20,
                method: crate::rar4::types::Rar4Method::Normal,
                crc32: 0x1234_5678,
            },
        };

        let entry = RarArchive::rar4_old_service_to_service_entry(&service, 2, ArchiveFormat::Rar4)
            .expect("ACL service should convert");

        assert_eq!(entry.file_header.name, "ACL");
        assert_eq!(entry.file_header.data_crc32, Some(0x1234_5678));
        assert_eq!(entry.file_header.unpacked_size, Some(34));
        assert_eq!(entry.file_header.compression.version, 20);
        assert_eq!(
            entry.file_header.compression.method,
            CompressionMethod::Normal
        );
        assert_eq!(entry.file_header.host_os, HostOs::Windows);
        assert_eq!(entry.file_header.service_subdata, None);
        assert_eq!(entry.ntfs_stream_name, None);
        assert_eq!(entry.segments[0].volume_index, 2);
        assert_eq!(entry.segments[0].data_offset, 200);
    }

    #[test]
    fn rar4_file_header_conversion_preserves_times_and_version() {
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let ctime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(20);
        let atime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(30);
        let fh = crate::rar4::types::Rar4FileHeader {
            is_rar14: false,
            flags: crate::rar4::types::file_flags::VERSION,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: crate::rar4::types::Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: Some(mtime),
            ctime: Some(ctime),
            atime: Some(atime),
            version: Some(42),
            unpack_version: 29,
            method: crate::rar4::types::Rar4Method::Store,
            dict_size: 0,
            name: "report.txt;42".to_string(),
            name_raw: Some(b"report.txt;42".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        let converted = RarArchive::rar4_to_file_header(&fh, false);
        assert_eq!(converted.name_raw.as_deref(), Some(&b"report.txt;42"[..]));
        assert_eq!(converted.mtime, Some(mtime));
        assert_eq!(converted.ctime, Some(ctime));
        assert_eq!(converted.atime, Some(atime));
        assert_eq!(converted.version, Some(42));
        assert_eq!(
            converted.file_flags,
            u64::from(crate::rar4::types::file_flags::VERSION)
        );
    }

    #[test]
    fn rar4_file_header_conversion_host_system_matches_rar_behavior() {
        let mut fh = crate::rar4::types::Rar4FileHeader {
            is_rar14: false,
            flags: 0,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: crate::rar4::types::Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: None,
            ctime: None,
            atime: None,
            version: None,
            unpack_version: 29,
            method: crate::rar4::types::Rar4Method::Store,
            dict_size: 0,
            name: "host.txt".to_string(),
            name_raw: Some(b"host.txt".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        fh.host_os = crate::rar4::types::Rar4HostOs::Windows;
        assert_eq!(
            RarArchive::rar4_to_file_header(&fh, false).host_os,
            HostOs::Windows
        );

        fh.host_os = crate::rar4::types::Rar4HostOs::Unix;
        assert_eq!(
            RarArchive::rar4_to_file_header(&fh, false).host_os,
            HostOs::Unix
        );

        fh.host_os = crate::rar4::types::Rar4HostOs::MacOs;
        assert_eq!(
            RarArchive::rar4_to_file_header(&fh, false).host_os,
            HostOs::Darwin
        );

        for (host, expected) in [
            (crate::rar4::types::Rar4HostOs::MsDos, 0),
            (crate::rar4::types::Rar4HostOs::Os2, 1),
            (crate::rar4::types::Rar4HostOs::BeOs, 5),
        ] {
            fh.host_os = host;
            assert_eq!(
                RarArchive::rar4_to_file_header(&fh, false).host_os,
                HostOs::Unknown(expected)
            );
        }

        fh.host_os = crate::rar4::types::Rar4HostOs::Unknown(42);
        assert_eq!(
            RarArchive::rar4_to_file_header(&fh, false).host_os,
            HostOs::Unknown(42)
        );
    }

    #[test]
    fn rar15_effective_solid_uses_archive_flag_like_rar_behavior() {
        let mut fh = crate::rar4::types::Rar4FileHeader {
            is_rar14: false,
            flags: 0,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: crate::rar4::types::Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: None,
            ctime: None,
            atime: None,
            version: None,
            unpack_version: 15,
            method: crate::rar4::types::Rar4Method::Normal,
            dict_size: 0x10000,
            name: "old-solid.txt".to_string(),
            name_raw: Some(b"old-solid.txt".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        assert!(RarArchive::rar4_to_file_header(&fh, true).compression.solid);
        assert!(
            !RarArchive::rar4_to_file_header(&fh, false)
                .compression
                .solid
        );

        fh.unpack_version = 20;
        assert!(!RarArchive::rar4_to_file_header(&fh, true).compression.solid);

        fh.unpack_version = 29;
        fh.is_solid = true;
        assert!(
            RarArchive::rar4_to_file_header(&fh, false)
                .compression
                .solid
        );
    }

    fn build_rar14_store_archive(name: &str, data: &[u8], checksum: Option<u16>) -> Vec<u8> {
        build_rar14_store_archive_ex(name, data, checksum, 0, 2)
    }

    /// A RAR 1.4 archive of one member, its method byte as RAR 1.4 writes
    /// it: raw, 0 for store.
    fn build_rar14_store_archive_ex(
        name: &str,
        data: &[u8],
        checksum: Option<u16>,
        flags: u8,
        unpack_marker: u8,
    ) -> Vec<u8> {
        build_rar14_archive(name, data, checksum, flags, unpack_marker, 0)
    }

    fn build_rar14_archive(
        name: &str,
        data: &[u8],
        checksum: Option<u16>,
        flags: u8,
        unpack_marker: u8,
        method: u8,
    ) -> Vec<u8> {
        let checksum = checksum.unwrap_or_else(|| crate::rar4::header::checksum14_update(0, data));
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= u8::MAX as usize);
        let head_size = 21u16 + name_bytes.len() as u16;

        let mut out = Vec::new();
        out.extend_from_slice(&crate::signature::RAR14_SIGNATURE);
        out.extend_from_slice(&7u16.to_le_bytes());
        out.push(0); // main flags

        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&head_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // DOS mtime
        out.push(0); // attrs
        out.push(flags);
        out.push(unpack_marker);
        out.push(name_bytes.len() as u8);
        out.push(method);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        out
    }

    fn rar13_encrypt(password: &str, data: &[u8]) -> Vec<u8> {
        let mut key = [0u8; 3];
        for &byte in password.as_bytes() {
            key[0] = key[0].wrapping_add(byte);
            key[1] ^= byte;
            key[2] = key[2].wrapping_add(byte).rotate_left(1);
        }

        let mut encrypted = Vec::with_capacity(data.len());
        for &byte in data {
            key[1] = key[1].wrapping_add(key[2]);
            key[0] = key[0].wrapping_add(key[1]);
            encrypted.push(byte.wrapping_add(key[0]));
        }
        encrypted
    }

    fn build_rar14_archive_with_raw_comment(comment: &[u8]) -> Vec<u8> {
        assert!(comment.len() <= u16::MAX as usize);
        let head_size = 7u16 + 2 + comment.len() as u16;

        let mut out = Vec::new();
        out.extend_from_slice(&crate::signature::RAR14_SIGNATURE);
        out.extend_from_slice(&head_size.to_le_bytes());
        out.push(crate::rar4::types::archive_flags::COMMENT as u8);
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    #[test]
    fn rar14_raw_archive_comment_is_exposed() {
        let bytes = build_rar14_archive_with_raw_comment(b"hello from rar14");
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();

        assert_eq!(
            archive.comment().unwrap().as_deref(),
            Some("hello from rar14")
        );
    }

    #[test]
    fn rar14_store_archive_opens_and_extracts_with_checksum14() {
        let bytes = build_rar14_store_archive("HELLO.TXT", b"hello rar14", None);
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        let metadata = archive.metadata();

        assert_eq!(metadata.format, ArchiveFormat::Rar14);
        assert_eq!(metadata.members.len(), 1);
        assert_eq!(metadata.members[0].name, "HELLO.TXT");
        assert_eq!(metadata.members[0].crc32, None);
        assert!(matches!(
            archive.members[0].file_header.data_hash,
            Some(crate::types::DataHash::Rar14(_))
        ));

        let extracted = archive
            .extract_member(0, &crate::extract::ExtractOptions::default(), None)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(extracted, b"hello rar14");
    }

    #[test]
    fn rar14_encrypted_store_uses_rar13_even_for_version10_marker() {
        let plaintext = b"rar14 encrypted store";
        let encrypted = rar13_encrypt("secret", plaintext);
        let checksum = crate::rar4::header::checksum14_update(0, plaintext);
        let bytes = build_rar14_store_archive_ex(
            "CRYPT.TXT",
            &encrypted,
            Some(checksum),
            crate::rar4::types::file_flags::ENCRYPTED as u8,
            0,
        );
        let mut archive =
            RarArchive::open_with_password(std::io::Cursor::new(bytes), "secret").unwrap();

        assert_eq!(archive.members[0].file_header.compression.version, 10);
        assert!(archive.members[0].file_header.is_encrypted);

        let extracted = archive
            .extract_member(0, &crate::extract::ExtractOptions::default(), None)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(extracted, plaintext);
    }

    /// RAR 1.4 stores the method raw: byte 0 is a stored member (UnRAR
    /// arcread.cpp `ReadHeader14`; extract.cpp unstores `Method == 0`).
    #[test]
    fn rar14_member_with_raw_method_zero_is_stored_and_extracts() {
        let bytes = build_rar14_store_archive("RAW0.TXT", b"stored by rar 1.4", None);
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(
            archive.members[0].file_header.compression.method,
            crate::types::CompressionMethod::Store
        );
        let extracted = archive
            .extract_member(0, &crate::extract::ExtractOptions::default(), None)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(extracted, b"stored by rar 1.4");
    }

    /// A raw method of 1 to 5 is compressed, and goes to the RAR 1.5
    /// decoder (extract.cpp: `UnpVer <= 15` unpacks as 15), not refused as
    /// an unknown method.
    #[test]
    fn rar14_member_with_raw_compressed_method_routes_to_the_rar15_decoder() {
        use crate::types::CompressionMethod;
        for (raw, method) in [
            (1, CompressionMethod::Fastest),
            (2, CompressionMethod::Fast),
            (3, CompressionMethod::Normal),
            (4, CompressionMethod::Good),
            (5, CompressionMethod::Best),
        ] {
            let packed = [0u8; 16];
            let bytes = build_rar14_archive("PACKED.TXT", &packed, Some(0), 0, 2, raw);
            let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
            let compression = archive.members[0].file_header.compression;
            assert_eq!(compression.method, method, "raw {raw}");
            assert_eq!(compression.version, 13, "raw {raw}");
            let decoder = crate::decompress::rar4_old::Rar4Decoder::new(
                compression.version,
                compression.dict_size as usize,
                compression.method.code(),
            )
            .unwrap();
            assert!(
                matches!(decoder, crate::decompress::rar4_old::Rar4Decoder::V15(_)),
                "raw {raw}"
            );
            // The bytes are no real 1.5 stream; what matters is that they are
            // decoded, not refused as an unsupported method.
            let result =
                archive.extract_member(0, &crate::extract::ExtractOptions::default(), None);
            assert!(
                !matches!(result, Err(RarError::UnsupportedCompression { .. })),
                "raw {raw}: {result:?}"
            );
        }
    }

    /// 0x30 is the RAR 1.5+ store byte, no method a 1.4 header states.
    #[test]
    fn rar14_member_with_a_rar15_method_byte_is_not_read_as_stored() {
        let bytes = build_rar14_archive("ODD.TXT", b"abc", None, 0, 2, 0x30);
        let archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(
            archive.members[0].file_header.compression.method,
            crate::types::CompressionMethod::Unknown(0x30)
        );
    }

    /// One RAR 1.5-4.x block: CRC16, type, flags, size, then `body`.
    fn rar4_block(header_type: u8, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut block = vec![0u8; 7];
        block[2] = header_type;
        block[3..5].copy_from_slice(&flags.to_le_bytes());
        block[5..7].copy_from_slice(&((7 + body.len()) as u16).to_le_bytes());
        block.extend_from_slice(body);
        let crc = (crc32fast::hash(&block[2..]) & 0xFFFF) as u16;
        block[0..2].copy_from_slice(&crc.to_le_bytes());
        block
    }

    /// A stored file (0x74) or service (0x7a) header and its data.
    fn rar4_stored_entry(header_type: u8, flags: u16, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(data.len() as u32).to_le_bytes()); // packed
        body.extend_from_slice(&(data.len() as u32).to_le_bytes()); // unpacked
        body.push(3); // Unix
        body.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // time
        body.push(29);
        body.push(0x30); // store
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // attributes
        body.extend_from_slice(name);
        let mut entry = rar4_block(header_type, 0x8000 | flags, &body);
        entry.extend_from_slice(data);
        entry
    }

    /// A RAR 3.x archive: an optional archive comment after the main
    /// header, one file, and an optional file comment after the file, the
    /// way `rar c` and `rar cf` place them (the file comment's flags are
    /// 0x8010).
    fn rar4_archive_with_comments(archive: Option<&[u8]>, file: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = crate::signature::RAR4_SIGNATURE.to_vec();
        bytes.extend_from_slice(&rar4_block(0x73, 0, &[0u8; 6]));
        if let Some(text) = archive {
            bytes.extend_from_slice(&rar4_stored_entry(0x7a, 0, b"CMT", text));
        }
        bytes.extend_from_slice(&rar4_stored_entry(0x74, 0, b"tiny.txt", b"tiny"));
        if let Some(text) = file {
            bytes.extend_from_slice(&rar4_stored_entry(0x7a, 0x0010, b"CMT", text));
        }
        bytes.extend_from_slice(&rar4_block(0x7b, 0x4000, &[]));
        bytes
    }

    /// A `CMT` service after a file header is that file's comment, and the
    /// archive has none (`unrar l` prints no archive comment for it).
    #[test]
    fn rar4_file_comment_is_not_the_archive_comment() {
        let bytes = rar4_archive_with_comments(None, Some(b"File note.\n"));
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(archive.member_names(), ["tiny.txt"]);
        assert_eq!(archive.comment().unwrap(), None);
    }

    #[test]
    fn rar4_archive_comment_is_read_beside_a_file_comment() {
        let bytes = rar4_archive_with_comments(Some(b"Archive note.\n"), Some(b"File note.\n"));
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(
            archive.comment().unwrap().as_deref(),
            Some("Archive note.\n")
        );

        let bytes = rar4_archive_with_comments(Some(b"Archive note.\n"), None);
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(
            archive.comment().unwrap().as_deref(),
            Some("Archive note.\n")
        );
    }

    #[test]
    fn rar14_store_archive_rejects_checksum14_mismatch() {
        let bytes = build_rar14_store_archive("BAD.TXT", b"hello rar14", Some(0));
        let mut archive = RarArchive::open(std::io::Cursor::new(bytes)).unwrap();
        let err = archive
            .extract_member(0, &crate::extract::ExtractOptions::default(), None)
            .unwrap_err();

        assert!(matches!(err, RarError::DataCrcMismatch { .. }));
    }

    /// ClusterFuzzLite `rar_headers` OOM, GitHub Actions run 31924958641.
    ///
    /// sha256 `485ced425e9253be3a6baa6f3c796bfbc098662c3b727570f5c03bd5d8741e3b`;
    /// the same 130 bytes are seeded at
    /// `fuzz/corpus/rar_headers/main-header-huge-volume-number`. The main header
    /// sets VOLUME | VOLUME_NUMBER and declares volume 508_427_613_235_168_135,
    /// which `VolumeSet::add_volume` used to turn into a dense `Vec<VolumeState>`
    /// — 462_412 TiB of `push`, i.e. abort before a member byte is read.
    const FUZZ_OOM_HUGE_VOLUME_NUMBER: &[u8] = &[
        0xad, 0x8c, 0xd2, 0x8c, 0x89, 0x8c, 0x25, 0x5b, 0x52, 0x52, 0x52, 0x61, 0x72, 0x21, 0x1a,
        0x07, 0x01, 0x00, 0x52, 0x45, 0x7e, 0x5e, 0x60, 0x01, 0x3f, 0x3f, 0x3f, 0x3f, 0x87, 0x87,
        0x87, 0x87, 0x87, 0x87, 0x93, 0x87, 0x07, 0x87, 0x87, 0x87, 0x87, 0x87, 0x87, 0x87, 0x87,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x1d, 0x1d, 0x1d, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x1d, 0x1d, 0x1d, 0x8d, 0x8c, 0x8c, 0x8c, 0x87, 0x87, 0x87, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x1d, 0x1d, 0x1d, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x1d,
        0x1d, 0x1d, 0x8d, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0xae, 0x8c, 0x8c, 0x8c, 0xae, 0x8c,
        0x8c, 0x89, 0x8c, 0x8c, 0x8c, 0x61, 0x72, 0x1a, 0x21, 0x01, 0x52, 0x61, 0x72, 0x21, 0x5a,
        0x61, 0x72, 0x21, 0x5a, 0x07, 0x00, 0x00, 0x0a, 0x61, 0x72,
    ];

    #[test]
    fn open_rejects_main_header_volume_number_above_cap_instead_of_allocating() {
        match RarArchive::open(std::io::Cursor::new(FUZZ_OOM_HUGE_VOLUME_NUMBER.to_vec())) {
            Err(RarError::ResourceLimit { .. }) => {}
            Err(err) => panic!("expected a resource-limit rejection, got {err}"),
            Ok(_) => panic!("expected a resource-limit rejection, got success"),
        }
    }
}
