//! Xbox 360 XEX2. Layout references: Free60's XEX notes and Xenia's
//! kernel/util/xex2_info.h and cpu/xex_module.cc.
//! The container is big endian, the embedded PE32 headers little endian,
//! and the instructions big endian. Plain payloads are already memory
//! images: the file location of a section is the payload offset plus RVA.

use std::io::{Read, Seek, SeekFrom};

use anyhow::Result;
use serde::Serialize;

use crate::image::{ImageInfo, Segment};

pub const MAGIC: &[u8; 4] = b"XEX2";
pub const FORMAT: &str = "xex";
const FILE_FORMAT: u32 = 0x3ff;
const ENTRY: u32 = 0x10100;
const IMAGE_BASE: u32 = 0x10201;
const SECURITY_SIZE: u64 = 0x184;

#[derive(Debug)]
pub enum ParseError {
    Malformed(&'static str),
    Unsupported(&'static str),
}

use ParseError::{Malformed, Unsupported};

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Malformed(reason) => write!(f, "malformed XEX2: {reason}"),
            Unsupported(reason) => write!(f, "unsupported XEX2: {reason}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Container metadata remains available even when the image cannot be loaded.
#[derive(Clone, Debug, Serialize)]
pub struct XexInfo {
    pub module_flags: u32,
    pub payload_offset: u64,
    pub image_size: u64,
    pub base_address: u64,
    pub entry: Option<u64>,
    pub encryption: u16,
    pub compression: u16,
}

fn read<const N: usize>(source: &mut (impl Read + Seek), at: u64, end: u64) -> Result<[u8; N]> {
    if at > end || N as u64 > end - at {
        return Err(Malformed("truncated structure").into());
    }
    source.seek(SeekFrom::Start(at))?;
    let mut bytes = [0; N];
    source.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le32(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()).into()
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

pub fn parse(source: &mut (impl Read + Seek), length: u64) -> Result<XexInfo> {
    let header = read::<24>(source, 0, length)?;
    if &header[..4] != MAGIC {
        return Err(Malformed("bad signature").into());
    }
    let payload = u64::from(be32(&header, 8));
    let security = u64::from(be32(&header, 16));
    let count = u64::from(be32(&header, 20));
    let table_end = 24 + count * 8;
    if payload > length || security < table_end || security + SECURITY_SIZE > payload {
        return Err(Malformed("invalid header boundaries").into());
    }
    if count > 4096 {
        return Err(Unsupported("more than 4096 optional headers").into());
    }
    let cert = read::<0x184>(source, security, payload)?;
    let descriptors = u64::from(be32(&cert, 0x180));
    if security + SECURITY_SIZE + 24 * descriptors > payload {
        return Err(Malformed("truncated page descriptors").into());
    }
    let mut format = None;
    let mut entry = None;
    let mut base = None;
    for index in 0..count {
        let field = read::<8>(source, 24 + index * 8, table_end)?;
        let slot = match be32(&field, 0) {
            FILE_FORMAT => &mut format,
            ENTRY => &mut entry,
            IMAGE_BASE => &mut base,
            _ => continue,
        };
        if slot.replace(u64::from(be32(&field, 4))).is_some() {
            return Err(Malformed("duplicate image field").into());
        }
    }
    let offset = format.ok_or(Malformed("missing file format"))?;
    if offset < table_end {
        return Err(Malformed("file format overlaps header table").into());
    }
    let info = read::<8>(source, offset, payload)?;
    let size = u64::from(be32(&info, 0));
    if size < 8
        || offset + size > payload
        || (offset < security + SECURITY_SIZE + 24 * descriptors && offset + size > security)
    {
        return Err(Malformed("invalid file format extent").into());
    }
    let base_address = base.unwrap_or_else(|| be32(&cert, 0x110).into());
    let image_size = u64::from(be32(&cert, 4));
    if image_size == 0 || base_address + image_size > 1 << 32 {
        return Err(Malformed("invalid image extent").into());
    }
    Ok(XexInfo {
        module_flags: be32(&header, 4),
        payload_offset: payload,
        image_size,
        base_address,
        entry,
        encryption: u16::from_be_bytes([info[4], info[5]]),
        compression: u16::from_be_bytes([info[6], info[7]]),
    })
}

impl XexInfo {
    pub(crate) fn image(&self, source: &mut (impl Read + Seek), length: u64) -> Result<ImageInfo> {
        if self.module_flags & 0x70 != 0 {
            return Err(Unsupported("patch module").into());
        }
        if self.encryption != 0 {
            return Err(Unsupported("encrypted payload").into());
        }
        if self.compression != 0 {
            return Err(Unsupported("compressed payload").into());
        }
        let start = self.payload_offset;
        let end = start + self.image_size;
        if end > length {
            return Err(Malformed("truncated payload").into());
        }
        let dos = read::<64>(source, start, end)?;
        let pe = le32(&dos, 0x3c);
        if &dos[..2] != b"MZ" || pe < 64 {
            return Err(Malformed("invalid DOS header").into());
        }
        let nt = read::<248>(source, start + pe, end)?;
        if &nt[..4] != b"PE\0\0" || le16(&nt, 20) != 224 || le16(&nt, 24) != 0x10b {
            return Err(Malformed("invalid PE32 header").into());
        }
        if le16(&nt, 4) != 0x1f2 || le16(&nt, 22) & 0x100 == 0 || le16(&nt, 24 + 68) != 14 {
            return Err(Unsupported("expected Xbox PowerPC PE32").into());
        }
        let count = u64::from(le16(&nt, 6));
        let headers = le32(&nt, 24 + 60);
        let size = le32(&nt, 24 + 56);
        if count > 96 {
            return Err(Unsupported("more than 96 PE sections").into());
        }
        if count == 0 || pe + 248 + count * 40 > headers || headers > size || size > self.image_size
        {
            return Err(Malformed("invalid PE image or section table extent").into());
        }
        let mut segments = vec![Segment {
            name: Some("PE headers".into()),
            address: self.base_address,
            memory_size: headers,
            file_offset: start,
            file_size: headers,
            readable: true,
            writable: false,
            executable: false,
        }];
        for i in 0..count {
            let section = read::<40>(source, start + pe + 248 + i * 40, start + headers)?;
            let rva = le32(&section, 12);
            let mut extent = le32(&section, 8);
            if extent == 0 {
                extent = le32(&section, 16);
            }
            if extent == 0 {
                continue;
            }
            if rva < headers || rva + extent > size {
                return Err(Malformed("section outside image").into());
            }
            let flags = le32(&section, 36);
            let name = section[..8].split(|b| *b == 0).next().unwrap();
            segments.push(Segment {
                name: Some(String::from_utf8_lossy(name).into_owned()),
                address: self.base_address + rva,
                memory_size: extent,
                file_offset: start + rva,
                file_size: extent,
                readable: flags & 0x4000_0000 != 0,
                writable: flags & 0x8000_0000 != 0,
                executable: flags & 0x2000_0000 != 0,
            });
        }
        segments.sort_by_key(|s| s.address);
        if segments
            .windows(2)
            .any(|p| p[0].address + p[0].memory_size > p[1].address)
        {
            return Err(Malformed("overlapping sections").into());
        }
        let entry_rva = le32(&nt, 24 + 16);
        let entry = self
            .entry
            .or_else(|| (entry_rva != 0).then_some(self.base_address + entry_rva));
        if let Some(pc) = entry
            && (pc % 4 != 0
                || !segments
                    .iter()
                    .any(|s| s.executable && s.address <= pc && pc + 4 <= s.address + s.file_size))
        {
            return Err(Malformed("entry outside executable code or unaligned").into());
        }
        Ok(ImageInfo {
            format: FORMAT.into(),
            architecture: crate::power::PPC64_ARCHITECTURE.into(),
            entry,
            segments,
            cli_directory: None,
            encryption: None,
            architecture_variant: None,
            armv7_macho_entry: None,
        })
    }
}
