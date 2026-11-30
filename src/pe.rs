#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct ExceptionEntry {
    pub begin_rva: u32,
}

#[derive(Clone, Debug)]
pub struct ImportEntry {
    pub dll: String,
    pub name: String,
    pub iat_rva: u32,
}

pub struct PeImage<'a> {
    pub bytes: &'a [u8],
    pub timestamp: u32,
    pub size_of_image: u32,
    pub preferred_base: u64,
    pub entry_point: u32,
    pub sections: Vec<Section>,
    pub exception_dir: Option<(u32, u32)>,
    pub import_dir: Option<(u32, u32)>,
}

impl<'a> PeImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
            return Err("not a MZ/PE executable".into());
        }
        let pe_off = u32_le(bytes, 0x3c)? as usize;
        if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            return Err("invalid PE signature".into());
        }
        let coff = pe_off + 4;
        let num_sections = u16_le(bytes, coff + 2)? as usize;
        let timestamp = u32_le(bytes, coff + 4)?;
        let opt_size = u16_le(bytes, coff + 16)? as usize;
        let opt = coff + 20;
        if u16_le(bytes, opt)? != 0x020B {
            return Err("not a PE32+ (64-bit) image".into());
        }
        let entry_point = u32_le(bytes, opt + 16)?;
        let preferred_base = u64_le(bytes, opt + 24)?;
        let size_of_image = u32_le(bytes, opt + 56)?;
        let num_rva_and_sizes = u32_le(bytes, opt + 108)? as usize;
        let dirs = opt + 112;

        let dir_at = |idx: usize| -> Option<(u32, u32)> {
            if idx >= num_rva_and_sizes {
                return None;
            }
            let rva = u32_le(bytes, dirs + idx * 8).ok()?;
            let sz = u32_le(bytes, dirs + idx * 8 + 4).ok()?;
            (rva != 0 && sz != 0).then_some((rva, sz))
        };

        let import_dir = dir_at(1);
        let exception_dir = dir_at(3);

        let sec_start = opt + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let s = sec_start + i * 40;
            let raw_name = bytes.get(s..s + 8).ok_or("truncated section header")?;
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            sections.push(Section {
                name: String::from_utf8_lossy(&raw_name[..end]).into_owned(),
                virtual_size: u32_le(bytes, s + 8)?,
                virtual_address: u32_le(bytes, s + 12)?,
                raw_size: u32_le(bytes, s + 16)?,
                raw_offset: u32_le(bytes, s + 20)?,
            });
        }

        Ok(Self {
            bytes,
            timestamp,
            size_of_image,
            preferred_base,
            entry_point,
            sections,
            exception_dir,
            import_dir,
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn rva_to_file_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let rel = (rva - s.virtual_address) as usize;
                if rel < s.raw_size as usize {
                    return (s.raw_offset as usize).checked_add(rel);
                }
                return None;
            }
        }
        if (rva as usize) < self.bytes.len() {
            Some(rva as usize)
        } else {
            None
        }
    }

    pub fn slice_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let off = self.rva_to_file_offset(rva)?;
        self.bytes.get(off..off.checked_add(len)?)
    }

    pub fn section_bytes(&self, sec: &Section) -> Option<&'a [u8]> {
        let start = sec.raw_offset as usize;
        let len = (sec.raw_size.min(sec.virtual_size)) as usize;
        self.bytes.get(start..start.checked_add(len)?)
    }

    pub fn exception_entries(&self) -> Vec<ExceptionEntry> {
        let Some((rva, size)) = self.exception_dir else {
            return Vec::new();
        };
        let count = (size as usize) / 12;
        let Some(data) = self.slice_rva(rva, count * 12) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count);
        for chunk in data.chunks_exact(12) {
            let begin = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            if begin != 0 {
                out.push(ExceptionEntry { begin_rva: begin });
            }
        }
        out
    }

    pub fn read_cstr(&self, rva: u32, max_len: usize) -> Option<String> {
        let off = self.rva_to_file_offset(rva)?;
        let tail = self.bytes.get(off..)?;
        let limit = tail.len().min(max_len);
        let len = tail[..limit].iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&tail[..len]).into_owned())
    }

    pub fn imports(&self) -> Vec<ImportEntry> {
        let Some((dir_rva, _)) = self.import_dir else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut idx = 0usize;
        loop {
            let desc_rva = dir_rva + (idx as u32) * 20;
            let Some(desc) = self.slice_rva(desc_rva, 20) else {
                break;
            };
            let orig_first_thunk = u32::from_le_bytes(desc[0..4].try_into().unwrap());
            let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap());
            let first_thunk = u32::from_le_bytes(desc[16..20].try_into().unwrap());
            if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            let dll = self.read_cstr(name_rva, 260).unwrap_or_default();
            let ilt_rva = if orig_first_thunk != 0 { orig_first_thunk } else { first_thunk };
            let mut slot = 0u32;
            loop {
                let Some(entry) = self.slice_rva(ilt_rva + slot * 8, 8) else {
                    break;
                };
                let val = u64::from_le_bytes(entry.try_into().unwrap());
                if val == 0 {
                    break;
                }
                let name = if (val & (1u64 << 63)) != 0 {
                    format!("ordinal_{}", val & 0xFFFF)
                } else {
                    let hint_name_rva = (val & 0x7FFF_FFFF) as u32;
                    self.read_cstr(hint_name_rva + 2, 260).unwrap_or_default()
                };
                out.push(ImportEntry {
                    dll: dll.clone(),
                    name,
                    iat_rva: first_thunk + slot * 8,
                });
                slot += 1;
            }
            idx += 1;
        }
        out
    }
}

pub fn u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(
        buf.get(off..off + 2).ok_or("out of bounds u16")?.try_into().unwrap(),
    ))
}

pub fn u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        buf.get(off..off + 4).ok_or("out of bounds u32")?.try_into().unwrap(),
    ))
}

pub fn u64_le(buf: &[u8], off: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(
        buf.get(off..off + 8).ok_or("out of bounds u64")?.try_into().unwrap(),
    ))
}
