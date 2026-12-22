use super::reader::{sha256_hex, Reader};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeInfo {
    pub sha256: String,
    pub kind: String,
    pub pe_format: String,
    pub machine: u16,
    pub machine_name: String,
    pub characteristics: u16,
    pub subsystem: Option<u16>,
    pub subsystem_name: Option<String>,
    pub entry_point: Option<u32>,
    pub image_base: Option<u64>,
    pub os_version: Option<String>,
    pub subsystem_version: Option<String>,
    pub dll: bool,
    pub managed: bool,
    pub certificate_table: bool,
    pub export_name: Option<String>,
    pub imports: Vec<String>,
    pub delay_imports: Vec<String>,
    pub sections: Vec<String>,
    pub notes: Vec<String>,
}

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_ptr: u32,
}

pub fn parse(data: &[u8]) -> Result<PeInfo, String> {
    let r = Reader::new(data);
    if r.len() < 64 || r.bytes(0, 2)? != b"MZ" {
        return Err("not a PE image".into());
    }
    let pe_off = r.u32(0x3c, true)? as usize;
    if pe_off < 64 {
        return Err("invalid PE header offset".into());
    }
    if r.bytes(pe_off, 4)? != b"PE\0\0" {
        return Err("MZ image is missing a PE signature".into());
    }
    let coff = pe_off + 4;
    r.bytes(coff, 20)?;
    let machine = r.u16(coff, true)?;
    let section_count = r.u16(coff + 2, true)? as usize;
    let optional_size = r.u16(coff + 16, true)? as usize;
    let characteristics = r.u16(coff + 18, true)?;
    if section_count > 96 {
        return Err("too many PE sections".into());
    }
    let optional = coff + 20;
    r.bytes(optional, optional_size)?;

    let mut info = PeInfo {
        sha256: sha256_hex(data),
        kind: if characteristics & 0x2000 != 0 {
            "dll".into()
        } else {
            "exe".into()
        },
        pe_format: "coff".into(),
        machine,
        machine_name: machine_name(machine).into(),
        characteristics,
        subsystem: None,
        subsystem_name: None,
        entry_point: None,
        image_base: None,
        os_version: None,
        subsystem_version: None,
        dll: characteristics & 0x2000 != 0,
        managed: false,
        certificate_table: false,
        export_name: None,
        imports: vec![],
        delay_imports: vec![],
        sections: vec![],
        notes: vec![],
    };

    let mut sections = Vec::new();
    let section_table = optional
        .checked_add(optional_size)
        .ok_or("PE section table overflow")?;
    for i in 0..section_count {
        let s = section_table
            .checked_add(i.checked_mul(40).ok_or("PE section overflow")?)
            .ok_or("PE section overflow")?;
        r.bytes(s, 40)?;
        let raw_name = r.bytes(s, 8)?;
        let name = String::from_utf8_lossy(
            &raw_name[..raw_name.iter().position(|&c| c == 0).unwrap_or(8)],
        )
        .into_owned();
        let virtual_size = r.u32(s + 8, true)?;
        let virtual_address = r.u32(s + 12, true)?;
        let raw_size = r.u32(s + 16, true)?;
        let raw_ptr = r.u32(s + 20, true)?;
        if raw_size > 0 {
            let start = raw_ptr as usize;
            let end = start
                .checked_add(raw_size as usize)
                .ok_or("PE section range overflow")?;
            if end > data.len() {
                info.notes
                    .push(format!("section {name:?} raw data is truncated"));
            }
        }
        info.sections.push(name);
        sections.push(Section {
            virtual_address,
            virtual_size,
            raw_size,
            raw_ptr,
        });
    }

    if optional_size == 0 {
        info.notes
            .push("COFF object without an optional header; imports are unavailable".into());
        return Ok(info);
    }
    if optional_size < 2 {
        return Err("truncated PE optional header".into());
    }
    let magic = r.u16(optional, true)?;
    let (pe32_plus, dir_count_off, dir_off, image_base_size) = match magic {
        0x10b => {
            info.pe_format = "pe32".into();
            (false, 92usize, 96usize, 4usize)
        }
        0x20b => {
            info.pe_format = "pe32+".into();
            (true, 108usize, 112usize, 8usize)
        }
        0x107 => {
            info.pe_format = "rom".into();
            info.notes
                .push("ROM optional header; import directories are not parsed".into());
            return Ok(info);
        }
        _ => return Err(format!("unsupported PE optional-header magic {magic:#x}")),
    };
    if optional_size < dir_off {
        info.notes
            .push("optional header is shorter than the standard data-directory layout".into());
        return Ok(info);
    }

    info.entry_point = Some(r.u32(optional + 16, true)?);
    info.image_base = Some(if pe32_plus {
        r.u64(optional + 24, true)?
    } else {
        r.u32(optional + 28, true)? as u64
    });
    let _ = image_base_size;
    info.os_version = Some(format!(
        "{}.{}",
        r.u16(optional + 40, true)?,
        r.u16(optional + 42, true)?
    ));
    info.subsystem_version = Some(format!(
        "{}.{}",
        r.u16(optional + 48, true)?,
        r.u16(optional + 50, true)?
    ));
    let subsystem = r.u16(optional + 68, true)?;
    info.subsystem = Some(subsystem);
    info.subsystem_name = Some(subsystem_name(subsystem).into());

    let declared_dirs = r.u32(optional + dir_count_off, true)? as usize;
    let available = optional_size.saturating_sub(dir_off) / 8;
    let dir_count = declared_dirs.min(available).min(16);
    if declared_dirs > available {
        info.notes
            .push("data-directory count exceeds the optional header".into());
    }

    let directory = |index: usize| -> Result<Option<(u32, u32)>, String> {
        if index >= dir_count {
            return Ok(None);
        }
        let p = optional + dir_off + index * 8;
        let rva = r.u32(p, true)?;
        let size = r.u32(p + 4, true)?;
        if rva == 0 || size == 0 {
            Ok(None)
        } else {
            Ok(Some((rva, size)))
        }
    };

    if let Some((rva, size)) = directory(0)? {
        match rva_to_offset(&sections, rva, 40.min(size as usize), data.len()) {
            Some(off) if off + 16 <= data.len() => {
                let name_rva = r.u32(off + 12, true)?;
                if let Some(name_off) = rva_to_offset(&sections, name_rva, 1, data.len()) {
                    match r.cstr(name_off, 512) {
                        Ok(name) => info.export_name = Some(name),
                        Err(e) => info.notes.push(format!("export name: {e}")),
                    }
                }
            }
            _ => info
                .notes
                .push("export directory RVA could not be mapped".into()),
        }
    }

    if let Some((rva, size)) = directory(1)? {
        info.imports = read_import_names(&r, &sections, rva, size, 20, 12, false)?;
    }
    if let Some((rva, size)) = directory(13)? {
        info.delay_imports = read_import_names(&r, &sections, rva, size, 32, 4, true)?;
    }
    if directory(4)?.is_some() {
        info.certificate_table = true;
    }
    if directory(14)?.is_some() {
        info.managed = true;
        info.notes
            .push("CLR/.NET metadata is present; managed dependencies are not enumerated".into());
    }
    Ok(info)
}

fn read_import_names(
    r: &Reader<'_>,
    sections: &[Section],
    rva: u32,
    size: u32,
    stride: usize,
    name_field: usize,
    delay: bool,
) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let max_entries = ((size as usize) / stride).min(4096);
    if max_entries == 0 {
        return Ok(names);
    }
    let Some(base) = rva_to_offset(sections, rva, stride, r.len()) else {
        return Err(if delay {
            "delay-import directory RVA could not be mapped".into()
        } else {
            "import directory RVA could not be mapped".into()
        });
    };
    for i in 0..max_entries {
        let entry = base
            .checked_add(i.checked_mul(stride).ok_or("import table overflow")?)
            .ok_or("import table overflow")?;
        r.bytes(entry, stride)?;
        let all_zero = r.bytes(entry, stride)?.iter().all(|&b| b == 0);
        if all_zero {
            break;
        }
        let name_rva = r.u32(entry + name_field, true)?;
        if name_rva == 0 {
            continue;
        }
        let Some(name_off) = rva_to_offset(sections, name_rva, 1, r.len()) else {
            return Err("import name RVA could not be mapped".into());
        };
        names.push(r.cstr(name_off, 512)?);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn rva_to_offset(sections: &[Section], rva: u32, need: usize, file_len: usize) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address && rva - section.virtual_address < span {
            let delta = rva - section.virtual_address;
            let offset = (section.raw_ptr as usize).checked_add(delta as usize)?;
            if offset.checked_add(need)? <= file_len {
                return Some(offset);
            }
            return None;
        }
    }
    if (rva as usize).checked_add(need)? <= file_len {
        Some(rva as usize)
    } else {
        None
    }
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "i386",
        0x8664 => "x86-64",
        0x01c0 => "ARM",
        0x01c4 => "ARM Thumb-2",
        0xaa64 => "ARM64",
        0x0200 => "IA-64",
        _ => "unknown",
    }
}

fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "windows-gui",
        3 => "windows-console",
        5 => "os2",
        7 => "posix",
        9 => "windows-ce",
        10 => "efi-application",
        11 => "efi-boot-service-driver",
        12 => "efi-runtime-driver",
        13 => "efi-rom",
        14 => "xbox",
        16 => "windows-boot-application",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mz_without_pe() {
        let mut data = vec![0u8; 68];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        assert!(parse(&data).unwrap_err().contains("PE signature"));
    }
}
