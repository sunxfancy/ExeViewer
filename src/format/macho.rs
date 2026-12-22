use super::reader::{sha256_hex, Reader};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DylibNeed {
    pub name: String,
    pub kind: String,
    pub current_version: String,
    pub compatibility_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachoSlice {
    pub sha256: String,
    pub offset: u64,
    pub size: u64,
    pub bits: u8,
    pub endian: String,
    pub cpu: String,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub file_type_name: String,
    pub flags: u32,
    pub uuid: Option<String>,
    pub identifier: Option<String>,
    pub platform: Option<String>,
    pub minimum_os: Option<String>,
    pub sdk: Option<String>,
    pub entry_offset: Option<u64>,
    pub dylibs: Vec<DylibNeed>,
    pub rpaths: Vec<String>,
    pub code_signature: bool,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachoInfo {
    pub sha256: String,
    pub fat: bool,
    pub slices: Vec<MachoSlice>,
}

pub fn parse(data: &[u8]) -> Result<MachoInfo, String> {
    if data.len() < 4 {
        return Err("truncated Mach-O data".into());
    }
    let magic = u32::from_be_bytes(data[..4].try_into().unwrap());
    if matches!(magic, 0xcafebabe | 0xbebafeca | 0xcafebabf | 0xbfbafeca) {
        return parse_fat(data, magic);
    }
    Ok(MachoInfo {
        sha256: sha256_hex(data),
        fat: false,
        slices: vec![parse_thin(data, 0, data.len() as u64)?],
    })
}

fn parse_fat(data: &[u8], magic: u32) -> Result<MachoInfo, String> {
    let r = Reader::new(data);
    let swapped = matches!(magic, 0xbebafeca | 0xbfbafeca);
    let sixty_four = matches!(magic, 0xcafebabf | 0xbfbafeca);
    let le = swapped;
    let nfat = r.u32(4, le)? as usize;
    if nfat == 0 || nfat > 32 {
        return Err("invalid Mach-O fat architecture count".into());
    }
    let entry_size = if sixty_four { 32 } else { 20 };
    let table = 8usize;
    r.bytes(table, nfat.checked_mul(entry_size).ok_or("fat table overflow")?)?;
    let mut slices = Vec::new();
    for i in 0..nfat {
        let p = table + i * entry_size;
        let (offset, size) = if sixty_four {
            (r.u64(p + 8, le)?, r.u64(p + 16, le)?)
        } else {
            (r.u32(p + 8, le)? as u64, r.u32(p + 12, le)? as u64)
        };
        let start = usize::try_from(offset).map_err(|_| "fat slice offset overflow")?;
        let len = usize::try_from(size).map_err(|_| "fat slice size overflow")?;
        let end = start.checked_add(len).ok_or("fat slice range overflow")?;
        if end > data.len() {
            return Err("fat slice exceeds file size".into());
        }
        slices.push(parse_thin(&data[start..end], offset, size)?);
    }
    Ok(MachoInfo {
        sha256: sha256_hex(data),
        fat: true,
        slices,
    })
}

fn parse_thin(data: &[u8], offset: u64, size: u64) -> Result<MachoSlice, String> {
    let r = Reader::new(data);
    if data.len() < 28 {
        return Err("truncated Mach-O header".into());
    }
    let magic_be = u32::from_be_bytes(data[..4].try_into().unwrap());
    let (le, bits) = match magic_be {
        0xfeedface => (false, 32),
        0xcefaedfe => (true, 32),
        0xfeedfacf => (false, 64),
        0xcffaedfe => (true, 64),
        _ => return Err("not a Mach-O image".into()),
    };
    let header_size = if bits == 64 { 32 } else { 28 };
    r.bytes(0, header_size)?;
    let cpu_type = r.u32(4, le)?;
    let cpu_subtype = r.u32(8, le)?;
    let file_type = r.u32(12, le)?;
    let ncmds = r.u32(16, le)? as usize;
    let sizeofcmds = r.u32(20, le)? as usize;
    let flags = r.u32(24, le)?;
    if ncmds > 4096 {
        return Err("too many Mach-O load commands".into());
    }
    let cmds_end = header_size
        .checked_add(sizeofcmds)
        .ok_or("Mach-O load-command overflow")?;
    if cmds_end > data.len() {
        return Err("Mach-O load commands exceed slice size".into());
    }

    let mut slice = MachoSlice {
        sha256: sha256_hex(data),
        offset,
        size,
        bits,
        endian: if le { "little".into() } else { "big".into() },
        cpu: cpu_name(cpu_type).into(),
        cpu_type,
        cpu_subtype,
        file_type,
        file_type_name: file_type_name(file_type).into(),
        flags,
        uuid: None,
        identifier: None,
        platform: None,
        minimum_os: None,
        sdk: None,
        entry_offset: None,
        dylibs: vec![],
        rpaths: vec![],
        code_signature: false,
        notes: vec![],
    };

    let mut cursor = header_size;
    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            return Err("truncated Mach-O load command".into());
        }
        let cmd = r.u32(cursor, le)?;
        let cmdsize = r.u32(cursor + 4, le)? as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds_end {
            return Err("invalid Mach-O load command size".into());
        }
        match cmd {
            0x2 | 0x1b | 0x1d | 0x24 | 0x25 | 0x2f | 0x30 | 0x32 | 0x8000_0028 | 0x5 => {
                parse_known(&r, &mut slice, cmd, cursor, cmdsize, le)?;
            }
            0xc | 0xd | 0x18 | 0x1f | 0x20 | 0x23 | 0x8000_0018 | 0x8000_001f | 0x8000_0023 => {
                parse_dylib(&r, &mut slice, cmd, cursor, cmdsize, le)?;
            }
            0x1c | 0x8000_001c => parse_rpath(&r, &mut slice, cursor, cmdsize, le)?,
            _ => {}
        }
        cursor += cmdsize;
    }
    Ok(slice)
}

fn parse_known(
    r: &Reader<'_>,
    slice: &mut MachoSlice,
    cmd: u32,
    cursor: usize,
    cmdsize: usize,
    le: bool,
) -> Result<(), String> {
    match cmd {
        0x1b => {
            if cmdsize < 24 {
                return Err("truncated Mach-O UUID command".into());
            }
            let uuid = r.bytes(cursor + 8, 16)?;
            slice.uuid = Some(format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7],
                uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]
            ));
        }
        0x1d => slice.code_signature = true,
        0x24 | 0x25 | 0x2f | 0x30 => {
            if cmdsize < 16 {
                return Err("truncated Mach-O version-min command".into());
            }
            slice.platform = Some(
                match cmd {
                    0x24 => "macos",
                    0x25 => "ios",
                    0x2f => "tvos",
                    _ => "watchos",
                }
                .into(),
            );
            slice.minimum_os = Some(version_triple(r.u32(cursor + 8, le)?));
            slice.sdk = Some(version_triple(r.u32(cursor + 12, le)?));
        }
        0x32 => {
            if cmdsize < 24 {
                return Err("truncated Mach-O build-version command".into());
            }
            slice.platform = Some(platform_name(r.u32(cursor + 8, le)?).into());
            slice.minimum_os = Some(version_triple(r.u32(cursor + 12, le)?));
            slice.sdk = Some(version_triple(r.u32(cursor + 16, le)?));
        }
        0x8000_0028 => {
            if cmdsize < 16 {
                return Err("truncated Mach-O entry command".into());
            }
            slice.entry_offset = Some(r.u64(cursor + 8, le)?);
        }
        0x5 => slice
            .notes
            .push("LC_UNIXTHREAD entry is present; register state is not decoded".into()),
        _ => {}
    }
    Ok(())
}

fn parse_dylib(
    r: &Reader<'_>,
    slice: &mut MachoSlice,
    cmd: u32,
    cursor: usize,
    cmdsize: usize,
    le: bool,
) -> Result<(), String> {
    if cmdsize < 24 {
        return Err("truncated Mach-O dylib command".into());
    }
    let name_off = r.u32(cursor + 8, le)? as usize;
    if name_off >= cmdsize {
        return Err("Mach-O dylib name offset is outside the command".into());
    }
    let name = r.cstr(cursor + name_off, cmdsize - name_off)?;
    let current = version_triple(r.u32(cursor + 16, le)?);
    let compat = version_triple(r.u32(cursor + 20, le)?);
    let kind = match cmd {
        0xd => "id",
        0x18 | 0x8000_0018 => "weak",
        0x1f | 0x8000_001f => "reexport",
        0x20 => "lazy",
        0x23 | 0x8000_0023 => "upward",
        _ => "load",
    };
    if kind == "id" {
        slice.identifier = Some(name);
    } else {
        slice.dylibs.push(DylibNeed {
            name,
            kind: kind.into(),
            current_version: current,
            compatibility_version: compat,
        });
    }
    Ok(())
}

fn parse_rpath(
    r: &Reader<'_>,
    slice: &mut MachoSlice,
    cursor: usize,
    cmdsize: usize,
    le: bool,
) -> Result<(), String> {
    if cmdsize < 12 {
        return Err("truncated Mach-O rpath command".into());
    }
    let path_off = r.u32(cursor + 8, le)? as usize;
    if path_off >= cmdsize {
        return Err("Mach-O rpath offset is outside the command".into());
    }
    slice
        .rpaths
        .push(r.cstr(cursor + path_off, cmdsize - path_off)?);
    Ok(())
}

fn version_triple(value: u32) -> String {
    format!("{}.{}.{}", value >> 16, (value >> 8) & 0xff, value & 0xff)
}

fn cpu_name(cpu: u32) -> &'static str {
    match cpu {
        7 => "i386",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000c => "ARM64",
        0x0200_000c => "ARM64_32",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "unknown",
    }
}

fn file_type_name(file_type: u32) -> &'static str {
    match file_type {
        1 => "object",
        2 => "execute",
        3 => "fvmlib",
        4 => "core",
        5 => "preload",
        6 => "dylib",
        7 => "dylinker",
        8 => "bundle",
        9 => "dylib-stub",
        10 => "dsym",
        11 => "kext-bundle",
        _ => "unknown",
    }
}

fn platform_name(platform: u32) -> &'static str {
    match platform {
        1 => "macos",
        2 => "ios",
        3 => "tvos",
        4 => "watchos",
        5 => "bridgeos",
        6 => "maccatalyst",
        7 => "ios-simulator",
        8 => "tvos-simulator",
        9 => "watchos-simulator",
        10 => "driverkit",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_macho() {
        assert!(parse(&[0xcf, 0xfa, 0xed, 0xfe]).is_err());
    }
}
