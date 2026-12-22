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
