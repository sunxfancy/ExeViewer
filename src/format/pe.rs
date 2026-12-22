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
