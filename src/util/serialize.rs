use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
pub struct Root {
    pub enc_key: String,
    pub main_info: Option<MainInfo>,
    pub modules: Vec<Module>,
}

#[derive(Serialize, Deserialize)]
pub struct MainInfo {
    pub part_size: u32,
    pub compression_type: u8,
}

#[derive(Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub version: String,

    pub model_id: String,
    pub oem_id: u8,
    pub ver_id: String,

    pub force_update: bool,
    pub compr_flag: u8,

    pub src: String,
}