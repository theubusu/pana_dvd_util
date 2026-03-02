use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
pub struct Root {
    pub enc_key: String,
    pub modules: Vec<Module>,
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