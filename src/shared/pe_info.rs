// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

use super::config::{Architecture, Subsystem};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeInfo {
    pub architecture: Architecture,
    pub subsystem: Subsystem,
    pub machine: u16,
    pub timestamp: u32,
    pub image_base: u64,
    pub entry_point_rva: u32,
    pub image_size: u32,
    pub headers_size: u32,
    pub file_characteristics: u16,
    pub sections: Vec<PeSectionInfo>,
}

impl PeInfo {
    pub fn relocations_stripped(&self) -> bool {
        self.file_characteristics & 1 != 0
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub preview: Vec<u8>,
}
