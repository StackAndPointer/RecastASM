// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

use super::{Architecture, PeInfo, Subsystem};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendDefaults {
    pub threads: u8,
    pub rebuild_max_passes: u8,
    pub rebuild_name: String,
    pub architecture: Architecture,
    pub subsystem: Subsystem,
    pub inspection: Option<Result<PeInfo, String>>,
    pub input_file_size: Option<u64>,
}
