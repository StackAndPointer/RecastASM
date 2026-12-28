// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

pub const ENV: &str = "RECASTASM_GUI_PROGRESS";
pub const VERSION: &str = "1";
const PREFIX: &[u8] = b"recastasm-progress-v1 ";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    InspectingPe,
    CheckingCache,
    RestoringCache,
    Inferring,
    WritingAssembly,
    WritingDebugListing,
    Scanning,
    CreatingProject,
    GeneratingLayout,
    Building,
    Verifying,
}

pub fn report(stage: Stage) {
    if std::env::var(ENV).as_deref() == Ok(VERSION)
        && let Ok(payload) = serde_json::to_string(&stage)
    {
        use std::io::Write as _;
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(PREFIX);
        let _ = writeln!(stderr, "{payload}");
    }
}

pub fn parse(line: &[u8]) -> Option<Stage> {
    serde_json::from_slice(line.strip_prefix(PREFIX)?).ok()
}
