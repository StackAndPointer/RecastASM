// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

//! Target settings and the PE inspection response exchanged by both executables.

mod backend_defaults;
mod config;
mod pe_info;

pub use backend_defaults::BackendDefaults;
pub use config::{Architecture, Subsystem};
pub use pe_info::{PeInfo, PeSectionInfo};
