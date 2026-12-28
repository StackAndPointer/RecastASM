// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use crate::{masm::listing::hex, project::Architecture};

pub(super) enum Fixup {
    Pointer32(u32),
    String32(u32),
    Masked32(u32),
    Radix32(u32),
    Switch32(u64, Vec<u64>),
    Switch64 {
        hash: u64,
        base: u64,
        entries: Vec<u64>,
    },
    SwitchLoad64 {
        table: u64,
        rva: u32,
        indexed: bool,
    },
    SwitchIndexLoad64 {
        table: u64,
        rva: u32,
    },
    SwitchIndex64 {
        count: usize,
        table: u64,
        entries: usize,
        hash: u64,
    },
    RvaLoad64 {
        target: u64,
        rva: u32,
        len: u64,
        hash: u64,
    },
    RttiField64 {
        target: u64,
        rva: u32,
    },
    Literal32(u32),
    Pointer64(u64),
    Literal64(u64),
    TlsDirectory,
}

pub(super) struct RvaAnchor {
    pub(super) hash: u64,
    pub(super) load: bool,
    rtti: bool,
}

#[derive(Default)]
pub(super) struct AddressFixups {
    pub(super) sites: BTreeMap<u64, Fixup>,
    pub(super) anchors: BTreeMap<u64, RvaAnchor>,
}

pub(super) fn parse(text: &str, arch: Architecture) -> Result<AddressFixups, String> {
    let mut result = AddressFixups::default();
    let fixes = &mut result.sites;
    let mut tls = false;
    for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.split_once('#').map_or(line, |(code, _)| code);
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let invalid = || format!("invalid address fixup on line {}", i + 1);
        if fields.is_empty() {
            continue;
        }
        let (site, fix) = match fields.as_slice() {
            ["switch32", site, fingerprint, targets @ ..]
                if arch == Architecture::X86 && (1..=128).contains(&targets.len()) =>
            {
                let va = |s: &str| hex(s).filter(|v| *v <= u32::MAX as u64).ok_or_else(invalid);
                let targets = targets
                    .iter()
                    .map(|s| va(s))
                    .collect::<Result<Vec<_>, _>>()?;
                (
                    va(site)?,
                    Fixup::Switch32(hex(fingerprint).ok_or_else(invalid)?, targets),
                )
            }
            ["switch64", site, table, rva, fingerprint, targets @ ..]
                if arch == Architecture::X64 && (2..=128).contains(&targets.len()) =>
            {
                let address = |s: &str| hex(s).ok_or_else(invalid);
                let table = address(table)?;
                let rva = u32::try_from(address(rva)?).map_err(|_| invalid())?;
                let base = table.checked_sub(u64::from(rva)).ok_or_else(invalid)?;
                let entries = targets
                    .iter()
                    .map(|s| address(s))
                    .collect::<Result<Vec<_>, _>>()?;
                let site = address(site)?;
                if rva > i32::MAX as u32
                    || rva % 4 != 0
                    || site < base
                    || site >= table
                    || fixes
                        .insert(
                            site,
                            Fixup::SwitchLoad64 {
                                table,
                                rva,
                                indexed: false,
                            },
                        )
                        .is_some()
                {
                    return Err(invalid());
                }
                (
                    table,
                    Fixup::Switch64 {
                        hash: address(fingerprint)?,
                        base,
                        entries,
                    },
                )
            }
            [
                "switch64i",
                site,
                table,
                rva,
                fingerprint,
                index_load,
                index_table,
                index_count,
                index_hash,
                targets @ ..,
            ] if arch == Architecture::X64 && (2..=128).contains(&targets.len()) => {
                let address = |s: &str| hex(s).ok_or_else(invalid);
                let table = address(table)?;
                let rva = u32::try_from(address(rva)?).map_err(|_| invalid())?;
                let base = table.checked_sub(u64::from(rva)).ok_or_else(invalid)?;
                let site = address(site)?;
                let index_load = address(index_load)?;
                let index_table = address(index_table)?;
                let index_count = usize::try_from(address(index_count)?).map_err(|_| invalid())?;
                let index_rva = index_table
                    .checked_sub(base)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(invalid)?;
                let entries = targets
                    .iter()
                    .map(|s| address(s))
                    .collect::<Result<Vec<_>, _>>()?;
                if rva > i32::MAX as u32
                    || rva % 4 != 0
                    || index_rva > i32::MAX as u32
                    || !(2..=256).contains(&index_count)
                    || index_load < base
                    || index_load >= site
                    || site >= table
                    || table
                        .checked_add(entries.len() as u64 * 4)
                        .is_none_or(|end| end > index_table)
                    || fixes
                        .insert(
                            site,
                            Fixup::SwitchLoad64 {
                                table,
                                rva,
                                indexed: true,
                            },
                        )
                        .is_some()
                    || fixes
                        .insert(
                            index_load,
                            Fixup::SwitchIndexLoad64 {
                                table: index_table,
                                rva: index_rva,
                            },
                        )
                        .is_some()
                    || fixes
                        .insert(
                            index_table,
                            Fixup::SwitchIndex64 {
                                count: index_count,
                                table,
                                entries: entries.len(),
                                hash: address(index_hash)?,
                            },
                        )
                        .is_some()
                {
                    return Err(invalid());
                }
                (
                    table,
                    Fixup::Switch64 {
                        hash: address(fingerprint)?,
                        base,
                        entries,
                    },
                )
            }
            [
                kind @ ("pointer32" | "literal32" | "string32" | "masked32" | "radix32"),
                site,
                target,
            ] if arch == Architecture::X86 => {
                let site = hex(site)
                    .and_then(|va| u32::try_from(va).ok())
                    .ok_or_else(invalid)?;
                let target = hex(target)
                    .and_then(|va| u32::try_from(va).ok())
                    .ok_or_else(invalid)?;
                let fix = match *kind {
                    "pointer32" => Fixup::Pointer32(target),
                    "string32" => Fixup::String32(target),
                    "masked32" => Fixup::Masked32(target),
                    "radix32" => Fixup::Radix32(target),
                    _ => Fixup::Literal32(target),
                };
                (u64::from(site), fix)
            }
            [kind @ ("pointer64" | "literal64"), site, target] if arch == Architecture::X64 => {
                let site = hex(site).ok_or_else(invalid)?;
                let target = hex(target).ok_or_else(invalid)?;
                let fix = if *kind == "pointer64" {
                    Fixup::Pointer64(target)
                } else {
                    Fixup::Literal64(target)
                };
                (site, fix)
            }
            [kind @ ("rva-data64" | "rtti-data64"), site, fingerprint]
                if arch == Architecture::X64 =>
            {
                let site = hex(site).ok_or_else(invalid)?;
                let hash = hex(fingerprint).ok_or_else(invalid)?;
                let anchor = result.anchors.entry(site).or_insert(RvaAnchor {
                    hash,
                    load: false,
                    rtti: false,
                });
                let seen = if *kind == "rva-data64" {
                    &mut anchor.load
                } else {
                    &mut anchor.rtti
                };
                if anchor.hash != hash || *seen {
                    return Err(invalid());
                }
                *seen = true;
                continue;
            }
            ["rtti-rva64", site, target, displacement] if arch == Architecture::X64 => {
                let site = hex(site).ok_or_else(invalid)?;
                let target = hex(target).ok_or_else(invalid)?;
                let rva = hex(displacement)
                    .filter(|n| (1..=i32::MAX as u64).contains(n))
                    .ok_or_else(invalid)? as u32;
                if target
                    .checked_sub(u64::from(rva))
                    .is_none_or(|base| site < base)
                {
                    return Err(invalid());
                }
                (site, Fixup::RttiField64 { target, rva })
            }
            ["rva-load64", site, target, displacement, len, fingerprint]
                if arch == Architecture::X64 =>
            {
                let site = hex(site).ok_or_else(invalid)?;
                let target = hex(target).ok_or_else(invalid)?;
                let rva = hex(displacement)
                    .filter(|n| (1..=i32::MAX as u64).contains(n))
                    .ok_or_else(invalid)? as u32;
                let len = hex(len)
                    .filter(|n| (1..=15).contains(n))
                    .ok_or_else(invalid)?;
                if target
                    .checked_sub(u64::from(rva))
                    .is_none_or(|base| site < base)
                {
                    return Err(invalid());
                }
                (
                    site,
                    Fixup::RvaLoad64 {
                        target,
                        rva,
                        len,
                        hash: hex(fingerprint).ok_or_else(invalid)?,
                    },
                )
            }
            [kind @ ("tls32" | "tls64"), site]
                if !tls && (*kind == "tls32") == (arch == Architecture::X86) =>
            {
                tls = true;
                (hex(site).ok_or_else(invalid)?, Fixup::TlsDirectory)
            }
            _ => return Err(invalid()),
        };
        if fixes.insert(site, fix).is_some() {
            return Err(format!("duplicate address fixup at 0x{site:X}"));
        }
    }
    let mut end = 0;
    for (&site, fix) in fixes.iter() {
        if site < end {
            return Err(format!("overlapping address fixup at 0x{site:X}"));
        }
        let size = match fix {
            Fixup::Pointer64(_) | Fixup::Literal64(_) => 8,
            Fixup::TlsDirectory => (4 * arch.pointer_size() + 8) as u64,
            Fixup::Pointer32(_) | Fixup::Literal32(_) | Fixup::String32(_) => 4,
            Fixup::Masked32(_) => 6,
            Fixup::Radix32(_) => 7,
            Fixup::Switch32(_, entries) | Fixup::Switch64 { entries, .. } => {
                4 * entries.len() as u64
            }
            Fixup::SwitchLoad64 { .. } => 8,
            Fixup::SwitchIndexLoad64 { .. } => 9,
            Fixup::SwitchIndex64 { count, .. } => *count as u64,
            Fixup::RttiField64 { target, .. } => {
                if !result.anchors.get(target).is_some_and(|a| a.rtti) {
                    return Err(format!("missing RTTI data anchor at 0x{target:X}"));
                }
                4
            }
            Fixup::RvaLoad64 { target, len, .. } => {
                if !result.anchors.get(target).is_some_and(|a| a.load) {
                    return Err(format!("missing RVA data anchor at 0x{target:X}"));
                }
                *len
            }
        };
        end = site.checked_add(size).ok_or("address fixup overflows")?;
        if result.anchors.range(site + 1..end).next().is_some() {
            return Err(format!("RVA anchor overlaps a fixup at 0x{site:X}"));
        }
    }
    Ok(result)
}
