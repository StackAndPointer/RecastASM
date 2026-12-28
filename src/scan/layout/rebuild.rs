// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    fs,
    path::{Path, PathBuf},
};

use super::{Options, PeImage, Section, parse_pe, read_u32};
use crate::{
    export::error,
    project::Architecture,
    toolchain::{Tools, check},
};

pub struct Report {
    pub executable: PathBuf,
    pub sections: usize,
    pub moved: usize,
    pub calls: usize,
}

pub fn assemble(options: &Options, tools: &Tools, name: &str) -> Result<Report, String> {
    let project = &options.output;
    let dir = project.join("build");
    let mut assembler = tools.run(options.arch.masm())?;
    if options.arch == Architecture::X86 {
        assembler.arg("/coff");
    }
    check(
        assembler
            .current_dir(project)
            .args(["/nologo", "/c", "/Fobuild/code.obj", "code.asm"]),
    )?;
    check(tools.run("link.exe")?.current_dir(&dir).args([
        "/nologo",
        "/dll",
        "/noentry",
        "/nodefaultlib",
        "/fixed",
        "/incremental:no",
        "/opt:noref",
        "/manifest:no",
        "/out:code.dll",
        "code.obj",
    ]))?;

    let linked = parse_pe(&dir.join("code.dll"))?;
    let mut code = linked.sections.iter().filter(|s| s.executable());
    let text = code.next().ok_or("Missing linked code")?;
    if code.next().is_some() {
        return Err("Unexpected linked code layout".into());
    }
    let mut headers = parse_pe(&project.join("headers.bin"))?;
    let mut cursor = 0;
    let mut first_rva = None;
    for section in &headers.sections {
        if section.raw_size == 0 {
            continue;
        }
        let size = section.raw_size as usize;
        let offset = section.raw_offset as usize;
        if section.executable() {
            if options.move_leaves {
                let base = *first_rva.get_or_insert(section.virtual_address);
                cursor = section
                    .virtual_address
                    .checked_sub(base)
                    .ok_or("Unsorted code RVAs")? as usize;
            }
            if cursor + size > text.virtual_size as usize {
                return Err("Truncated linked code".into());
            }
            let start = text.raw_offset as usize + cursor;
            let bytes = linked
                .bytes
                .get(start..start + size)
                .ok_or("Truncated linked section")?;
            write_at(&mut headers.bytes, offset, bytes)?;
            cursor += size;
        } else {
            let bytes = fs::read(project.join(format!("data-{offset}.bin"))).map_err(error)?;
            if bytes.len() != size {
                return Err("Data section size mismatch".into());
            }
            write_at(&mut headers.bytes, offset, &bytes)?;
        }
    }
    if cursor != text.virtual_size as usize {
        return Err("Assembly changed code size; fixed layout requires equal lengths".into());
    }
    let pe = pe_offset(&headers)?;
    let coff = read_u32(&headers.bytes, pe + 12).ok_or("Missing COFF pointer")? as usize;
    if coff != 0 {
        let tables = fs::read(project.join("coff.bin")).map_err(error)?;
        let strings = (read_u32(&headers.bytes, pe + 16).ok_or("Missing COFF count")? as usize)
            .checked_mul(18)
            .ok_or("COFF size overflow")?;
        if coff < headers.bytes.len()
            || read_u32(&tables, strings).and_then(|n| strings.checked_add(n as usize))
                != Some(tables.len())
        {
            return Err("Invalid COFF symbol or string table".into());
        }
        write_at(&mut headers.bytes, coff, &tables)?;
    }
    let mut original = parse_pe(&options.original)?;
    let (moved, calls) = verify(&mut original, &headers, project, options.move_leaves)?;
    let bin = project.join("bin/Release");
    fs::create_dir_all(&bin).map_err(error)?;
    let executable = bin.join(format!("{name}.exe"));
    fs::write(&executable, headers.bytes).map_err(error)?;
    Ok(Report {
        executable,
        sections: original.sections.len(),
        moved,
        calls,
    })
}

fn pe_offset(image: &PeImage) -> Result<usize, String> {
    read_u32(&image.bytes, 60)
        .map(|n| n as usize)
        .ok_or("Missing PE offset".into())
}

fn write_at(output: &mut Vec<u8>, offset: usize, source: &[u8]) -> Result<(), String> {
    let end = offset
        .checked_add(source.len())
        .ok_or("PE file size overflow")?;
    if end > output.len() {
        output.try_reserve(end - output.len()).map_err(error)?;
        output.resize(end, 0);
    }
    output[offset..end].copy_from_slice(source);
    Ok(())
}

fn section_offset(section: &Section, rva: u32, size: u32) -> Option<usize> {
    let delta = rva.checked_sub(section.virtual_address)?;
    (size != 0 && delta.checked_add(size)? <= section.raw_size)
        .then(|| section.raw_offset as usize + delta as usize)
}

fn code_offset(image: &PeImage, rva: u32, size: u32) -> Result<usize, String> {
    image
        .sections
        .iter()
        .filter(|s| s.executable())
        .find_map(|s| section_offset(s, rva, size))
        .filter(|&offset| image.bytes.get(offset..offset + size as usize).is_some())
        .ok_or_else(|| format!("Invalid code range at RVA {rva:#x}"))
}

fn verify(
    original: &mut PeImage,
    rebuilt: &PeImage,
    project: &Path,
    leaf: bool,
) -> Result<(usize, usize), String> {
    if original.image_base != rebuilt.image_base
        || read_u32(&original.bytes, pe_offset(original)? + 40)
            != read_u32(&rebuilt.bytes, pe_offset(rebuilt)? + 40)
        || original.sections.len() + usize::from(leaf) != rebuilt.sections.len()
    {
        return Err("Unexpected image base, entry point or section count".into());
    }
    let (mut moved, mut calls) = (0, 0);
    if leaf {
        let extra = rebuilt
            .sections
            .last()
            .ok_or("Missing relocated leaf section")?;
        if extra.name != ".leaf"
            || extra.virtual_address != original.size_of_image
            || extra.characteristics != 0x60000020
        {
            return Err("Missing relocated leaf section".into());
        }
        let rows = fs::read_to_string(project.join("leaf-moves.tsv")).map_err(error)?;
        let mut last_end = extra.virtual_address;
        for row in rows.lines().skip(1) {
            let fields: Vec<_> = row.split('\t').collect();
            let [old, new, len, sites] = fields.as_slice() else {
                return Err("Invalid leaf move".into());
            };
            let (old, new, len): (u32, u32, u32) = (
                old.parse().map_err(error)?,
                new.parse().map_err(error)?,
                len.parse().map_err(error)?,
            );
            let end = new.checked_add(len).ok_or("Leaf RVA overflow")?;
            if new < last_end || end.saturating_sub(extra.virtual_address) > extra.virtual_size {
                return Err("Invalid relocated function range".into());
            }
            let from = code_offset(original, old, len)?;
            let to = section_offset(extra, new, len).ok_or("Truncated relocated function")?;
            let len = len as usize;
            if Some(&original.bytes[from..from + len]) != rebuilt.bytes.get(to..to + len) {
                return Err(format!("Relocated function mismatch: {old:#x} -> {new:#x}"));
            }
            last_end = end;
            original.bytes[from..from + len].fill(0xcc);
            moved += 1;
            for site in sites.split(',') {
                let rva: u32 = site.parse().map_err(error)?;
                let off = code_offset(original, rva, 5)?;
                let displacement =
                    read_u32(&original.bytes, off + 1).ok_or("Truncated call")? as i32;
                if original.bytes[off] != 0xe8
                    || rva.wrapping_add(5).wrapping_add_signed(displacement) != old
                {
                    return Err(format!("Invalid original call at RVA {rva:#x}"));
                }
                let next = new.wrapping_sub(rva.wrapping_add(5)).to_le_bytes();
                original.bytes[off + 1..off + 5].copy_from_slice(&next);
                calls += 1;
            }
        }
        if moved == 0 {
            return Err("Missing relocated functions".into());
        }
    }
    for (before, after) in original.sections.iter().zip(&rebuilt.sections) {
        if before != after {
            return Err(format!("Section layout mismatch: {}", before.name));
        }
        if before.raw_size != 0 {
            let start = before.raw_offset as usize;
            let end = start + before.raw_size as usize;
            let expected = original
                .bytes
                .get(start..end)
                .ok_or("Truncated original section")?;
            if Some(expected) != rebuilt.bytes.get(start..end) {
                return Err(format!("Section mismatch: {}", before.name));
            }
        }
    }
    Ok((moved, calls))
}
