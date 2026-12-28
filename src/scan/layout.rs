// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

//! Layout-aware x86/x64 backend. Keep RVAs stable for imports, TLS, unwind
//! records, image-relative jump tables and loader relocations.
mod leaf;
mod rebuild;
use super::{
    Architecture, PeImage, Section, audit_summary, map, parse_pe, pe, read_u16, read_u32,
    verify_architecture,
};
use crate::toolchain::Tools;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, MasmFormatter, OpKind,
};
pub use rebuild::assemble;
use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write as _,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

pub struct Options {
    pub arch: Architecture,
    pub original: PathBuf,
    pub output: PathBuf,
    pub map: Option<PathBuf>,
    pub pdb_entries: Option<PathBuf>,
    pub move_leaves: bool,
}

type CodeSection<'a> = (&'a Section, &'a [u8], u64);

fn code_sections(image: &PeImage) -> Result<Vec<CodeSection<'_>>, String> {
    let mut sections = Vec::new();
    let mut last = 0;
    for s in image
        .sections
        .iter()
        .filter(|s| s.executable() && s.raw_size != 0)
    {
        let start = s.raw_offset as usize;
        let bytes = image
            .bytes
            .get(start..start + s.raw_size as usize)
            .ok_or("truncated code")?;
        let end = s
            .virtual_address
            .checked_add(s.virtual_size.max(s.raw_size))
            .ok_or("code RVA overflow")?;
        if s.virtual_address < last || end > image.size_of_image {
            return Err("overlapping, unordered or out-of-image code sections".into());
        }
        last = end;
        sections.push((s, bytes, image.image_base + u64::from(s.virtual_address)));
    }
    if sections.is_empty() {
        return Err("no initialized executable section".into());
    }
    Ok(sections)
}

const PROC: u8 = 0x80;
const INTERIOR: u8 = 0x40;

// Each byte records an instruction length (1..15), an interior byte, or
// undecoded data. This is also the persisted, symbol-independent audit index.
struct Code<'a> {
    bitness: u32,
    base: u64,
    bytes: &'a [u8],
    marks: Vec<u8>,
}

impl Code<'_> {
    fn offset(&self, va: u64) -> Option<usize> {
        let i = usize::try_from(va.checked_sub(self.base)?).ok()?;
        (i < self.bytes.len()).then_some(i)
    }

    fn walk(&mut self, mut work: Vec<(u64, bool)>, pending: &mut Vec<(u64, bool)>) {
        let mut decoder =
            Decoder::with_ip(self.bitness, self.bytes, self.base, DecoderOptions::NONE);
        while let Some((va, mut proc)) = work.pop() {
            let Some(mut i) = self.offset(va) else {
                continue;
            };
            decoder.set_position(i).unwrap();
            decoder.set_ip(va);
            while decoder.can_decode() {
                if self.marks[i] != 0 {
                    if proc && self.marks[i] != INTERIOR {
                        self.marks[i] |= PROC;
                    }
                    break;
                }
                let ins = decoder.decode();
                let next = decoder.position();
                if ins.is_invalid() || self.marks[i..next].iter().any(|&m| m != 0) {
                    break;
                }
                self.marks[i] = (next - i) as u8 | if proc { PROC } else { 0 };
                self.marks[i + 1..next].fill(INTERIOR);
                let flow = ins.flow_control();
                if matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64) {
                    let target = (ins.near_branch_target(), flow == FlowControl::Call);
                    if self.offset(target.0).is_some() {
                        work.push(target);
                    } else {
                        pending.push(target);
                    }
                }
                if !matches!(
                    flow,
                    FlowControl::Next
                        | FlowControl::ConditionalBranch
                        | FlowControl::Call
                        | FlowControl::IndirectCall
                ) {
                    break;
                }
                proc = false;
                i = next;
            }
        }
    }

    // Keep decoders section-local. Only explicit branches can cross a gap.
    fn walk_all(parts: &mut [Self], mut pending: Vec<(u64, bool)>) {
        while !pending.is_empty() {
            let mut queues = vec![Vec::new(); parts.len()];
            for (va, proc) in pending.drain(..) {
                let n = parts.partition_point(|part| part.base <= va);
                if n != 0 && parts[n - 1].offset(va).is_some() {
                    queues[n - 1].push((va, proc));
                }
            }
            for (part, work) in parts.iter_mut().zip(queues) {
                if !work.is_empty() {
                    part.walk(work, &mut pending);
                }
            }
        }
    }

    fn discover(parts: &mut [Self], image: &PeImage, options: &Options) -> Result<String, String> {
        let opt = read_u32(&image.bytes, 0x3c).unwrap() as usize + 24;
        let entry = image.image_base + u64::from(read_u32(&image.bytes, opt + 16).unwrap());
        let (regions, kind) = match options.arch {
            Architecture::X64 => (pe::runtime_entries(image), "DIR64"),
            Architecture::X86 => (BTreeSet::new(), "HIGHLOW"),
        };
        let sites = pe::pointer_relocations(image, options.arch);
        let pointers = pe::code_pointers(image, &sites, options.arch);
        let mut report = format!(
            "Runtime regions: {}\n{kind} relocations: {}\nRelocated code targets: {}\n",
            regions.len(),
            sites.len(),
            pointers.len()
        );
        let mut seeds = regions;
        seeds.insert(entry);
        if let Some(path) = &options.map {
            let bytes = fs::read(path).map_err(err)?;
            let symbols = map::check(&String::from_utf8_lossy(&bytes), image, &BTreeSet::new())?;
            writeln!(report, "MAP assistance: {}", symbols.functions.len()).unwrap();
            seeds.extend(symbols.functions);
        }
        if let Some(path) = &options.pdb_entries {
            let symbols = super::read_pdb_symbols(image, path)?.entries;
            writeln!(report, "PDB assistance: {}", symbols.len()).unwrap();
            seeds.extend(symbols);
        }
        Self::walk_all(parts, seeds.into_iter().map(|va| (va, true)).collect());
        Self::walk_all(parts, pointers.into_iter().map(|va| (va, true)).collect());
        let mut thunks = Vec::new();
        for part in parts.iter() {
            part.thunks(&mut thunks);
        }
        writeln!(report, "Incremental jump thunks: {}", thunks.len() / 2).unwrap();
        Self::walk_all(parts, thunks);
        let mut leaves = Vec::new();
        for part in parts.iter() {
            part.leaves(&mut leaves);
        }
        Self::walk_all(parts, leaves);
        if !parts
            .iter()
            .any(|p| p.offset(entry).is_some_and(|i| p.marks[i] & 15 != 0))
        {
            return Err("could not decode PE entry point".into());
        }
        Ok(report)
    }

    fn thunks(&self, thunks: &mut Vec<(u64, bool)>) {
        // Incremental MSVC links frequently use a contiguous rel32 jump
        // island. Require at least three consecutive executable targets.
        let mut i = 0;
        while i + 5 <= self.bytes.len() {
            let first = i;
            while i + 5 <= self.bytes.len() && self.bytes[i] == 0xe9 {
                let delta = read_u32(self.bytes, i + 1).unwrap() as i32;
                let dst = (self.base + i as u64 + 5).wrapping_add_signed(i64::from(delta));
                if self.offset(dst).is_none() {
                    break;
                }
                i += 5;
            }
            if i - first >= 15 {
                for j in (first..i).step_by(5) {
                    let va = self.base + j as u64;
                    thunks.push((va, true));
                    thunks.push((
                        (va + 5).wrapping_add_signed(i64::from(
                            read_u32(self.bytes, j + 1).unwrap() as i32,
                        )),
                        true,
                    ));
                }
            }
            if i == first {
                i += 1;
            }
        }
    }

    fn leaves(&self, leaves: &mut Vec<(u64, bool)>) {
        // Unwind records omit leaf procedures. Seed aligned starts only
        // after an INT3 run and only for plausible MSVC first opcodes.
        for i in (16..self.bytes.len()).step_by(16) {
            if self.marks[i] == 0
                && self.bytes[i - 4..i] == [0xcc; 4]
                && matches!(
                    self.bytes[i],
                    0x40..=0x57
                        | 0x8b
                        | 0x89
                        | 0x0f
                        | 0x33
                        | 0xb8
                        | 0xc3
                        | 0xe9
                        | 0xff
                        | 0xf2
                        | 0xf3
                )
            {
                leaves.push((self.base + i as u64, true));
            }
        }
    }
}

fn err(e: io::Error) -> String {
    e.to_string()
}

fn relative(target: u64, ip: u64) -> String {
    let delta = target.wrapping_sub(ip) as i64;
    format!(
        "${}0{:X}h",
        if delta < 0 { '-' } else { '+' },
        delta.unsigned_abs()
    )
}

fn format_instruction(ins: &Instruction, fmt: &mut MasmFormatter) -> String {
    let mut s = String::new();
    fmt.format(ins, &mut s);
    if matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64) {
        let op = s.split_ascii_whitespace().next().unwrap();
        let size = if ins.is_jcc_short() || ins.is_jmp_short() {
            "short "
        } else if ins.is_jcc_near() || ins.is_jmp_near() {
            "near ptr "
        } else {
            ""
        };
        return format!(
            "{op} {size}{}",
            relative(ins.near_branch_target(), ins.ip())
        );
    }
    if ins.is_ip_rel_memory_operand() {
        if let Some((prefix, tail)) = s.split_once('[') {
            if let Some((_, suffix)) = tail.split_once(']') {
                return format!(
                    "{prefix}[{}]{suffix}",
                    relative(ins.ip_rel_memory_address(), ins.ip())
                );
            }
        }
    }
    s
}

fn db(bytes: &[u8]) -> String {
    if bytes.iter().all(|b| *b == bytes[0]) && bytes.len() > 3 {
        return format!("DB {} DUP(0{:02X}h)", bytes.len(), bytes[0]);
    }
    let mut s = String::from("DB ");
    for b in bytes {
        write!(s, "0{b:02X}h,").unwrap();
    }
    s.pop();
    s
}

struct Form<'a> {
    bytes: &'a [u8],
    asm: String,
    exact: bool,
}

fn preamble(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86 => ".686p\n.xmm\n.model flat\n.code",
        Architecture::X64 => ".code",
    }
}

fn assembler(arch: Architecture) -> PathBuf {
    // The Rust tool normally runs in the host x64 developer shell.
    std::env::var_os("VCToolsInstallDir")
        .map(|root| {
            PathBuf::from(root)
                .join("bin/Hostx64")
                .join(arch.name())
                .join(arch.masm())
        })
        .filter(|path| path.is_file())
        .unwrap_or_else(|| arch.masm().into())
}

// Probe distinct encodings, not every instruction. Mark the end of each
// 16-byte slot so a shorter equivalent encoding cannot count as a match.
fn probe(
    forms: &mut [Form<'_>],
    dir: &Path,
    arch: Architecture,
    tools: Option<&Tools>,
) -> Result<(), String> {
    let first = preamble(arch).lines().count() + 1;
    for _ in 0..12 {
        let mut f = io::BufWriter::new(fs::File::create(dir.join("probe.asm")).map_err(err)?);
        writeln!(f, "{}", preamble(arch)).map_err(err)?;
        for form in forms.iter() {
            writeln!(
                f,
                "{}\nDB 0F1h\nALIGN 16",
                if form.exact { form.asm.as_str() } else { "nop" }
            )
            .map_err(err)?;
        }
        writeln!(f, "END").map_err(err)?;
        f.flush().map_err(err)?;
        drop(f);
        let mut ml = match tools {
            Some(tools) => tools.run(arch.masm())?,
            None => Command::new(assembler(arch)),
        };
        if arch == Architecture::X86 {
            ml.arg("/coff");
        }
        let output = ml
            .current_dir(dir)
            .args(["/nologo", "/c", "/Foprobe.obj", "probe.asm"])
            .output()
            .map_err(err)?;
        if !output.status.success() {
            let log = String::from_utf8_lossy(&output.stdout).to_string()
                + &String::from_utf8_lossy(&output.stderr);
            let mut changed = false;
            for line in log.lines().filter(|l| l.contains("error A")) {
                let Some(n) = line
                    .split_once('(')
                    .and_then(|(_, s)| s.split_once(')'))
                    .and_then(|(n, _)| n.parse::<usize>().ok())
                else {
                    continue;
                };
                if n >= first && (n - first) % 3 == 0 {
                    if let Some(form) = forms.get_mut((n - first) / 3) {
                        changed |= form.exact;
                        form.exact = false;
                    }
                }
            }
            if !changed {
                return Err(log);
            }
            continue;
        }
        let mut linker = match tools {
            Some(tools) => tools.run("link.exe")?,
            None => Command::new("link.exe"),
        };
        let status = linker
            .current_dir(dir)
            .args([
                "/nologo",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/fixed",
                "/incremental:no",
                "/opt:noref",
                "/manifest:no",
                "/out:probe.dll",
                "probe.obj",
            ])
            .status()
            .map_err(err)?;
        if !status.success() {
            return Err("encoding probe link failed".into());
        }
        let linked = parse_pe(&dir.join("probe.dll"))?;
        let sections = code_sections(&linked)?;
        let [(section, code, _)] = sections.as_slice() else {
            return Err("unexpected probe sections".into());
        };
        if section.virtual_size as usize != forms.len() * 16 {
            return Err("unexpected MASM probe slot size".into());
        }
        for (form, slot) in forms.iter_mut().zip(code.chunks_exact(16)) {
            form.exact &= slot.starts_with(form.bytes) && slot[form.bytes.len()] == 0xf1;
        }
        return Ok(());
    }
    Err("MASM probe errors did not converge".into())
}

pub fn generate(options: &Options) -> Result<(), String> {
    generate_with_tools(options, None)
}

pub fn generate_with_tools(options: &Options, tools: Option<&Tools>) -> Result<(), String> {
    let image = parse_pe(&options.original)?;
    let arch = options.arch;
    verify_architecture(&image, arch)?;
    let (bitness, masm) = match arch {
        Architecture::X86 => (32, "ML"),
        Architecture::X64 => (64, "ML64"),
    };
    let mut parts: Vec<_> = code_sections(&image)?
        .into_iter()
        .map(|(_, bytes, base)| Code {
            bitness,
            base,
            bytes,
            marks: vec![0; bytes.len()],
        })
        .collect();
    let mut report = Code::discover(&mut parts, &image, options)?;
    let plan = if options.move_leaves {
        Some(leaf::Plan::new(&image, arch, &parts)?)
    } else {
        None
    };
    let out = &options.output;
    fs::create_dir(out).map_err(err)?;
    fs::create_dir(out.join("build")).map_err(err)?;
    let mut index = fs::File::create(out.join("code.boundaries")).map_err(err)?;
    let mut forms = Vec::new();
    let mut indices = HashMap::new();
    let mut fmt = MasmFormatter::new();
    fmt.options_mut()
        .set_memory_size_options(iced_x86::MemorySizeOptions::Always);
    for code in &parts {
        index.write_all(&code.marks).map_err(err)?;
        let (base, bytes) = (code.base, code.bytes);
        for (i, &mark) in code.marks.iter().enumerate() {
            let len = (mark & 15) as usize;
            if len == 0 {
                continue;
            }
            let raw = &bytes[i..i + len];
            indices.entry(raw).or_insert_with(|| {
                let ins =
                    Decoder::with_ip(bitness, raw, base + i as u64, DecoderOptions::NONE).decode();
                let asm = format_instruction(&ins, &mut fmt);
                forms.push(Form {
                    bytes: raw,
                    asm,
                    exact: true,
                });
                forms.len() - 1
            });
        }
    }
    println!("Testing {} distinct encodings with {masm}", forms.len());
    probe(&mut forms, &out.join("build"), arch, tools)?;
    let mut f = io::BufWriter::new(fs::File::create(out.join("code.asm")).map_err(err)?);
    writeln!(f, "{}", preamble(arch)).map_err(err)?;
    let mut movable = Vec::new();
    let mut cursor = parts[0].base;
    let (mut n, mut native, mut native_bytes, mut data, mut total, mut procs) = (0, 0, 0, 0, 0, 0);
    for code in &parts {
        let (base, bytes) = (code.base, code.bytes);
        if plan.is_some() && cursor < base {
            writeln!(f, "DB {} DUP(0)", base - cursor).map_err(err)?;
        }
        cursor = base + bytes.len() as u64;
        let mut i = 0;
        if parts.len() > 1 || plan.is_some() {
            writeln!(f, "part_{base:X} LABEL BYTE").map_err(err)?;
        }
        let mut moved_end = 0;
        while i < bytes.len() {
            let va = base + i as u64;
            let mark = code.marks[i];
            if let Some(body) = plan.as_ref().and_then(|p| p.bodies.get(&va)) {
                writeln!(f, "    DB {} DUP(0CCh) ; moved fn_{va:X}", body.size).map_err(err)?;
                writeln!(movable, "ALIGN 16").map_err(err)?;
                moved_end = i + body.size;
            }
            let dst: &mut dyn Write = if i < moved_end { &mut movable } else { &mut f };
            if mark & PROC != 0 {
                writeln!(dst, "\nfn_{va:X}:").map_err(err)?;
            }
            let len = (mark & 15) as usize;
            if len == 0 {
                let start = i;
                while i < bytes.len() && code.marks[i] == 0 && i - start < 32 {
                    i += 1;
                }
                if i == start {
                    return Err("overlapping instruction".into());
                }
                data += i - start;
                writeln!(dst, "    {} ; {va:X} data", db(&bytes[start..i])).map_err(err)?;
                continue;
            }
            let raw = &bytes[i..i + len];
            let form = &forms[indices[raw]];
            if let Some(target) = plan.as_ref().and_then(|p| p.calls.get(&va)) {
                writeln!(dst, "    call fn_{target:X} ; {va:X}").map_err(err)?;
                native += 1;
                native_bytes += len;
            } else if form.exact {
                native += 1;
                native_bytes += len;
                writeln!(dst, "    {} ; {va:X}", form.asm).map_err(err)?;
            } else {
                writeln!(dst, "    {} ; {va:X} encoding: {}", db(raw), form.asm).map_err(err)?;
            }
            n += 1;
            i += len;
        }
        if parts.len() > 1 || plan.is_some() {
            writeln!(f, ".ERRNZ ($ - part_{base:X}) - {}", bytes.len()).map_err(err)?;
            writeln!(report, "Code section 0x{base:X}: {} bytes", bytes.len()).unwrap();
        }
        procs += code.marks.iter().filter(|&&m| m & PROC != 0).count();
        total += bytes.len();
    }
    if let Some(p) = &plan {
        if p.base > cursor {
            writeln!(f, "DB {} DUP(0)", p.base - cursor).map_err(err)?;
        }
        writeln!(f, "\nleaf_begin LABEL BYTE").map_err(err)?;
        f.write_all(&movable).map_err(err)?;
        writeln!(f, "DB ({} - ($ - leaf_begin)) DUP(0CCh)", p.capacity).map_err(err)?;
        p.report(&image, out, &mut report)?;
    }
    writeln!(f, "END").map_err(err)?;
    f.flush().map_err(err)?;
    writeln!(
        report,
        "PROC starts: {procs}\nDecoded instructions: {n}\n{masm} instructions: {native}\n\
         {masm} bytes: {native_bytes}\nEncoding fallbacks: {}\n\
         Undecoded/padding bytes: {data}\nRaw section bytes: {total}",
        n - native
    )
    .unwrap();
    print!("{report}");
    fs::write(out.join("report.txt"), report).map_err(err)?;
    write_sections(&image, out, arch, plan.as_ref())?;
    crate::project::write_build_script(
        out,
        arch,
        &include_str!("layout/templates/layout.ps1")
            .replace("__RECASTASM_LEAF__", if plan.is_some() { "1" } else { "0" }),
    )
}

// GNU linkers can retain a COFF string table for long section names even
// when there are zero symbols. It is not part of the last PE section.
fn coff_tables(bytes: &[u8], pe: usize, sections_end: usize) -> Result<Option<&[u8]>, String> {
    let start = read_u32(bytes, pe + 12).ok_or("missing COFF pointer")? as usize;
    let count = read_u32(bytes, pe + 16).ok_or("missing COFF count")? as usize;
    if start == 0 && count == 0 {
        return Ok(None);
    }
    if start < sections_end {
        return Err("COFF tables overlap PE headers or sections".into());
    }
    let strings = count
        .checked_mul(18)
        .and_then(|n| start.checked_add(n))
        .ok_or("COFF symbol table overflow")?;
    let len = read_u32(bytes, strings).ok_or("missing COFF string table")? as usize;
    if len < 4 || strings.checked_add(len).is_none_or(|end| end > bytes.len()) {
        return Err("invalid COFF string table size".into());
    }
    Ok(Some(&bytes[start..strings + len]))
}

fn write_sections(
    image: &PeImage,
    out: &Path,
    arch: Architecture,
    plan: Option<&leaf::Plan>,
) -> Result<(), String> {
    let opt = read_u32(&image.bytes, 0x3c).unwrap() as usize + 24;
    let len = read_u32(&image.bytes, opt + 60).unwrap() as usize;
    let mut headers = image
        .bytes
        .get(..len)
        .ok_or("truncated PE headers")?
        .to_vec();
    let dir = match (arch, read_u16(&headers, opt)) {
        (Architecture::X86, Some(0x10b)) => 96,
        (Architecture::X64, Some(0x20b)) => 112,
        _ => return Err("PE machine and optional header disagree".into()),
    };
    let size = read_u16(&headers, opt - 4).ok_or("missing optional header")? as usize;
    if opt + size + image.sections.len() * 40 > len
        || size < dir + 16 * 8
        || read_u32(&headers, opt + dir - 4) != Some(16)
    {
        return Err("unsupported PE directories or truncated headers".into());
    }
    // Do not attach a stale signature, checksum, debug directory or overlay.
    headers[opt + 64..opt + 68].fill(0);
    for id in [4, 6] {
        let offset = opt + dir + id * 8;
        headers[offset..offset + 8].fill(0);
    }
    let mut end = len;
    let mut parts = Vec::new();
    for s in image.sections.iter().filter(|s| s.raw_size != 0) {
        let start = s.raw_offset as usize;
        let limit = start + s.raw_size as usize;
        if start < end || limit > image.bytes.len() {
            return Err("overlapping or truncated PE sections".into());
        }
        end = limit;
        if !s.executable() {
            parts.push((start, limit));
        }
    }
    // Some PE writers put a printable tool tag in the unused COFF fields.
    // Never discard a possible string table needed by a /nnn section name.
    let tag = &headers[opt - 12..opt - 4];
    if read_u32(tag, 0).unwrap() as usize >= image.bytes.len()
        && tag.starts_with(b"[")
        && tag.ends_with(b"]")
        && tag.iter().all(u8::is_ascii_graphic)
        && !image.sections.iter().any(|s| s.name.starts_with('/'))
    {
        eprintln!("Ignoring COFF tool tag: {}", String::from_utf8_lossy(tag));
        headers[opt - 12..opt - 4].fill(0);
    } else if let Some(tables) = coff_tables(&image.bytes, opt - 24, end)? {
        fs::write(out.join("coff.bin"), tables).map_err(err)?;
    }
    if let Some(p) = plan {
        p.add_section(&mut headers, image, opt, end)?;
    }
    fs::write(out.join("headers.bin"), headers).map_err(err)?;
    for (start, end) in parts {
        fs::write(
            out.join(format!("data-{start}.bin")),
            &image.bytes[start..end],
        )
        .map_err(err)?;
    }
    Ok(())
}

pub(super) fn audit(image: &PeImage, index: &Path, path: &Path) -> Result<String, String> {
    let sections = code_sections(image)?;
    let marks = fs::read(index).map_err(err)?;
    if marks.len() != sections.iter().map(|(_, b, _)| b.len()).sum::<usize>() {
        return Err("boundary index size mismatch".into());
    }
    let data = fs::read(path).map_err(err)?;
    let (mut entries, warning) =
        map::audit(&String::from_utf8_lossy(&data), image, &BTreeSet::new())?;
    let mut procedures = BTreeSet::new();
    let mut rest = marks.as_slice();
    for (_, bytes, base) in sections {
        let (marks, next) = rest.split_at(bytes.len());
        rest = next;
        entries.missing.retain(|va, _| {
            va.checked_sub(base)
                .and_then(|j| marks.get(j as usize))
                .is_none_or(|m| m & 15 == 0)
        });
        procedures.extend(
            marks
                .iter()
                .enumerate()
                .filter_map(|(i, &m)| (m & PROC != 0).then_some(base + i as u64)),
        );
    }
    Ok(warning + &audit_summary(entries, &procedures))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_section_call_and_returning_branch_use_virtual_addresses() {
        let first = [0xe8, 0xfb, 0x1f, 0, 0, 0xc3, 0, 0xc3];
        let second = [0xe9, 0x02, 0xe0, 0xff, 0xff];
        let mut parts = [
            Code {
                bitness: 32,
                base: 0x1000,
                bytes: &first,
                marks: vec![0; first.len()],
            },
            Code {
                bitness: 32,
                base: 0x3000,
                bytes: &second,
                marks: vec![0; second.len()],
            },
        ];
        Code::walk_all(&mut parts, vec![(0x1000, true), (0x2000, true)]);
        assert_eq!(parts[1].marks[0], PROC | 5);
        assert_eq!(&parts[0].marks[5..], &[1, 0, 1]);
    }

    #[test]
    fn long_name_table_without_symbols_does_not_include_overlay() {
        let mut bytes = vec![0; 64];
        bytes[12] = 64;
        bytes.extend_from_slice(b"\x0e\0\0\0.longname\0overlay");
        assert_eq!(coff_tables(&bytes, 0, 64).unwrap(), Some(&bytes[64..78]));
        assert!(coff_tables(&bytes, 0, 65).is_err());
        bytes[64] = 22;
        assert!(coff_tables(&bytes, 0, 64).is_err());
        bytes[64] = 3;
        assert!(coff_tables(&bytes, 0, 64).is_err());
    }

    #[test]
    fn x86_inc_is_not_a_rex_prefix_and_relative_calls_follow_targets() {
        let bytes = [0x40, 0xe8, 1, 0, 0, 0, 0xc3, 0xc3];
        let mut code = Code {
            bitness: 32,
            base: 0x401000,
            bytes: &bytes,
            marks: vec![0; bytes.len()],
        };
        code.walk(vec![(code.base, true)], &mut vec![]);
        assert_eq!(code.marks[0], PROC | 1);
        assert_eq!(code.marks[7], PROC | 1);
        let ins = Decoder::with_ip(32, &bytes[1..], code.base + 1, DecoderOptions::NONE).decode();
        assert_eq!(
            format_instruction(&ins, &mut MasmFormatter::new()),
            "call $+06h"
        );
    }

    #[test]
    fn call_targets_are_entries_but_embedded_data_is_not() {
        let bytes = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0x33, 0xc0, 0xc3];
        let mut code = Code {
            bitness: 64,
            base: 0x1000,
            bytes: &bytes,
            marks: vec![0; bytes.len()],
        };
        code.walk(vec![(0x1000, true)], &mut vec![]);
        assert_eq!(code.marks[0], PROC | 5);
        assert_eq!(code.marks[5], 1);
        assert_eq!(code.marks[6], 0);
        assert_eq!(code.marks[8], PROC | 2);
        code.walk(vec![(0x1009, true)], &mut vec![]);
        assert_eq!(code.marks[9], INTERIOR);
    }
}
