// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::HashSet,
    sync::{Arc, LazyLock},
};

use eframe::egui::{self, Color32, FontId, TextFormat, text::LayoutJob};
use iced_x86::{Formatter as _, MasmFormatter, Mnemonic, Register};
use syntect::{
    easy::ScopeRangeIterator,
    parsing::{ParseState, Scope, ScopeStack, SyntaxDefinition, SyntaxSet},
    util::LinesWithEndings,
};

const TEXT: Color32 = Color32::from_rgb(42, 48, 52);
const DIRECTIVE: Color32 = Color32::from_rgb(142, 52, 31);
const INSTRUCTION: Color32 = Color32::from_rgb(24, 71, 154);
const REGISTER: Color32 = Color32::from_rgb(0, 106, 91);
const NUMBER: Color32 = Color32::from_rgb(0, 98, 125);
const ADDRESS: Color32 = Color32::from_rgb(105, 100, 81);
const STRING: Color32 = Color32::from_rgb(155, 50, 71);
const COMMENT: Color32 = Color32::from_rgb(77, 108, 70);
const SYMBOL: Color32 = Color32::from_rgb(110, 58, 137);
const OPERATOR: Color32 = Color32::from_rgb(103, 80, 44);

static MASM: LazyLock<SyntaxSet> = LazyLock::new(|| {
    let mut builder = SyntaxSet::new().into_builder();
    builder.add(
        SyntaxDefinition::load_from_str(
            include_str!("../syntaxes/masm.sublime-syntax"),
            true,
            None,
        )
        .expect("valid bundled MASM syntax"),
    );
    builder.build()
});

static MNEMONICS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    Mnemonic::values()
        .filter(|mnemonic| *mnemonic != Mnemonic::INVALID)
        .map(|mnemonic| format!("{mnemonic:?}").to_ascii_lowercase())
        .chain(
            "retn retf movabs sal jz jnz jc jnc jna jnae jnb jnbe jng jnge jnl jnle jpe jpo \
             cmovz cmovnz cmovc cmovnc cmovna cmovnae cmovnb cmovnbe cmovng cmovnge cmovnl \
             cmovnle cmovpe cmovpo setz setnz setc setnc setna setnae setnb setnbe setng \
             setnge setnl setnle setpe setpo loopz loopnz pushad popad pushfd popfd pushfq popfq"
                .split_ascii_whitespace()
                .map(str::to_owned),
        )
        .collect()
});

static REGISTERS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let mut formatter = MasmFormatter::new();
    Register::values()
        .filter(|register| *register != Register::None)
        .filter_map(|register| {
            let name = formatter.format_register(register);
            (!name.is_empty() && !name.starts_with("dontuse")).then(|| name.to_ascii_lowercase())
        })
        .chain(["st", "ip", "flags", "eflags", "rflags"].map(str::to_owned))
        .collect()
});

struct Palette {
    fixed: [(Scope, Color32); 10],
    mnemonic: Scope,
    operand: Scope,
}

static PALETTE: LazyLock<Palette> = LazyLock::new(|| {
    let scope = |name| Scope::new(name).expect("valid MASM scope");
    Palette {
        fixed: [
            ("directive.masm", DIRECTIVE),
            ("instruction.masm", INSTRUCTION),
            ("register.masm", REGISTER),
            ("number.masm", NUMBER),
            ("entity.address.masm", ADDRESS),
            ("string.masm", STRING),
            ("comment.masm", COMMENT),
            ("entity.function.masm", SYMBOL),
            ("entity.symbol.masm", SYMBOL),
            ("operator.masm", OPERATOR),
        ]
        .map(|(name, color)| (scope(name), color)),
        mnemonic: scope("candidate.mnemonic.masm"),
        operand: scope("candidate.operand.masm"),
    }
});

impl Palette {
    fn color(&self, scope: Option<Scope>, text: &str) -> Color32 {
        let Some(scope) = scope else { return TEXT };
        if scope == self.mnemonic || scope == self.operand {
            // The grammar isolates the complete word before this lookup.
            let mut ascii = [0; 64];
            if text.len() <= ascii.len() {
                let ascii = &mut ascii[..text.len()];
                ascii.copy_from_slice(text.as_bytes());
                ascii.make_ascii_lowercase();
                if let Ok(lower) = std::str::from_utf8(ascii) {
                    if scope == self.mnemonic && MNEMONICS.contains(lower) {
                        return INSTRUCTION;
                    }
                    if scope == self.operand && REGISTERS.contains(lower) {
                        return REGISTER;
                    }
                }
            }
            return TEXT;
        }
        self.fixed
            .iter()
            .find_map(|&(candidate, color)| (candidate == scope).then_some(color))
            .unwrap_or(TEXT)
    }
}

#[derive(Default)]
pub(super) struct SyntaxCache {
    layout: Option<Arc<egui::Galley>>,
}

impl SyntaxCache {
    pub(super) fn layout_job(
        &mut self,
        ui: &egui::Ui,
        source: &str,
        wrap_width: f32,
    ) -> Arc<egui::Galley> {
        if let Some(galley) = &self.layout
            && galley.job.text == source
            && galley.job.wrap.max_width == wrap_width
            && galley.pixels_per_point == ui.ctx().pixels_per_point()
        {
            return galley.clone();
        }
        let mut job = self
            .layout
            .as_ref()
            .filter(|galley| galley.job.text == source)
            .map(|galley| galley.job.as_ref().clone())
            .unwrap_or_else(|| highlight(source));
        job.wrap.max_width = wrap_width;
        let galley = ui.fonts(|fonts| fonts.layout_job(job));
        self.layout = Some(galley.clone());
        galley
    }
}

fn highlight(source: &str) -> LayoutJob {
    let syntax = MASM
        .find_syntax_by_name("MASM")
        .expect("MASM is registered");
    let mut parser = ParseState::new(syntax);
    let mut stack = ScopeStack::new();
    let mut job = LayoutJob::default();
    let mut append = |text: &str, color| {
        if let Some(last) = job.sections.last_mut()
            && last.format.color == color
        {
            job.text.push_str(text);
            last.byte_range.end = job.text.len();
        } else {
            job.append(
                text,
                0.0,
                TextFormat {
                    font_id: FontId::monospace(14.0),
                    color,
                    ..Default::default()
                },
            );
        }
    };
    for line in LinesWithEndings::from(source) {
        match parser.parse_line(line, &MASM) {
            Ok(ops) => {
                for (range, op) in ScopeRangeIterator::new(&ops, line) {
                    let _ = stack.apply(op);
                    if !range.is_empty() {
                        let text = &line[range];
                        append(text, PALETTE.color(stack.as_slice().last().copied(), text));
                    }
                }
            }
            Err(_) => {
                append(line, TEXT);
                parser = ParseState::new(syntax);
                stack = ScopeStack::new();
            }
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(source: &str, needles: &[(&str, Color32)]) {
        let job = highlight(source);
        assert_eq!(job.text, source);
        for &(needle, expected) in needles {
            let mut matches = source.match_indices(needle).peekable();
            assert!(matches.peek().is_some(), "missing fixture token {needle:?}");
            for (offset, _) in matches {
                for byte in offset..offset + needle.len() {
                    let actual = job
                        .sections
                        .iter()
                        .find(|section| section.byte_range.contains(&byte))
                        .unwrap()
                        .format
                        .color;
                    assert_eq!(actual, expected, "{needle:?} at byte {byte}: {source:?}");
                }
            }
        }
    }

    #[test]
    fn printer_addresses_and_masm_symbols_stay_whole() {
        check(
            "  140001009: add RSP,40\r\n  14000100d: ret\r\n\
             FUN.401000 PROC\r\n  call FUN.401000\r\n  call MOV@8\r\n\
             call my.JUMP\r\n  mov rax, [offset DEADh+0DEADh]\r\n\
             mov r8b, R8B.helper\r\n",
            &[
                ("140001009", ADDRESS),
                ("14000100d", ADDRESS),
                ("MOV@8", TEXT),
                ("my.JUMP", TEXT),
                (" DEADh", TEXT),
                ("0DEADh", NUMBER),
                ("R8B.helper", TEXT),
                ("PROC", DIRECTIVE),
                ("call", INSTRUCTION),
            ],
        );
        let source = "FUN.401000 PROC\n    call FUN.401000";
        check("FUN.401000 PROC", &[("FUN.401000", SYMBOL)]);
        check(source.lines().nth(1).unwrap(), &[("FUN.401000", TEXT)]);
    }

    #[test]
    fn real_instructions_registers_and_directives() {
        check(
            "\u{feff}.code\nagain:: vpxor xmm0,xmm1,xmm2\n\
             lock add DWORD PTR [R12], 1\nmov R8B, SIL\n\
             vmovdqu64 zmm31{k7}, zmm0\nfadd st(2),st(0)\n\
             mov BYTE PTR [rbx], 10b\njoke\nsetWidget\n\
             jo again\njz again\n\
             mov.nt, 2\n.data?\n.const\n.allocstack 28h\n",
            &[
                (".code", DIRECTIVE),
                ("::", TEXT),
                ("vpxor", INSTRUCTION),
                ("xmm0", REGISTER),
                ("R12", REGISTER),
                ("R8B", REGISTER),
                ("SIL", REGISTER),
                ("vmovdqu64", INSTRUCTION),
                ("zmm31", REGISTER),
                ("k7", REGISTER),
                ("st(2)", REGISTER),
                ("DWORD", DIRECTIVE),
                ("10b", NUMBER),
                ("joke", TEXT),
                ("setWidget", TEXT),
                ("mov.nt", TEXT),
                ("jz", INSTRUCTION),
                (".data?", DIRECTIVE),
                (".const", DIRECTIVE),
                (".allocstack", DIRECTIVE),
            ],
        );
    }

    #[test]
    fn comments_strings_and_literals_do_not_leak_styles() {
        check(
            "COMMENT !\r\ncomment only AVX 1 ; 中文\r\n!\r\n\
             .data\r\nv db \"a;\"\"b\", 'don''t', 0\r\n\
             v2 REAL8 1.25e-3, .5, 1.0\r\n\
             INCLUDE <path with spaces\\R8.inc> ; extra\r\n\
             INCLUDELIB d:\\x64\\type.lib\r\n\
             s db \"unfinished; quote\r\n\
             ret",
            &[
                ("comment only AVX 1 ; 中文", COMMENT),
                (".data", DIRECTIVE),
                ("\"a;\"\"b\"", STRING),
                ("'don''t'", STRING),
                ("1.25e-3", NUMBER),
                (".5", NUMBER),
                ("1.0", NUMBER),
                ("<path with spaces\\R8.inc>", STRING),
                ("; extra", COMMENT),
                ("d:\\x64\\type.lib", STRING),
                ("\"unfinished; quote", STRING),
                ("ret", INSTRUCTION),
            ],
        );
    }
}
