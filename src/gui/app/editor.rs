// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::ops::Range;

use eframe::egui::{self, TextBuffer, text::CCursor};

pub(super) struct AssemblyBuffer<'a>(pub(super) &'a mut String);

impl TextBuffer for AssemblyBuffer<'_> {
    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<AssemblyBuffer<'static>>()
    }

    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn insert_text(&mut self, text: &str, index: usize) -> usize {
        self.0.insert_text(text, index)
    }

    fn delete_char_range(&mut self, range: Range<usize>) {
        self.0.delete_char_range(range);
    }

    fn replace_with(&mut self, text: &str) {
        self.0.replace_with(text);
    }

    fn insert_text_at(&mut self, cursor: &mut CCursor, text: &str, limit: usize) {
        if text == "\n" {
            let mut at = self.byte_index_from_char_index(cursor.index);
            // egui's End key can leave the cursor between CR and LF.
            if at > 0 && self.0.as_bytes().get(at - 1..at + 1) == Some(b"\r\n") {
                cursor.index -= 1;
                at -= 1;
            }
            let newline = indented_newline(self.0, at);
            self.0.insert_text_at(cursor, &newline, limit);
        } else {
            self.0.insert_text_at(cursor, text, limit);
        }
    }
}

fn indented_newline(text: &str, at: usize) -> String {
    let before = &text[..at];
    let line = before.rsplit('\n').next().unwrap_or_default();
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let body = line.split(';').next().unwrap_or_default().trim();
    let mut words = body.split_ascii_whitespace();
    let first = words.next().unwrap_or_default();
    let second = words.next().unwrap_or_default();
    let opens_block = [".if", ".else", ".elseif", ".while", ".repeat"]
        .iter()
        .any(|directive| first.eq_ignore_ascii_case(directive))
        || ["proc", "macro"]
            .iter()
            .any(|directive| second.eq_ignore_ascii_case(directive));
    let newline = if text.find('\n').is_some_and(|i| text[..i].ends_with('\r')) {
        "\r\n"
    } else {
        "\n"
    };
    let extra = if opens_block {
        if line[..indent].contains('\t') {
            "\t"
        } else {
            "    "
        }
    } else {
        ""
    };
    format!("{newline}{}{extra}", &line[..indent])
}

pub(super) fn edit(
    ui: &mut egui::Ui,
    id: egui::Id,
    buffer: &mut dyn TextBuffer,
    syntax: &mut super::SyntaxCache,
) -> egui::Response {
    let mut layouter = |ui: &egui::Ui, buffer: &dyn TextBuffer, width: f32| {
        syntax.layout_job(ui, buffer.as_str(), width)
    };
    ui.add_sized(
        ui.available_size(),
        egui::TextEdit::multiline(buffer)
            .id(id)
            .code_editor()
            .font(egui::FontId::monospace(14.0))
            .desired_width(f32::INFINITY)
            .desired_rows(26)
            .margin(egui::Margin::same(12))
            .frame(false)
            .background_color(super::CODE_BG)
            .layouter(&mut layouter),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_preserves_source_style_and_indents_masm_blocks() {
        for (source, expected) in [
            ("函数 PROC ; note", "\n    "),
            ("    mov eax, ebx", "\n    "),
            ("f PROC\r\n\t.if eax", "\r\n\t\t"),
            ("f ENDP", "\n"),
            ("; f PROC", "\n"),
        ] {
            assert_eq!(indented_newline(source, source.len()), expected);
        }
    }

    #[test]
    fn insertion_uses_character_offsets_and_leaves_selected_remainder_alone() {
        let mut source = "    mov eax, 数据".to_owned();
        let mut cursor = CCursor::new(source.chars().count() - 1);
        AssemblyBuffer(&mut source).insert_text_at(&mut cursor, "\n", usize::MAX);
        assert_eq!(source, "    mov eax, 数\n    据");
        assert_eq!(cursor.index, source.chars().count() - 1);
    }

    #[test]
    fn insertion_after_end_does_not_split_crlf() {
        let mut source = "函数 PROC\r\n函数 ENDP\r\n".to_owned();
        let mut cursor = CCursor::new("函数 PROC\r".chars().count());
        let mut buffer = AssemblyBuffer(&mut source);
        buffer.insert_text_at(&mut cursor, "\n", usize::MAX);
        buffer.insert_text_at(&mut cursor, "; body", usize::MAX);
        assert_eq!(source, "函数 PROC\r\n    ; body\r\n函数 ENDP\r\n");
    }
}
