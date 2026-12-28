// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#[derive(Clone, Debug)]
pub(super) struct OutlineItem {
    pub(super) name: String,
    pub(super) line: usize,
}

#[derive(Clone, Debug)]
pub(super) struct OutlineSection {
    pub(super) item: OutlineItem,
    pub(super) children: Vec<OutlineItem>,
}

#[derive(Default)]
pub(super) struct Outline {
    pub(super) sections: Vec<OutlineSection>,
    pub(super) procedures: Vec<OutlineItem>,
}

#[derive(Default)]
pub(super) enum ItemFilter {
    #[default]
    All,
    Matches(Vec<usize>),
}

impl ItemFilter {
    pub(super) fn len(&self, total: usize) -> usize {
        match self {
            Self::All => total,
            Self::Matches(indices) => indices.len(),
        }
    }

    pub(super) fn index(&self, row: usize) -> usize {
        match self {
            Self::All => row,
            Self::Matches(indices) => indices[row],
        }
    }
}

pub(super) struct FilteredOutline {
    pub(super) query: String,
    pub(super) sections: Vec<ItemFilter>,
    pub(super) procedures: ItemFilter,
}

impl FilteredOutline {
    pub(super) fn new(outline: &Outline, query: String) -> Self {
        let sections = outline
            .sections
            .iter()
            .map(|section| {
                if query.is_empty() || contains_case_insensitive(&section.item.name, &query) {
                    ItemFilter::All
                } else {
                    ItemFilter::Matches(
                        section
                            .children
                            .iter()
                            .enumerate()
                            .filter_map(|(index, item)| {
                                contains_case_insensitive(&item.name, &query).then_some(index)
                            })
                            .collect(),
                    )
                }
            })
            .collect();
        let procedures = if query.is_empty() {
            ItemFilter::All
        } else {
            ItemFilter::Matches(
                outline
                    .procedures
                    .iter()
                    .enumerate()
                    .filter_map(|(index, item)| {
                        contains_case_insensitive(&item.name, &query).then_some(index)
                    })
                    .collect(),
            )
        };
        Self {
            query,
            sections,
            procedures,
        }
    }
}

pub(super) fn parse_outline(source: &str) -> Outline {
    let mut outline = Outline::default();
    let mut active_section = None;
    for (line_index, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let mut words = trimmed.split_whitespace();
        let first = words.next().unwrap_or_default();
        let second = words.next().unwrap_or_default();
        if second.eq_ignore_ascii_case("SEGMENT") {
            outline.sections.push(OutlineSection {
                item: OutlineItem {
                    name: first.to_owned(),
                    line: line_index,
                },
                children: Vec::new(),
            });
            active_section = Some(outline.sections.len() - 1);
            continue;
        }
        if second.eq_ignore_ascii_case("ENDS") {
            active_section = None;
            continue;
        }
        if first.starts_with('.')
            && matches!(
                first.to_ascii_lowercase().as_str(),
                ".code" | ".data" | ".data?" | ".const" | ".rdata" | ".text"
            )
        {
            outline.sections.push(OutlineSection {
                item: OutlineItem {
                    name: first.to_owned(),
                    line: line_index,
                },
                children: Vec::new(),
            });
            active_section = Some(outline.sections.len() - 1);
            continue;
        }
        if second.eq_ignore_ascii_case("PROC") {
            let item = OutlineItem {
                name: first.to_owned(),
                line: line_index,
            };
            if let Some(section) = active_section {
                outline.sections[section].children.push(item);
            } else {
                outline.procedures.push(item);
            }
            continue;
        }
        if is_data_declaration(second)
            && let Some(section) = active_section
        {
            outline.sections[section].children.push(OutlineItem {
                name: first.trim_end_matches(':').to_owned(),
                line: line_index,
            });
        }
    }
    outline
}

fn contains_case_insensitive(text: &str, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    if text.is_ascii() && query.is_ascii() {
        return text
            .as_bytes()
            .windows(query.len())
            .any(|candidate| candidate.eq_ignore_ascii_case(query.as_bytes()));
    }
    text.to_lowercase().contains(query)
}

fn is_data_declaration(directive: &str) -> bool {
    matches!(
        directive.to_ascii_lowercase().as_str(),
        "db" | "dw"
            | "dd"
            | "dq"
            | "dt"
            | "byte"
            | "word"
            | "dword"
            | "qword"
            | "oword"
            | "real4"
            | "real8"
            | "real10"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_masm_directives_and_keeps_child_line_numbers() {
        let outline = parse_outline(
            ".DATA\nValue dq 1\n.code\nEntry PROC\nret\nEntry ENDP\nworker proc\nret\n\
             _TEXT SEGMENT\nSegmented PROC\nret\nSegmented ENDP\n_TEXT ENDS\n\
             Loose PROC\nret\nLoose ENDP\n",
        );
        assert_eq!(
            outline
                .sections
                .iter()
                .map(|section| section.item.name.as_str())
                .collect::<Vec<_>>(),
            [".DATA", ".code", "_TEXT"]
        );
        assert_eq!(
            outline
                .procedures
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["Loose"]
        );
        assert_eq!(outline.procedures[0].line, 13);
        assert_eq!(outline.sections[0].children[0].name, "Value");
        assert_eq!(
            outline.sections[1]
                .children
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["Entry", "worker"]
        );
        assert_eq!(outline.sections[2].children[0].name, "Segmented");
    }

    #[test]
    fn expands_printer_segments_into_procedures_and_data_symbols() {
        let outline = parse_outline(
            "_TEXT SEGMENT\nStart PROC FRAME\n    ret\nStart ENDP\n_TEXT ENDS\n\
             _DATA SEGMENT\nGreeting DB 'hello', 0\nCounter QWORD 1\n_DATA ENDS\n",
        );
        assert_eq!(
            outline
                .sections
                .iter()
                .map(|section| section.item.name.as_str())
                .collect::<Vec<_>>(),
            ["_TEXT", "_DATA"]
        );
        assert_eq!(outline.sections[0].children[0].name, "Start");
        assert_eq!(
            outline.sections[1]
                .children
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["Greeting", "Counter"]
        );
    }

    #[test]
    fn filters_symbols_case_insensitively_and_keeps_section_matches_expanded() {
        let outline = parse_outline(
            ".text\nFUN_140010000 PROC\nret\nFUN_140010000 ENDP\n\
             $L_140010010 PROC\nret\n$L_140010010 ENDP\n.data\nGreeting DB 0\n",
        );
        let filtered = FilteredOutline::new(&outline, "$l_140010010".into());
        assert_eq!(filtered.sections.len(), 2);
        assert_eq!(filtered.sections[0].len(2), 1);
        assert_eq!(filtered.sections[0].index(0), 1);
        assert_eq!(filtered.sections[1].len(1), 0);

        let section_match = FilteredOutline::new(&outline, ".text".into());
        assert_eq!(section_match.sections[0].len(2), 2);
        assert_eq!(section_match.sections[1].len(1), 0);
    }
}
