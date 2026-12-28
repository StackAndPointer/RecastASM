// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{fmt::Write as _, sync::Arc};

use eframe::egui::{self, Align, Color32, FontId, Frame, Layout, Margin, RichText, Stroke, Vec2};

use recastasm::shared::{Architecture, PeInfo, Subsystem};

use super::editor::{self, AssemblyBuffer};
use super::outline::{FilteredOutline, ItemFilter, OutlineItem};
use super::{
    ACCENT, App, AssemblyArtifact, BORDER, CODE_BG, EDITOR_ID, EditorPage, Language, MENU_BG,
    MUTED, MainView, Operation, SIDEBAR_BG, VIRTUAL_EDITOR_PAGE_LINES,
};

impl App {
    pub(super) fn draw_sidebar(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        let filter = self.outline_filter.to_lowercase();
        if self
            .filtered_outline
            .as_ref()
            .is_none_or(|cached| cached.query != filter)
        {
            self.filtered_outline = Some(FilteredOutline::new(&self.outline, filter));
        }
        let filtered_outline = self
            .filtered_outline
            .as_ref()
            .expect("outline filter cache was just initialized");
        let sections = &self.outline.sections;
        let procedures = &self.outline.procedures;
        let document_title = &self.document.title;
        let pending_line_jump = &mut self.pending_line_jump;
        let view = &mut self.view;
        let project = self.document.project.as_ref();
        let current_path = self.document.path.as_ref();
        let mut selected = None;
        egui::SidePanel::left("assembly-tree")
            .resizable(true)
            .default_width(270.0)
            .min_width(205.0)
            .max_width(440.0)
            .frame(
                Frame::new()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    ui.add_space(9.0);
                    ui.label(
                        RichText::new(lang.text("ASSEMBLIES", "程序集"))
                            .size(11.0)
                            .strong()
                            .color(MUTED),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let count = project.map_or(1, |project| project.paths.len());
                        ui.label(RichText::new(count.to_string()).size(11.0).color(MUTED));
                        ui.add_space(10.0);
                    });
                });
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    let filter_width = (ui.available_width() - 8.0).max(80.0);
                    ui.add_sized(
                        Vec2::new(filter_width, 27.0),
                        egui::TextEdit::singleline(&mut self.outline_filter)
                            .hint_text(lang.text("Filter symbols", "筛选符号")),
                    );
                });
                ui.add_space(6.0);
                ui.separator();
                if let Some(project) = project {
                    let label = project
                        .root
                        .file_name()
                        .unwrap_or(project.root.as_os_str())
                        .to_string_lossy();
                    egui::CollapsingHeader::new(label)
                        .id_salt(("project-sources", &project.root))
                        .default_open(true)
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("project-source-files")
                                .max_height(ui.available_height() * 0.35)
                                .auto_shrink([false, true])
                                .show_rows(ui, 20.0, project.paths.len(), |ui, rows| {
                                    for path in &project.paths[rows] {
                                        let relative =
                                            path.strip_prefix(&project.root).unwrap_or(path);
                                        let label = egui::Button::selectable(
                                            current_path == Some(path),
                                            relative.display().to_string(),
                                        )
                                        .truncate();
                                        if ui
                                            .add_enabled(self.pending.is_none(), label)
                                            .on_hover_text(path.display().to_string())
                                            .clicked()
                                        {
                                            selected = Some(AssemblyArtifact {
                                                path: path.clone(),
                                                project: self.document.project.clone(),
                                                original: self.document.original_exe.clone(),
                                                temporary_files: self
                                                    .document
                                                    .temporary_files
                                                    .clone(),
                                            });
                                        }
                                    }
                                });
                        });
                    ui.separator();
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.add_space(7.0);
                            ui.label(RichText::new("▾").color(ACCENT));
                            ui.label(RichText::new(document_title).strong());
                        });
                        ui.add_space(3.0);
                        if !sections.is_empty() {
                            egui::CollapsingHeader::new(lang.text("Sections", "节"))
                                .default_open(true)
                                .show(ui, |ui| {
                                    for (section_index, section) in sections.iter().enumerate() {
                                        let children_filter =
                                            &filtered_outline.sections[section_index];
                                        let children_count =
                                            children_filter.len(section.children.len());
                                        if children_count == 0
                                            && matches!(children_filter, ItemFilter::Matches(_))
                                        {
                                            continue;
                                        }
                                        let response =
                                            egui::CollapsingHeader::new(&section.item.name)
                                                .id_salt(("outline-section", section.item.line))
                                                .default_open(true)
                                                .show(ui, |ui| {
                                                    if children_count == 0 {
                                                        ui.label(lang.text(
                                                            "No symbols in section",
                                                            "节内未发现符号",
                                                        ));
                                                    } else {
                                                        egui::ScrollArea::vertical()
                                                            .id_salt((
                                                                "outline-items",
                                                                section.item.line,
                                                            ))
                                                            .max_height(260.0)
                                                            .show_rows(
                                                                ui,
                                                                22.0,
                                                                children_count,
                                                                |ui, rows| {
                                                                    for row in rows {
                                                                        let item = &section
                                                                            .children
                                                                            [children_filter
                                                                                .index(row)];
                                                                        if outline_button(
                                                                            ui,
                                                                            item,
                                                                            *pending_line_jump,
                                                                        ) {
                                                                            *pending_line_jump =
                                                                                Some(item.line);
                                                                            *view = MainView::Code;
                                                                        }
                                                                    }
                                                                },
                                                            );
                                                    }
                                                });
                                        if response.header_response.clicked()
                                            && *view == MainView::Code
                                        {
                                            *pending_line_jump = Some(section.item.line);
                                        }
                                    }
                                });
                        }
                        if !procedures.is_empty() {
                            egui::CollapsingHeader::new(lang.text("Procedures", "过程"))
                                .default_open(true)
                                .show(ui, |ui| {
                                    let procedure_filter = &filtered_outline.procedures;
                                    let procedure_count = procedure_filter.len(procedures.len());
                                    egui::ScrollArea::vertical()
                                        .id_salt("outline-procedures")
                                        .max_height(260.0)
                                        .show_rows(ui, 22.0, procedure_count, |ui, rows| {
                                            for row in rows {
                                                let item = &procedures[procedure_filter.index(row)];
                                                if outline_button(ui, item, *pending_line_jump) {
                                                    *pending_line_jump = Some(item.line);
                                                    *view = MainView::Code;
                                                }
                                            }
                                        });
                                });
                        }
                    });
            });
        if let Some(source) = selected {
            self.request_open(ctx, source);
        }
    }

    pub(super) fn draw_main_tabs(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::TopBottomPanel::top("main-tabs")
            .frame(
                Frame::new()
                    .fill(MENU_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(5, 3)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(9.0);
                    ui.add_sized(
                        Vec2::new(64.0, 32.0),
                        egui::Button::new(lang.text("Code", "代码"))
                            .selected(self.view == MainView::Code),
                    )
                    .clicked()
                    .then(|| self.view = MainView::Code);
                    ui.add_sized(
                        Vec2::new(72.0, 32.0),
                        egui::Button::new(lang.text("Output", "输出"))
                            .selected(self.view == MainView::Output),
                    )
                    .clicked()
                    .then(|| self.view = MainView::Output);
                    if self.pe_info.is_some() {
                        ui.add_sized(
                            Vec2::new(76.0, 32.0),
                            egui::Button::new(lang.text("PE info", "PE 信息"))
                                .selected(self.view == MainView::PeInfo),
                        )
                        .clicked()
                        .then(|| self.view = MainView::PeInfo);
                    }
                    if self.backend_form.is_some() {
                        let operation = self.backend_form.as_ref().map(|form| form.operation);
                        let label = match operation {
                            Some(op) if Operation::MAIN.contains(&op) => op.title(lang),
                            _ => lang.text("Tools", "工具"),
                        };
                        ui.add_sized(
                            Vec2::new(80.0, 32.0),
                            egui::Button::new(label).selected(self.view == MainView::Workspace),
                        )
                        .clicked()
                        .then(|| self.view = MainView::Workspace);
                    }
                });
            });
    }

    pub(super) fn draw_document(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(Color32::WHITE)
                    .inner_margin(Margin::same(0)),
            )
            .show(ctx, |ui| match self.view {
                MainView::Code => {
                    self.draw_source_bar(ui);
                    ui.separator();
                    Frame::new()
                        .fill(CODE_BG)
                        .inner_margin(Margin::same(0))
                        .show(ui, |ui| self.draw_editor(ui));
                }
                MainView::Output => self.draw_output(ui),
                MainView::PeInfo => self.draw_pe_info(ui),
                MainView::Workspace => {
                    self.draw_tool_tabs(ui);
                    self.draw_backend(ui, frame);
                }
            });
    }

    fn draw_tool_tabs(&mut self, ui: &mut egui::Ui) {
        let Some(current) = self.backend_form.as_ref().map(|form| form.operation) else {
            return;
        };
        if !Operation::TOOLS.contains(&current) {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add_space(10.0);
            for operation in Operation::TOOLS {
                if ui
                    .add_enabled(
                        self.pending.is_none(),
                        egui::Button::new(operation.title(self.language))
                            .selected(operation == current),
                    )
                    .clicked()
                {
                    self.configure_backend(operation, None);
                }
            }
        });
        ui.separator();
    }

    fn draw_source_bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let mut selected = None;
        ui.horizontal_wrapped(|ui| {
            ui.add_space(10.0);
            let title = if self.document.dirty {
                format!("{} *", self.document.title)
            } else {
                self.document.title.clone()
            };
            if let Some(project) = self.document.project.as_ref().filter(|p| p.paths.len() > 1) {
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    egui::ComboBox::from_id_salt("project-assembly")
                        .selected_text(egui::RichText::new(&title).color(ACCENT))
                        .width(ui.available_width().clamp(80.0, 240.0))
                        .show_ui(ui, |ui| {
                            for path in &project.paths {
                                let relative = path.strip_prefix(&project.root).unwrap_or(path);
                                if ui
                                    .selectable_label(
                                        self.document.path.as_ref() == Some(path),
                                        relative.display().to_string(),
                                    )
                                    .clicked()
                                {
                                    selected = Some(AssemblyArtifact {
                                        path: path.clone(),
                                        project: Some(Arc::clone(project)),
                                        original: self.document.original_exe.clone(),
                                        temporary_files: self.document.temporary_files.clone(),
                                    });
                                }
                            }
                        });
                });
            } else {
                ui.add(egui::Label::new(RichText::new(title).color(ACCENT).strong()).truncate())
                    .on_hover_text(
                        self.document
                            .path
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_default(),
                    );
            }
            ui.label(
                RichText::new(format!(
                    "{} {}",
                    self.document.line_count(),
                    lang.text("lines", "行")
                ))
                .size(11.0)
                .color(MUTED),
            );
        });
        if let Some(source) = selected {
            self.request_open(ui.ctx(), source);
        }
    }

    fn draw_output(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let mut open = None;
        Frame::new()
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !self.output.is_empty(),
                            egui::Button::new(lang.text("Copy all", "复制全部")),
                        )
                        .clicked()
                    {
                        ui.ctx().copy_text(self.output.clone());
                        self.status = lang.text("Output copied", "已复制输出").into();
                    }
                    if let Some(artifact) = &self.output_artifact
                        && ui
                            .add_enabled(
                                self.pending.is_none(),
                                egui::Button::new(lang.text("Open assembly", "打开汇编")),
                            )
                            .on_hover_text(artifact.path.display().to_string())
                            .clicked()
                    {
                        open = Some(artifact.clone());
                    }
                    if let Some(directory) = &self.output_directory
                        && ui
                            .button(lang.text("Open folder", "打开目录"))
                            .on_hover_text(directory.display().to_string())
                            .clicked()
                    {
                        #[cfg(windows)]
                        if let Err(error) = std::process::Command::new("explorer.exe")
                            .arg(directory)
                            .spawn()
                        {
                            self.status = error.to_string();
                        }
                    }
                });
            });
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("output-scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                let mut log = self.output.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut log)
                        .id_salt("output-log")
                        .font(FontId::monospace(13.0))
                        .margin(Margin::same(12))
                        .frame(false)
                        .desired_width(f32::INFINITY),
                );
            });
        if let Some(source) = open {
            self.request_open(ui.ctx(), source);
        }
    }

    pub(super) fn draw_open_confirmation(&mut self, ctx: &egui::Context) {
        if self.pending_open.is_none() {
            return;
        }
        let lang = self.language;
        let mut discard = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::new("confirm-open-assembly")).show(ctx, |ui| {
            ui.heading(lang.text("Unsaved assembly", "汇编尚未保存"));
            ui.horizontal(|ui| {
                cancel = ui.button(lang.text("Cancel", "取消")).clicked();
                discard = ui
                    .button(lang.text("Discard and open", "放弃修改并打开"))
                    .clicked();
            });
        });
        if discard && let Some(source) = self.pending_open.take() {
            self.start_open_document(ctx, source);
        } else if cancel || modal.should_close() {
            self.pending_open = None;
        }
    }

    fn draw_pe_info(&self, ui: &mut egui::Ui) {
        let Some(info) = &self.pe_info else {
            return;
        };
        let lang = self.language;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    ui.heading(lang.text("PE headers", "PE 文件头"));
                });
                ui.add_space(8.0);
                egui::Grid::new("pe-summary")
                    .num_columns(4)
                    .spacing(Vec2::new(18.0, 6.0))
                    .show(ui, |ui| {
                        pe_info_pair(
                            ui,
                            lang.text("Architecture", "架构"),
                            match info.architecture {
                                Architecture::X86 => "x86",
                                Architecture::X64 => "x64",
                            },
                            lang.text("Subsystem", "子系统"),
                            match info.subsystem {
                                Subsystem::Console => lang.text("Console", "控制台"),
                                Subsystem::Windows => lang.text("Windows GUI", "窗口"),
                            },
                        );
                        pe_info_pair(
                            ui,
                            lang.text("Machine", "机器类型"),
                            &format!("0x{:04X}", info.machine),
                            lang.text("Timestamp", "时间戳"),
                            &format!("0x{:08X}", info.timestamp),
                        );
                        pe_info_pair(
                            ui,
                            lang.text("Image base", "映像基址"),
                            &format!("0x{:X}", info.image_base),
                            lang.text("Entry point", "入口点"),
                            &entry_point_text(info, lang),
                        );
                        pe_info_pair(
                            ui,
                            lang.text("Image size", "映像大小"),
                            &format!("0x{:X}", info.image_size),
                            lang.text("Headers size", "头部大小"),
                            &format!("0x{:X}", info.headers_size),
                        );
                        pe_info_pair(
                            ui,
                            lang.text("File flags", "文件标志"),
                            &format!("0x{:04X}", info.file_characteristics),
                            lang.text("Sections", "节数"),
                            &info.sections.len().to_string(),
                        );
                    });
                ui.add_space(10.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    ui.heading(lang.text("Sections", "节"));
                });
                ui.add_space(4.0);
                for (index, section) in info.sections.iter().enumerate() {
                    let size = match lang {
                        Language::English => format!("{} bytes", section.virtual_size),
                        Language::Chinese => format!("{} 字节", section.virtual_size),
                    };
                    let title = format!(
                        "{}    RVA 0x{:08X}    {size}",
                        section.name, section.virtual_address
                    );
                    egui::CollapsingHeader::new(title)
                        .id_salt(("pe-section", index))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!(
                                    "{} 0x{:08X}    {} 0x{:08X}",
                                    lang.text("Virtual size", "虚拟大小"),
                                    section.virtual_size,
                                    lang.text("Raw size", "文件大小"),
                                    section.raw_size
                                ));
                                ui.label(format!(
                                    "{} 0x{:08X}    {}",
                                    lang.text("Raw offset", "文件偏移"),
                                    section.raw_offset,
                                    section_flags(section.characteristics, lang)
                                ));
                            });
                            ui.add_space(5.0);
                            ui.label(lang.text("Raw bytes", "原始字节"));
                            let mut preview = hex_ascii_preview(&section.preview);
                            if preview.is_empty() {
                                ui.label(lang.text("No file data", "没有原始数据"));
                            } else {
                                ui.add(
                                    egui::TextEdit::multiline(&mut preview)
                                        .font(FontId::monospace(12.0))
                                        .interactive(false)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(section.preview.len().div_ceil(16).max(1)),
                                );
                            }
                        });
                }
            });
    }

    fn draw_editor(&mut self, ui: &mut egui::Ui) {
        if self.editor_page.is_some() {
            self.draw_paged_editor(ui);
            return;
        }

        let editor_id = egui::Id::new((EDITOR_ID, self.editor_generation));
        if let Some(line) = self.pending_line_jump.take() {
            let character_index = character_index_at_line(&self.document.text, line);
            let mut state = egui::TextEdit::load_state(ui.ctx(), editor_id).unwrap_or_default();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::one(
                    egui::text::CCursor::new(character_index),
                )));
            state.store(ui.ctx(), editor_id);
            ui.memory_mut(|memory| memory.request_focus(editor_id));
        }

        let syntax = &mut self.syntax;
        let document = &mut self.document;
        let busy = self.pending.is_some();
        let response = if busy {
            editor::edit(ui, editor_id, &mut document.text.as_str(), syntax)
        } else {
            editor::edit(
                ui,
                editor_id,
                &mut AssemblyBuffer(Arc::make_mut(&mut document.text)),
                syntax,
            )
        };
        if response.changed() {
            document.dirty = true;
            self.mark_outline_dirty();
        }
    }

    fn draw_paged_editor(&mut self, ui: &mut egui::Ui) {
        let mut cursor_line = None;
        if let Some(line) = self.pending_line_jump.take() {
            self.commit_editor_page();
            let line = line.min(self.document.line_count().saturating_sub(1));
            let page_start = line.saturating_sub(VIRTUAL_EDITOR_PAGE_LINES / 2);
            self.editor_page = EditorPage::load(&self.document, page_start);
            cursor_line = Some(line);
        }

        let page = self
            .editor_page
            .as_ref()
            .expect("paged editor has a loaded page");
        let page_start = page.start_line;
        let page_line_count = page.source_line_count;
        let total_lines = self.document.line_count();
        let mut requested_page = None;
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            let previous = ui
                .add_enabled(page_start > 0, egui::Button::new("‹"))
                .on_hover_text(self.language.text("Previous page", "上一页"));
            if previous.clicked() {
                requested_page = Some(page_start.saturating_sub(VIRTUAL_EDITOR_PAGE_LINES));
            }
            ui.label(format!(
                "{}–{} / {}",
                page_start + 1,
                (page_start + page_line_count).min(total_lines),
                total_lines
            ));
            let next_start = page_start.saturating_add(page_line_count);
            let next = ui
                .add_enabled(next_start < total_lines, egui::Button::new("›"))
                .on_hover_text(self.language.text("Next page", "下一页"));
            if next.clicked() {
                requested_page = Some(next_start);
            }
            ui.add_space(8.0);
        });

        if let Some(page_start) = requested_page {
            self.commit_editor_page();
            self.editor_page = EditorPage::load(&self.document, page_start);
            cursor_line = Some(page_start);
        }

        let editor_id = egui::Id::new((
            EDITOR_ID,
            self.editor_generation,
            self.editor_page.as_ref().map(|p| p.start_line),
        ));
        if let Some(line) = cursor_line {
            if let Some(page) = self.editor_page.as_ref() {
                let local_line = line.saturating_sub(page.start_line);
                let character_index = character_index_at_line(&page.text, local_line);
                let mut state = egui::TextEdit::load_state(ui.ctx(), editor_id).unwrap_or_default();
                state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(
                        egui::text::CCursor::new(character_index),
                    )));
                state.store(ui.ctx(), editor_id);
                ui.memory_mut(|memory| memory.request_focus(editor_id));
            }
        }

        let changed = {
            let syntax = &mut self.syntax;
            let page = self
                .editor_page
                .as_mut()
                .expect("paged editor has a loaded page");
            if self.pending.is_none() {
                editor::edit(ui, editor_id, &mut AssemblyBuffer(&mut page.text), syntax)
            } else {
                editor::edit(ui, editor_id, &mut page.text.as_str(), syntax)
            }
            .changed()
        };
        if changed {
            if let Some(page) = self.editor_page.as_mut() {
                page.dirty = true;
            }
            self.document.dirty = true;
        }
    }

    pub(super) fn draw_status(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::TopBottomPanel::bottom("status-bar")
            .exact_height(25.0)
            .frame(
                Frame::new()
                    .fill(MENU_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(8.0);
                    let indicator = if self.pending.is_some() {
                        MUTED
                    } else {
                        ACCENT
                    };
                    ui.label(RichText::new("●").size(10.0).color(indicator));
                    ui.label(&self.status);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(lang.text("MASM", "MASM"))
                                .size(11.0)
                                .color(MUTED),
                        );
                        if let Some(info) = &self.pe_info {
                            ui.separator();
                            ui.label(
                                RichText::new(match info.architecture {
                                    Architecture::X86 => "x86",
                                    Architecture::X64 => "x64",
                                })
                                .size(11.0)
                                .color(MUTED),
                            );
                        }
                        ui.add_space(8.0);
                    });
                });
            });
    }

    pub(super) fn draw_about(&mut self, ctx: &egui::Context) {
        if self.show_about {
            let lang = self.language;
            egui::Window::new(lang.text("About RecastASM", "关于 RecastASM"))
                .collapsible(false)
                .resizable(false)
                .default_width(330.0)
                .open(&mut self.show_about)
                .show(ctx, |ui| {
                    ui.heading("RecastASM");
                    ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                    ui.separator();
                    ui.label(lang.text("Windows PE assembly workbench", "Windows PE 汇编工作台"));
                });
        }
    }
}

fn entry_point_text(info: &PeInfo, language: Language) -> String {
    let address = info
        .image_base
        .checked_add(u64::from(info.entry_point_rva))
        .map(|address| format!("VA 0x{address:X}"))
        .unwrap_or_else(|| language.text("VA overflow", "VA 溢出").to_owned());
    format!("RVA 0x{:08X}  /  {address}", info.entry_point_rva)
}

fn character_index_at_line(source: &str, target_line: usize) -> usize {
    source
        .split_inclusive('\n')
        .take(target_line)
        .map(str::chars)
        .map(Iterator::count)
        .sum()
}

fn pe_info_pair(
    ui: &mut egui::Ui,
    left_label: &str,
    left_value: &str,
    right_label: &str,
    right_value: &str,
) {
    ui.label(RichText::new(left_label).color(MUTED));
    ui.monospace(left_value);
    ui.label(RichText::new(right_label).color(MUTED));
    ui.monospace(right_value);
    ui.end_row();
}

fn section_flags(characteristics: u32, language: Language) -> String {
    let mut flags = Vec::new();
    for (mask, english, chinese) in [
        (0x2000_0000, "Execute", "执行"),
        (0x4000_0000, "Read", "读取"),
        (0x8000_0000, "Write", "写入"),
    ] {
        if characteristics & mask != 0 {
            flags.push(language.text(english, chinese));
        }
    }
    format!("0x{characteristics:08X} ({})", flags.join(", "))
}

fn hex_ascii_preview(bytes: &[u8]) -> String {
    let mut output = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        write!(output, "{:08X}  ", row * 16).unwrap();
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                write!(output, "{byte:02X} ").unwrap();
            } else {
                output.push_str("   ");
            }
        }
        output.push_str(" |");
        for byte in chunk {
            output.push(if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            });
        }
        output.push_str("|\n");
    }
    output
}

fn outline_button(ui: &mut egui::Ui, item: &OutlineItem, current: Option<usize>) -> bool {
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(RichText::new("•").color(if current == Some(item.line) {
            ACCENT
        } else {
            MUTED
        }));
        ui.selectable_label(current == Some(item.line), &item.name)
            .clicked()
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_jumps_preserve_crlf_and_unicode_offsets() {
        assert_eq!(character_index_at_line("first\r\n中\r\nlast", 2), 10);
        assert_eq!(character_index_at_line("first\nsecond", 1), 6);
    }

    #[test]
    fn entry_point_display_reports_overflow_in_both_languages() {
        let info = PeInfo {
            architecture: Architecture::X64,
            subsystem: Subsystem::Console,
            machine: 0x8664,
            timestamp: 0,
            image_base: u64::MAX - 3,
            entry_point_rva: 4,
            image_size: 0,
            headers_size: 0,
            file_characteristics: 0,
            sections: Vec::new(),
        };

        assert_eq!(
            entry_point_text(&info, Language::English),
            "RVA 0x00000004  /  VA overflow"
        );
        assert_eq!(
            entry_point_text(&info, Language::Chinese),
            "RVA 0x00000004  /  VA 溢出"
        );
    }
}
