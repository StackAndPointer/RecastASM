// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::ffi::OsString;

use eframe::egui::{self, Align, Color32, Frame, Layout, Margin, RichText, Stroke, Ui, Vec2};

use crate::app::{ACCENT, BORDER, MUTED, TOOLBAR_BG};

use super::{BackendForm, Language, RebuildMode, controls::draw_field, schema::*};

const ISSUE: Color32 = Color32::from_rgb(147, 55, 27);

impl BackendForm {
    pub(in crate::app) fn show_workspace(
        &mut self,
        ui: &mut Ui,
        frame: &eframe::Frame,
        lang: Language,
        busy: bool,
    ) -> Option<Vec<OsString>> {
        self.read_defaults(ui.ctx());
        let operation = self.operation;
        let before = self.input();
        Frame::new()
            .fill(TOOLBAR_BG)
            .inner_margin(Margin::symmetric(16, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.heading(operation.title(lang));
                });
            });
        ui.separator();
        let body_height = (ui.available_height() - 56.0).max(0.0);
        egui::ScrollArea::vertical()
            .id_salt(("task-body", operation.command()))
            .auto_shrink([false; 2])
            .max_height(body_height)
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::symmetric(16, 10))
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(810.0));
                        let selection = &mut ui.visuals_mut().selection;
                        selection.bg_fill = Color32::from_rgb(220, 237, 230);
                        selection.stroke = Stroke::new(1.0_f32, ACCENT);
                        ui.add_enabled_ui(!busy, |ui| match operation {
                            Operation::Rebuild => self.draw_rebuild(ui, frame, lang),
                            Operation::Export => self.draw_export(ui, frame, lang),
                            Operation::Project => self.draw_project(ui, frame, lang),
                            _ => {
                                self.draw_fields(
                                    ui,
                                    frame,
                                    lang,
                                    "tool-inputs",
                                    operation.fields(),
                                );
                                self.defaults_status(ui, lang);
                            }
                        });
                    });
            });
        if before != self.input() {
            self.suggest_output(self.input());
            ui.ctx().request_repaint();
        }
        if !self.preview_matches_input() {
            self.read_defaults(ui.ctx());
        }
        let args = self.arguments(lang);
        let error = args.as_ref().err().map(String::as_str);
        ui.separator();
        let clicked = Frame::new()
            .fill(TOOLBAR_BG)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .inner_margin(Margin::symmetric(13, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let ready = self.defaults_ready();
                ui.horizontal_centered(|ui| {
                    let text = if busy {
                        lang.text("Running…", "正在运行…")
                    } else if operation == Operation::Rebuild && self.scan_only() {
                        lang.text("Run analysis", "开始分析")
                    } else {
                        operation.title(lang)
                    };
                    let button = egui::Button::new(RichText::new(text).color(Color32::WHITE))
                        .fill(ACCENT)
                        .min_size(Vec2::new(122.0, 28.0));
                    let clicked = ui
                        .add_enabled(!busy && ready && args.is_ok(), button)
                        .clicked();
                    ui.add_space(8.0);
                    if let Some(error) = error.filter(|_| !busy) {
                        ui.add(egui::Label::new(RichText::new(error).color(ISSUE)).truncate())
                            .on_hover_text(error);
                    }
                    clicked
                })
                .inner
            })
            .inner;
        if clicked { args.ok() } else { None }
    }

    fn draw_rebuild(&mut self, ui: &mut Ui, frame: &eframe::Frame, lang: Language) {
        self.draw_modes(ui, lang);
        ui.add_space(10.0);
        section(ui, lang.text("Input & output", "输入与输出"));
        self.draw_fields(ui, frame, lang, "rebuild-paths", &[EXE, OUTPUT]);
        self.defaults_status(ui, lang);
        self.draw_fields(ui, frame, lang, "rebuild-build", &[SCAN_ONLY, NAME]);
        self.draw_rebuild_options(ui, frame, lang);
    }

    fn draw_modes(&mut self, ui: &mut Ui, lang: Language) {
        section(ui, lang.text("Layout mode", "布局模式"));
        let additional_mode = match self.operation {
            Operation::Export => Some(RebuildMode::RawListing),
            Operation::Project => Some(RebuildMode::ExistingAsm),
            _ => None,
        };
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for mode in RebuildMode::ALL.into_iter().chain(additional_mode) {
                if ui
                    .add(
                        egui::Button::new(tr(lang, mode.label()))
                            .selected(self.rebuild_mode() == mode)
                            .min_size(Vec2::new(102.0, 29.0)),
                    )
                    .on_hover_text(tr(lang, mode_tip(mode)))
                    .clicked()
                {
                    self.values.insert(MODE.key, mode.key().into());
                }
            }
        });
        if self.rebuild_mode() == RebuildMode::Auto {
            ui.label(
                RichText::new(format!(
                    "{} · {}",
                    lang.text("Effective mode", "实际模式"),
                    tr(lang, RebuildMode::Fixed.label())
                ))
                .size(12.0)
                .color(MUTED),
            );
        }
    }

    fn draw_rebuild_options(&mut self, ui: &mut Ui, frame: &eframe::Frame, lang: Language) {
        ui.add_space(10.0);
        egui::CollapsingHeader::new(lang.text("Advanced", "高级设置"))
            .id_salt(("layout-advanced", self.operation.command()))
            .show(ui, |ui| {
                self.draw_symbol_options(ui, frame, lang);
                if self.uses_ddisasm() {
                    ui.add_space(10.0);
                    section(ui, "DDisasm");
                    self.draw_fields(
                        ui,
                        frame,
                        lang,
                        "rebuild-tuning",
                        &[
                            INCREMENTAL_DDISASM,
                            THREADS,
                            PASSES,
                            CACHE,
                            INDEX,
                            SPLIT_REBUILD,
                        ],
                    );
                }
            });
    }

    fn draw_symbol_options(&mut self, ui: &mut Ui, frame: &eframe::Frame, lang: Language) {
        section(ui, lang.text("Symbols & verification", "符号与验证"));
        ui.horizontal_wrapped(|ui| {
            for (key, label, tip) in [
                (
                    "",
                    ("None", "不使用"),
                    ("Executable only", "仅使用原始 EXE"),
                ),
                (
                    "assisted",
                    ("Symbol assistance", "符号辅助"),
                    (
                        "Use PDB and/or MAP to guide analysis",
                        "用 PDB 和／或 MAP 辅助分析",
                    ),
                ),
                (
                    "audit",
                    ("Independent MAP audit", "独立 MAP 审计"),
                    (
                        "Compare against a MAP not used as input to analysis",
                        "用未参与分析的 MAP 独立核对",
                    ),
                ),
            ] {
                let enabled = key != "audit" || self.rebuild_mode() != RebuildMode::Leaf;
                let button =
                    egui::Button::new(tr(lang, label)).selected(self.symbol_source() == key);
                let response = ui.add_enabled(enabled, button);
                if enabled {
                    if response.on_hover_text(tr(lang, tip)).clicked() {
                        self.values.insert(SYMBOL_SOURCE.key, key.into());
                    }
                } else {
                    response.on_disabled_hover_text(lang.text(
                        "Leaf relayout changes function RVAs.",
                        "叶函数重排会改变函数 RVA。",
                    ));
                }
            }
        });
        self.draw_fields(ui, frame, lang, "rebuild-symbols", &[PDB, MAP, AUDIT_MAP]);
    }

    fn draw_export(&mut self, ui: &mut Ui, frame: &eframe::Frame, lang: Language) {
        self.draw_modes(ui, lang);
        ui.add_space(10.0);
        section(ui, lang.text("Input & output", "输入与输出"));
        self.draw_fields(ui, frame, lang, "export-inputs", &[EXE, TEMP_OUT, DEBUG]);
        self.defaults_status(ui, lang);
        if self.uses_rebuild() {
            self.draw_rebuild_options(ui, frame, lang);
            return;
        }
        ui.add_space(10.0);
        egui::CollapsingHeader::new(lang.text("Advanced · DDisasm", "高级 · DDisasm"))
            .id_salt("export-ddisasm")
            .show(ui, |ui| {
                self.draw_fields(
                    ui,
                    frame,
                    lang,
                    "export-tuning",
                    &[THREADS, CACHE, INDEX, HINTS, SKIP_FUNCTIONS],
                );
            });
    }

    fn draw_project(&mut self, ui: &mut Ui, frame: &eframe::Frame, lang: Language) {
        self.draw_modes(ui, lang);
        ui.add_space(10.0);
        section(ui, lang.text("Input & output", "输入与输出"));
        if self.uses_rebuild() {
            self.draw_fields(ui, frame, lang, "project-pe", &[SOURCE_EXE, OUTPUT, NAME]);
            self.defaults_status(ui, lang);
            self.draw_rebuild_options(ui, frame, lang);
            return;
        }
        self.draw_fields(
            ui,
            frame,
            lang,
            "project-inputs",
            &[ASM, OUTPUT, DEFAULTS_PE],
        );
        self.defaults_status(ui, lang);
        ui.add_space(10.0);
        section(ui, lang.text("Target", "构建目标"));
        self.draw_fields(
            ui,
            frame,
            lang,
            "project-target",
            &[ARCH, SUBSYSTEM, NAME, ENTRY],
        );
        ui.add_space(10.0);
        egui::CollapsingHeader::new(lang.text("Advanced · Link & split", "高级 · 链接与分片"))
            .id_salt("project-advanced")
            .show(ui, |ui| {
                self.draw_fields(
                    ui,
                    frame,
                    lang,
                    "project-tuning",
                    &[
                        BASE, FIXED_BASE, SPLIT, LIBS, RESOURCES, FIXUPS, ORIGINAL, PDB_TABLE,
                    ],
                );
            });
    }

    fn draw_fields(
        &mut self,
        ui: &mut Ui,
        frame: &eframe::Frame,
        lang: Language,
        id: &'static str,
        fields: &[Field],
    ) {
        let width = ui.available_width();
        let label_width = (width * 0.25).clamp(90.0, 167.0);
        let field_width = (width - label_width - 16.0).clamp(116.0, 616.0);
        ui.push_id(id, |ui| {
            for field in fields {
                if !self.active_field(field) {
                    continue;
                }
                ui.push_id(field.key, |ui| {
                    let scan_target = self.rebuild_mode();
                    let value = self.values.get_mut(field.key).expect("form field initialized");
                    let before = value.clone();
                    if matches!(field.kind, Kind::Toggle(_)) {
                        let mut checked = value == "true";
                        let response = ui.checkbox(&mut checked, tr(lang, field.label));
                        if response.changed() {
                            *value = if checked { "true" } else { "" }.into();
                        }
                        if field.key == SCAN_ONLY.key {
                            let tip = if scan_target == RebuildMode::Relocatable {
                                lang.text("Export and scan only; no project or executable. ASM splitting is not used.",
                                          "仅导出和扫描，不生成工程或 EXE；不使用 ASM 分片。")
                            } else {
                                lang.text("No EXE is built. Layout modes still generate a project and probe encoding.",
                                          "不构建 EXE；布局后端仍生成工程并探测编码。")
                            };
                            response.on_hover_text(tip);
                        } else if field.key == INCREMENTAL_DDISASM.key {
                            response.on_hover_text(lang.text(
                                "Reuse DDisasm between analysis passes. Bypasses the export cache.",
                                "跨轮复用 DDisasm。启用时绕过导出缓存。",
                            ));
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(label_width, 21.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(label_width);
                                    let label = ui.add(egui::Label::new(tr(lang, field.label)).truncate());
                                    if field.key == THREADS.key {
                                        label.on_hover_text(lang.text(
                                            "Threads for DDisasm inference only. A cache hit skips inference.",
                                            "只控制 DDisasm 推理线程。命中缓存时不运行推理。",
                                        ));
                                    } else if let Some(flag) = field.flag.filter(|_| field.key != CACHE.key) {
                                        label.on_hover_text(format!("{} · {flag}", tr(lang, field.label)));
                                    }
                                },
                            );
                            if let Some(path) = draw_field(ui, frame, lang, field, value, field_width) {
                                let text = path.to_string_lossy();
                                if matches!(field.kind, Kind::Many(_)) && !value.is_empty() {
                                    value.push('\n');
                                    value.push_str(&text);
                                } else {
                                    *value = text.into_owned();
                                }
                            }
                        });
                    }
                    if *value != before {
                        self.edited.insert(field.key);
                    }
                });
            }
        });
    }
}

fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).strong().color(MUTED));
}

fn mode_tip(mode: RebuildMode) -> Label {
    match mode {
        RebuildMode::Auto => (
            "Uses fixed layout. Select Full relayout to use DDisasm.",
            "使用固定布局。要使用 DDisasm，请选择全量重排。",
        ),
        RebuildMode::Fixed => (
            "Preserve original section layout for same-length edits.",
            "保留原始节布局，适合等长修改。",
        ),
        RebuildMode::Relocatable => (
            "Use DDisasm to export, scan, and generate a relinkable project.",
            "使用 DDisasm 导出、扫描并生成可重新链接的工程。",
        ),
        RebuildMode::Leaf => (
            "Move eligible direct-call leaf functions; preserve the remaining layout.",
            "只搬移符合条件的直接调用叶函数，保留其余布局。",
        ),
        RebuildMode::ExistingAsm => (
            "Generate a build project from an existing MASM source.",
            "从已有 MASM 源码生成构建工程。",
        ),
        RebuildMode::RawListing => (
            "Export DDisasm's unmodified MASM, optionally with address annotations.",
            "导出未经修补的 DDisasm 汇编，可选地址注释。",
        ),
    }
}
