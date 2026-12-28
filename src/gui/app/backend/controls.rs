// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, Stroke, Ui};

use crate::app::{BORDER, Language};

use super::schema::{Field, Kind, OUTPUT, PathKind, tr};

pub(super) fn draw_field(
    ui: &mut Ui,
    frame: &eframe::Frame,
    lang: Language,
    field: &Field,
    value: &mut String,
    width: f32,
) -> Option<PathBuf> {
    fn editor_style(ui: &mut Ui) {
        let visuals = ui.visuals_mut();
        visuals.text_edit_bg_color = Some(Color32::from_rgb(250, 251, 251));
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    }

    match field.kind {
        Kind::Toggle(_) => {
            let mut checked = value == "true";
            if ui.checkbox(&mut checked, "").changed() {
                *value = if checked { "true" } else { "" }.into();
            }
        }
        Kind::Choice(choices) => {
            let selected = choices
                .iter()
                .find(|choice| choice.0 == value)
                .unwrap_or(&choices[0]);
            egui::ComboBox::from_id_salt("choice")
                .selected_text(tr(lang, selected.1))
                .show_ui(ui, |ui| {
                    for (key, label) in choices {
                        if ui
                            .selectable_label(*key == value, tr(lang, *label))
                            .clicked()
                        {
                            *value = (*key).into();
                        }
                    }
                });
        }
        Kind::Text | Kind::Number(_, _) => {
            ui.scope(|ui| {
                editor_style(ui);
                ui.add(
                    egui::TextEdit::singleline(value)
                        .desired_width(width.min(200.0))
                        .hint_text(if let Kind::Number(min, max) = field.kind {
                            if max >= i32::MAX as usize {
                                format!("≥ {min}")
                            } else {
                                format!("{min}–{max}")
                            }
                        } else {
                            String::new()
                        }),
                );
            });
        }
        Kind::Path(path_kind) | Kind::Many(path_kind) => {
            let many = matches!(field.kind, Kind::Many(_));
            return ui
                .horizontal(|ui| {
                    let editor = if many {
                        egui::TextEdit::multiline(value).desired_rows(2)
                    } else {
                        egui::TextEdit::singleline(value)
                    };
                    let hint = if field.key == OUTPUT.key && !field.required {
                        lang.text("Temporary directory", "临时目录")
                    } else if many {
                        lang.text("One path per line", "每行一个路径")
                    } else {
                        ""
                    };
                    ui.scope(|ui| {
                        editor_style(ui);
                        ui.add(
                            editor
                                .desired_width((width - 95.0).max(100.0))
                                .hint_text(hint),
                        );
                    });
                    let browse = if many {
                        ("Add…", "添加…")
                    } else {
                        ("Browse…", "浏览…")
                    };
                    ui.button(tr(lang, browse))
                        .clicked()
                        .then(|| {
                            let mut dialog = rfd::FileDialog::new().set_parent(frame);
                            if let Some(path) = value
                                .lines()
                                .last()
                                .filter(|line| !line.trim().is_empty())
                                .map(Path::new)
                            {
                                let directory = if path.is_dir() {
                                    Some(path)
                                } else {
                                    path.parent()
                                };
                                if let Some(directory) =
                                    directory.filter(|directory| directory.is_dir())
                                {
                                    dialog = dialog.set_directory(directory);
                                }
                            }
                            match path_kind {
                                PathKind::Folder => dialog.pick_folder(),
                                PathKind::Open(extensions) | PathKind::Save(extensions) => {
                                    if !extensions.is_empty() {
                                        dialog =
                                            dialog.add_filter(tr(lang, field.label), extensions);
                                    }
                                    if matches!(path_kind, PathKind::Save(_)) {
                                        dialog.save_file()
                                    } else {
                                        dialog.pick_file()
                                    }
                                }
                            }
                        })
                        .flatten()
                })
                .inner;
        }
    }
    None
}
