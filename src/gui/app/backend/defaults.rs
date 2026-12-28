// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use eframe::egui::{self, Ui};
use recastasm::shared::{BackendDefaults, Subsystem};

use crate::app::{Language, process::query_defaults};

use super::BackendForm;

pub(super) enum DefaultsState {
    Waiting(Instant),
    Reading(Receiver<Result<BackendDefaults, String>>),
    Ready(Result<BackendDefaults, String>),
}

pub(super) struct DefaultsPreview {
    pub(super) input: Option<PathBuf>,
    pub(super) state: DefaultsState,
}

impl DefaultsPreview {
    fn poll(&mut self, ctx: &egui::Context) {
        match &self.state {
            DefaultsState::Waiting(deadline) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    ctx.request_repaint_after(wait);
                    return;
                }
                let (sender, receiver) = mpsc::channel();
                let input = self.input.clone();
                let ctx = ctx.clone();
                thread::spawn(move || {
                    let _ = sender.send(query_defaults(input.as_deref()));
                    ctx.request_repaint();
                });
                self.state = DefaultsState::Reading(receiver);
            }
            DefaultsState::Reading(receiver) => match receiver.try_recv() {
                Ok(result) => self.state = DefaultsState::Ready(result),
                Err(TryRecvError::Disconnected) => {
                    self.state = DefaultsState::Ready(Err("Backend defaults task stopped".into()));
                }
                Err(TryRecvError::Empty) => {}
            },
            DefaultsState::Ready(_) => {}
        }
    }
}

impl BackendForm {
    pub(super) fn preview_matches_input(&self) -> bool {
        self.preview
            .as_ref()
            .is_some_and(|p| p.input == self.defaults_input())
    }

    pub(super) fn defaults_ready(&self) -> bool {
        self.preview
            .as_ref()
            .is_some_and(|p| matches!(p.state, DefaultsState::Ready(_)))
    }

    pub(super) fn read_defaults(&mut self, ctx: &egui::Context) {
        let input = self.defaults_input();
        let mut preview = match self.preview.take() {
            Some(preview) if preview.input == input => preview,
            previous => DefaultsPreview {
                input,
                state: DefaultsState::Waiting(
                    Instant::now()
                        + if previous.is_some() {
                            Duration::from_millis(250)
                        } else {
                            Duration::ZERO
                        },
                ),
            },
        };
        preview.poll(ctx);
        let defaults = match &preview.state {
            DefaultsState::Ready(Ok(defaults)) => Some(defaults),
            _ => None,
        };
        self.apply_defaults(defaults);
        self.preview = Some(preview);
    }

    pub(super) fn defaults_status(&self, ui: &mut Ui, lang: Language) {
        match self.preview.as_ref().map(|preview| &preview.state) {
            Some(DefaultsState::Ready(Ok(defaults))) => match &defaults.inspection {
                Some(Ok(info)) => {
                    ui.label(format!(
                        "{} · {} · {} · 0x{:X}",
                        lang.text("Detected PE", "已识别 PE"),
                        info.architecture.name(),
                        match info.subsystem {
                            Subsystem::Console => lang.text("Console", "控制台"),
                            Subsystem::Windows => lang.text("Windows", "窗口"),
                        },
                        info.image_base
                    ));
                }
                Some(Err(error)) => {
                    ui.label(lang.text("Could not read PE metadata", "无法读取 PE 信息"))
                        .on_hover_text(error);
                }
                None => {
                    ui.label(lang.text("Backend defaults loaded", "已读取后端默认值"));
                }
            },
            Some(DefaultsState::Ready(Err(error))) => {
                ui.label(lang.text("Backend defaults unavailable", "无法读取后端默认值"))
                    .on_hover_text(error);
            }
            Some(DefaultsState::Reading(_)) => {
                ui.label(lang.text("Reading backend defaults…", "正在读取后端默认值…"));
                ui.allocate_ui(egui::vec2(142.0, 8.0), |ui| {
                    crate::app::progress::progress_track(ui, None);
                });
            }
            _ => {
                ui.label(lang.text("Waiting to read backend defaults…", "等待读取后端默认值…"));
            }
        }
    }
}
