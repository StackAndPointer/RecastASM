// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::time::Duration;

use eframe::egui::{self, Color32, Rect, RichText, Sense, Stroke, Vec2};
use recastasm::progress::Stage;

use super::{ACCENT, BORDER, Language, MUTED, backend::Operation};

#[derive(Clone, Copy)]
pub(super) enum JobKind {
    OpenAssembly,
    OpenProject,
    SaveAssembly,
    Backend(Operation),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Progress {
    Preparing,
    FindingSources,
    ReadingAssembly(Option<u8>),
    IndexingAssembly,
    SavingAssembly,
    Backend(Stage),
}

impl Progress {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Preparing => lang.text("Preparing task…", "正在准备任务…"),
            Self::FindingSources => lang.text("Finding project sources…", "正在查找工程源文件…"),
            Self::ReadingAssembly(_) => lang.text("Reading assembly…", "正在读取汇编文件…"),
            Self::IndexingAssembly => {
                lang.text("Indexing lines and symbols…", "正在建立行号与符号索引…")
            }
            Self::SavingAssembly => lang.text("Writing assembly file…", "正在写入汇编文件…"),
            Self::Backend(stage) => match stage {
                Stage::InspectingPe => lang.text("Reading PE information…", "正在读取 PE 信息…"),
                Stage::CheckingCache => lang.text("Checking export cache…", "正在检查导出缓存…"),
                Stage::RestoringCache => lang.text("Loading cached export…", "正在加载导出缓存…"),
                Stage::Inferring => {
                    lang.text("Running DDisasm inference…", "正在运行 DDisasm 推理…")
                }
                Stage::WritingAssembly => lang.text("Generating assembly…", "正在生成汇编文件…"),
                Stage::WritingDebugListing => {
                    lang.text("Preparing debug listing…", "正在准备调试清单…")
                }
                Stage::Scanning => lang.text("Scanning fixups…", "正在扫描修复项…"),
                Stage::CreatingProject => lang.text("Creating project…", "正在生成工程…"),
                Stage::GeneratingLayout => lang.text("Generating PE layout…", "正在生成 PE 布局…"),
                Stage::Building => lang.text("Assembling and linking…", "正在汇编与链接…"),
                Stage::Verifying => lang.text("Verifying results…", "正在验证结果…"),
            },
        }
    }
}

pub(super) fn dialog(ctx: &egui::Context, lang: Language, kind: JobKind, progress: Progress) {
    let title = match kind {
        JobKind::OpenAssembly => lang.text("Open assembly", "打开汇编"),
        JobKind::OpenProject => lang.text("Open MASM project", "打开 MASM 工程"),
        JobKind::SaveAssembly => lang.text("Save assembly", "保存汇编"),
        JobKind::Backend(operation) => operation.title(lang),
    };
    egui::Modal::new(egui::Id::new("job-progress"))
        .backdrop_color(Color32::from_black_alpha(64))
        .frame(
            egui::Frame::popup(&ctx.style())
                .inner_margin(egui::Margin::symmetric(23, 19))
                .stroke(Stroke::new(1.0_f32, BORDER)),
        )
        .show(ctx, |ui| {
            ui.set_width(350.0);
            ui.heading(title);
            ui.add_space(7.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(progress.label(lang)).color(MUTED));
                if let Progress::ReadingAssembly(Some(percent)) = progress {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.monospace(format!("{percent}%"));
                    });
                }
            });
            ui.add_space(6.0);
            progress_track(
                ui,
                match progress {
                    Progress::ReadingAssembly(Some(percent)) => Some(f32::from(percent) / 100.0),
                    _ => None,
                },
            );
        });
}

pub(super) fn progress_track(ui: &mut egui::Ui, fraction: Option<f32>) {
    let (track, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    response.widget_info(|| {
        let mut info = egui::WidgetInfo::new(egui::WidgetType::ProgressIndicator);
        info.value = fraction.map(|value| f64::from(value) * 100.0);
        info
    });
    let painter = ui.painter_at(track);
    painter.rect_filled(track, 4.0, Color32::from_rgb(222, 231, 228));
    let (left, width) = if let Some(progress) = fraction {
        (0.0, track.width() * progress)
    } else {
        ui.ctx().request_repaint_after(Duration::from_millis(33));
        let time = ui.input(|input| input.time);
        let phase = (time / 1.75).fract() as f32;
        let width = track.width() * 0.30;
        ((track.width() + width) * phase - width, width)
    };
    if width > 0.0 {
        let fill = Rect::from_min_size(track.min + Vec2::new(left, 0.0), Vec2::new(width, 8.0));
        painter.rect_filled(fill, 4.0, ACCENT);
    }
}
