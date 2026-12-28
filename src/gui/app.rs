// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{self, TryRecvError},
    },
    thread,
    time::Duration,
};

use eframe::egui::{self, Align, Color32, FontFamily, Frame, Layout, Stroke, Vec2};
use tempfile::TempDir;

use recastasm::shared::PeInfo;

mod backend;
mod editor;
mod outline;
mod process;
mod progress;
mod project_files;
mod syntax;
mod views;

use backend::{BackendForm, Operation};
use outline::{FilteredOutline, Outline, parse_outline};
use process::{
    AssemblyArtifact, AssemblySource, BackendTask, JobResult, LoadedDocument, OpenSource,
    PendingJob, resolve_cli_executable, run_backend,
};
use progress::JobKind;
use project_files::ProjectFiles;
use syntax::SyntaxCache;

const MENU_BG: Color32 = Color32::from_rgb(242, 243, 244);
const TOOLBAR_BG: Color32 = Color32::from_rgb(248, 249, 249);
const SIDEBAR_BG: Color32 = Color32::from_rgb(250, 250, 249);
const CODE_BG: Color32 = Color32::from_rgb(255, 253, 234);
const BORDER: Color32 = Color32::from_rgb(205, 209, 210);
const ACCENT: Color32 = Color32::from_rgb(38, 116, 92);
const MUTED: Color32 = Color32::from_rgb(104, 111, 111);
const VIRTUAL_EDITOR_THRESHOLD: usize = 1_000_000;
const VIRTUAL_EDITOR_PAGE_LINES: usize = 500;
const EDITOR_ID: &str = "assembly-editor";

const EXAMPLE: &str = r#"; RecastASM / MASM workbench
; 双语反汇编工作台示例
OPTION CASEMAP:NONE

.data
AppTitle        db "RecastASM", 0
BuildCounter    dq 0000000000000001h

.code
PUBLIC RecastAsmTestEntry
PUBLIC ReadBuildCounter

RecastAsmTestEntry PROC
    xor     eax, eax
    lea     rcx, AppTitle
    call    ReadBuildCounter
    ret
RecastAsmTestEntry ENDP

ReadBuildCounter PROC
    mov     rax, QWORD PTR [BuildCounter]
    inc     rax
    ret
ReadBuildCounter ENDP

END
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Language {
    Chinese,
    English,
}

impl Language {
    fn text(self, english: &'static str, chinese: &'static str) -> &'static str {
        match self {
            Self::Chinese => chinese,
            Self::English => english,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MainView {
    Code,
    PeInfo,
    Output,
    Workspace,
}

struct Document {
    title: String,
    path: Option<PathBuf>,
    original_exe: Option<PathBuf>,
    text: Arc<String>,
    large_line_starts: Option<Vec<usize>>,
    dirty: bool,
    temporary_files: Option<Arc<TempDir>>,
    project: Option<Arc<ProjectFiles>>,
}

struct EditorPage {
    start_line: usize,
    source_line_count: usize,
    text: String,
    dirty: bool,
}

impl Document {
    fn example() -> Self {
        let temporary_files = tempfile::Builder::new()
            .prefix("recastasm-example-")
            .tempdir()
            .ok()
            .map(Arc::new);
        let path = temporary_files
            .as_ref()
            .map(|dir| dir.path().join("Example.asm"));
        if let Some(path) = &path {
            let _ = fs::write(path, EXAMPLE);
        }
        Self {
            title: "Example.asm".into(),
            path,
            original_exe: None,
            text: Arc::new(EXAMPLE.into()),
            large_line_starts: None,
            dirty: false,
            temporary_files,
            project: None,
        }
    }

    fn from_text(
        path: PathBuf,
        text: String,
        original_exe: Option<PathBuf>,
        temporary_files: Option<Arc<TempDir>>,
    ) -> Self {
        let title = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "assembly.asm".into());
        let large_line_starts =
            (text.len() >= VIRTUAL_EDITOR_THRESHOLD).then(|| compute_line_starts(&text));
        Self {
            title,
            path: Some(path),
            original_exe,
            text: Arc::new(text),
            large_line_starts,
            dirty: false,
            temporary_files,
            project: None,
        }
    }

    fn line_count(&self) -> usize {
        self.large_line_starts
            .as_ref()
            .map_or_else(|| self.text.lines().count().max(1), Vec::len)
    }
}

impl EditorPage {
    fn load(document: &Document, start_line: usize) -> Option<Self> {
        let line_starts = document.large_line_starts.as_ref()?;
        if line_starts.is_empty() {
            return None;
        }
        let start_line = start_line.min(line_starts.len() - 1);
        let end_line = start_line
            .saturating_add(VIRTUAL_EDITOR_PAGE_LINES)
            .min(line_starts.len());
        let start_byte = line_starts[start_line];
        let end_byte = line_starts
            .get(end_line)
            .copied()
            .unwrap_or(document.text.len());
        Some(Self {
            start_line,
            source_line_count: end_line - start_line,
            text: document.text[start_byte..end_byte].to_owned(),
            dirty: false,
        })
    }
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::with_capacity(text.len() / 40 + 1);
    starts.push(0);
    starts.extend(text.bytes().enumerate().filter_map(|(index, byte)| {
        (byte == b'\n' && index + 1 < text.len()).then_some(index + 1)
    }));
    starts
}

struct App {
    language: Language,
    document: Document,
    editor_page: Option<EditorPage>,
    syntax: SyntaxCache,
    outline: Outline,
    filtered_outline: Option<FilteredOutline>,
    outline_update: Option<std::sync::mpsc::Receiver<(u64, Outline)>>,
    outline_revision: u64,
    outline_refresh_after: Option<std::time::Instant>,
    pe_info: Option<PeInfo>,
    outline_filter: String,
    show_sidebar: bool,
    view: MainView,
    output: String,
    status: String,
    pending: Option<PendingJob>,
    pending_line_jump: Option<usize>,
    backend_form: Option<BackendForm>,
    last_tool: Operation,
    opened_pe: Option<PathBuf>,
    pending_open: Option<OpenSource>,
    output_artifact: Option<AssemblyArtifact>,
    output_directory: Option<PathBuf>,
    editor_generation: u64,
    show_about: bool,
    initial_redraw_pending: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        let document = Document::example();
        let outline = parse_outline(&document.text);
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = SIDEBAR_BG;
        visuals.window_fill = Color32::from_rgb(248, 249, 249);
        visuals.extreme_bg_color = Color32::from_rgb(255, 255, 255);
        visuals.text_edit_bg_color = Some(CODE_BG);
        visuals.selection.bg_fill = Color32::from_rgb(191, 221, 209);
        visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
        visuals.widgets.active.bg_fill = Color32::from_rgb(219, 233, 226);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(230, 237, 233);
        visuals.widgets.active.weak_bg_fill = Color32::from_rgb(219, 233, 226);
        visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(231, 238, 233);
        cc.egui_ctx.set_visuals(visuals);
        cc.egui_ctx.style_mut(|style| {
            style.spacing.item_spacing = Vec2::new(5.0, 5.0);
            style.spacing.button_padding = Vec2::new(8.0, 4.0);
            style.visuals.window_corner_radius = egui::CornerRadius::same(3);
            style.visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(3);
        });

        Self {
            language: Language::Chinese,
            document,
            editor_page: None,
            syntax: SyntaxCache::default(),
            outline,
            filtered_outline: None,
            outline_update: None,
            outline_revision: 0,
            outline_refresh_after: None,
            pe_info: None,
            outline_filter: String::new(),
            show_sidebar: true,
            view: MainView::Code,
            output: "RecastASM GUI ready.\nDrop a PE executable or MASM file to open it.\n".into(),
            status: "就绪".into(),
            pending: None,
            pending_line_jump: None,
            backend_form: None,
            last_tool: Operation::Inspect,
            opened_pe: None,
            pending_open: None,
            output_artifact: None,
            output_directory: None,
            editor_generation: 0,
            show_about: false,
            initial_redraw_pending: true,
        }
    }

    fn open_dialog(&mut self, ctx: &egui::Context, parent: &eframe::Frame) {
        if let Some(path) = rfd::FileDialog::new()
            .set_parent(parent)
            .add_filter(
                "Assembly and Windows executables",
                &["asm", "inc", "exe", "dll"],
            )
            .pick_file()
        {
            self.open_path(ctx, path);
        }
    }

    fn open_path(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.pending.is_some() {
            return;
        }
        if path.is_dir() {
            self.request_source(ctx, OpenSource::Project(path));
            return;
        }
        match path.extension().and_then(|value| value.to_str()) {
            Some(extension) if extension.eq_ignore_ascii_case("exe") => {
                self.configure_backend(Operation::Export, Some(path));
            }
            Some(extension) if extension.eq_ignore_ascii_case("dll") => {
                self.configure_backend(Operation::Inspect, Some(path));
            }
            _ => self.request_open(
                ctx,
                AssemblyArtifact {
                    path,
                    project: None,
                    original: None,
                    temporary_files: None,
                },
            ),
        }
    }

    fn request_open(&mut self, ctx: &egui::Context, source: AssemblyArtifact) {
        if self.document.path.as_ref() == Some(&source.path) {
            self.view = MainView::Code;
        } else {
            self.request_source(ctx, OpenSource::Assembly(source));
        }
    }

    fn open_project_dialog(&mut self, ctx: &egui::Context, parent: &eframe::Frame) {
        let mut dialog = rfd::FileDialog::new().set_parent(parent);
        if let Some(path) = self.document.project.as_ref().map(|p| p.root.as_path()) {
            dialog = dialog.set_directory(path);
        }
        if let Some(path) = dialog.pick_folder() {
            self.request_source(ctx, OpenSource::Project(path));
        }
    }

    fn request_source(&mut self, ctx: &egui::Context, source: OpenSource) {
        if self.pending.is_some() {
            return;
        }
        if self.document.dirty {
            self.pending_open = Some(source);
        } else {
            self.start_open_document(ctx, source);
        }
    }

    fn start_open_document(&mut self, ctx: &egui::Context, source: OpenSource) {
        let kind = match &source {
            OpenSource::Assembly(_) => JobKind::OpenAssembly,
            OpenSource::Project(_) => JobKind::OpenProject,
        };
        let filter = self.outline_filter.to_lowercase();
        self.pending = Some(PendingJob::spawn(ctx, kind, move |reporter| {
            source
                .load(filter, reporter)
                .map(|loaded| JobResult::OpenDocument(Box::new(loaded)))
        }));
        self.status = match kind {
            JobKind::OpenProject => self.language.text("Opening project…", "正在打开工程…"),
            _ => self.language.text("Opening assembly…", "正在打开汇编…"),
        }
        .into();
    }

    fn configure_backend(&mut self, operation: Operation, opened_pe: Option<PathBuf>) {
        if self.pending.is_some() {
            return;
        }
        if let Some(path) = opened_pe {
            self.opened_pe = Some(path.clone());
            let form = self.backend_form.get_or_insert_with(|| {
                BackendForm::new(operation, self.document.path.clone(), Some(path.clone()))
            });
            form.select(operation);
            form.update_seed(self.document.path.clone(), Some(path.clone()));
            form.override_input(path);
        } else if let Some(form) = self.backend_form.as_mut() {
            form.select(operation);
        } else {
            self.backend_form = Some(BackendForm::new(
                operation,
                self.document.path.clone(),
                self.document
                    .original_exe
                    .clone()
                    .or_else(|| self.opened_pe.clone()),
            ));
        }
        if Operation::TOOLS.contains(&operation) {
            self.last_tool = operation;
        }
        self.view = MainView::Workspace;
    }

    fn start_backend(&mut self, form: &BackendForm, args: Vec<OsString>, ctx: &egui::Context) {
        let operation = form.operation;
        let input = form.input();
        let output = form.output();
        let language = self.language;
        let debug_listing = form.debug_listing();
        let uses_rebuild = form.uses_rebuild();
        let original = if uses_rebuild || operation == Operation::Export {
            Some(input.clone())
        } else {
            form.project_original()
        };
        let filter = self.outline_filter.to_lowercase();
        self.commit_editor_page();
        let save = if self.document.dirty {
            form.assembly_input()
                .zip(self.document.path.clone())
                .map(|(input, path)| (input, path, Arc::clone(&self.document.text)))
        } else {
            None
        };
        let clean = !self.document.dirty;
        self.pending = Some(PendingJob::spawn(
            ctx,
            JobKind::Backend(operation),
            move |reporter| {
                let cli = resolve_cli_executable()?;
                let mut auto_open = clean;
                if let Some((input, path, text)) = save
                    && same_path(&input, &path)
                {
                    reporter.save_source(&path, &text)?;
                    auto_open = true;
                }
                let mut args = args;
                let (directory, temporary_files) = match (output, operation) {
                    (None, Operation::Export) => {
                        let dir = tempfile::Builder::new()
                            .prefix("recastasm-export-")
                            .tempdir()
                            .map_err(|error| {
                                format!(
                                    "{}: {error}",
                                    language.text(
                                        "Cannot create a temporary directory",
                                        "无法创建临时目录"
                                    )
                                )
                            })?;
                        let path = dir.path().to_owned();
                        args.extend(["--out".into(), path.as_os_str().to_owned()]);
                        (Some(path), Some(Arc::new(dir)))
                    }
                    (directory, _) => (directory, None),
                };
                let source = match (&directory, operation) {
                    _ if uses_rebuild => AssemblySource::Report,
                    (Some(dir), Operation::Export) => {
                        AssemblySource::Listing(exported_assembly(&input, dir, debug_listing)?)
                    }
                    (Some(dir), Operation::Project) => AssemblySource::Project(
                        dir.join("src")
                            .join(input.file_name().ok_or("Missing assembly filename")?),
                    ),
                    (Some(dir), Operation::LayoutX86 | Operation::LayoutX64) => {
                        AssemblySource::Project(dir.join("code.asm"))
                    }
                    _ => AssemblySource::None,
                };
                run_backend(
                    cli,
                    BackendTask {
                        args,
                        operation,
                        directory,
                        source,
                        original,
                        temporary_files,
                        auto_open,
                        filter,
                    },
                    reporter,
                )
            },
        ));
        self.status = format!(
            "{}: {}",
            self.language.text("Running", "正在运行"),
            operation.command(),
        );
    }

    fn draw_backend(&mut self, ui: &mut egui::Ui, frame: &eframe::Frame) {
        let Some(mut form) = self.backend_form.take() else {
            return;
        };
        if let Some(args) = form.show_workspace(ui, frame, self.language, self.pending.is_some()) {
            self.start_backend(&form, args, ui.ctx());
        }
        self.backend_form = Some(form);
    }

    fn poll_job(&mut self, ctx: &egui::Context) {
        let received = self.pending.as_ref().map(|job| job.receiver.try_recv());
        match received {
            Some(Ok(completion)) => {
                self.pending.take().expect("pending job was just checked");
                if completion.saved_source {
                    self.document.dirty = false;
                }
                match completion.result {
                    Ok(JobResult::OpenDocument(loaded)) => {
                        if self.document.original_exe != loaded.document.original_exe {
                            self.pe_info = None;
                        }
                        self.install_document(*loaded);
                        self.status = self
                            .language
                            .text("Assembly opened", "已打开汇编文件")
                            .into();
                    }
                    Ok(JobResult::Backend(result)) => {
                        let process::BackendResult {
                            operation,
                            mut directory,
                            log,
                            artifact,
                            loaded,
                            info,
                        } = *result;
                        if operation == Operation::Scan {
                            directory =
                                directory.and_then(|path| path.parent().map(Path::to_path_buf));
                        }
                        self.replace_output(log, artifact, directory);
                        if Operation::MAIN.contains(&operation) {
                            self.pe_info = info;
                        }
                        self.status = format!(
                            "{}: {}",
                            self.language.text("Completed", "已完成"),
                            operation.title(self.language)
                        );
                        if let Some(loaded) = loaded {
                            self.install_document(loaded);
                        } else {
                            self.view = MainView::Output;
                        }
                    }
                    Ok(JobResult::Inspection { info, log }) => {
                        self.pe_info = Some(info);
                        self.replace_output(log, None, None);
                        self.status = self
                            .language
                            .text("PE inspection complete", "PE 检查完成")
                            .into();
                        self.view = MainView::PeInfo;
                    }
                    Ok(JobResult::Saved { renamed_to }) => {
                        if let Some(path) = renamed_to {
                            self.document.title = path
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "assembly.asm".into());
                            self.document.path = Some(path);
                            self.document.original_exe = None;
                            self.document.project = None;
                            if let Some(files) = self.document.temporary_files.take() {
                                thread::spawn(move || drop(files));
                            }
                            self.status = self
                                .language
                                .text("Saved as assembly", "汇编文件已另存")
                                .into();
                            self.update_form_seed();
                        } else {
                            self.status = self.language.text("Saved", "已保存").into();
                        }
                    }
                    Err(error) => self.show_job_error(error),
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.pending = None;
                self.show_job_error(
                    self.language
                        .text("Background task stopped unexpectedly", "后台任务意外终止")
                        .into(),
                );
            }
            Some(Err(TryRecvError::Empty)) => ctx.request_repaint_after(Duration::from_millis(100)),
            None => {}
        }
    }

    fn install_document(&mut self, loaded: LoadedDocument) {
        let previous = (
            std::mem::replace(&mut self.document, loaded.document),
            std::mem::replace(&mut self.outline, loaded.outline),
        );
        // A replaced export can own a large temporary directory.
        thread::spawn(move || drop(previous));
        self.editor_page = loaded.editor_page;
        self.filtered_outline = Some(loaded.filtered_outline);
        self.update_form_seed();
        self.editor_generation = self.editor_generation.wrapping_add(1);
        self.outline_refresh_after = None;
        self.outline_update = None;
        self.pending_line_jump = None;
        self.view = MainView::Code;
    }

    fn show_job_error(&mut self, error: String) {
        self.replace_output(error, None, None);
        self.status = self
            .language
            .text("Task failed · see Output", "任务失败 · 详见输出")
            .into();
        self.view = MainView::Output;
    }

    fn replace_output(
        &mut self,
        log: String,
        artifact: Option<AssemblyArtifact>,
        directory: Option<PathBuf>,
    ) {
        let old = std::mem::replace(&mut self.output_artifact, artifact);
        if old
            .as_ref()
            .is_some_and(|artifact| artifact.temporary_files.is_some())
        {
            thread::spawn(move || drop(old));
        }
        self.output = log;
        self.output_directory = directory;
    }

    fn update_form_seed(&mut self) {
        if let Some(form) = &mut self.backend_form {
            form.update_seed(
                self.document.path.clone(),
                self.document
                    .original_exe
                    .clone()
                    .or_else(|| self.opened_pe.clone()),
            );
        }
    }

    fn commit_editor_page(&mut self) {
        let Some(mut page) = self.editor_page.take() else {
            return;
        };
        if !page.dirty {
            self.editor_page = Some(page);
            return;
        }
        let Some(line_starts) = self.document.large_line_starts.as_ref() else {
            self.editor_page = Some(page);
            return;
        };
        let Some(&start_byte) = line_starts.get(page.start_line) else {
            self.editor_page = Some(page);
            return;
        };
        let end_line = page
            .start_line
            .saturating_add(page.source_line_count)
            .min(line_starts.len());
        let end_byte = line_starts
            .get(end_line)
            .copied()
            .unwrap_or(self.document.text.len());
        let is_last_page = end_line == line_starts.len();
        if !is_last_page && !page.text.ends_with('\n') {
            page.text.push('\n');
        }
        Arc::make_mut(&mut self.document.text).replace_range(start_byte..end_byte, &page.text);
        self.document.large_line_starts = Some(compute_line_starts(&self.document.text));
        page.source_line_count = page.text.lines().count().max(1);
        page.dirty = false;
        self.document.dirty = true;
        self.editor_page = Some(page);
        self.mark_outline_dirty();
    }

    fn mark_outline_dirty(&mut self) {
        self.outline_revision = self.outline_revision.wrapping_add(1);
        self.outline_refresh_after = Some(std::time::Instant::now() + Duration::from_millis(350));
    }

    fn poll_outline(&mut self, ctx: &egui::Context) {
        let result = self
            .outline_update
            .as_ref()
            .map(|receiver| receiver.try_recv());
        match result {
            Some(Ok((revision, outline))) => {
                self.outline_update = None;
                if revision == self.outline_revision {
                    self.outline = outline;
                    self.filtered_outline = None;
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.outline_update = None;
                self.outline_refresh_after = Some(std::time::Instant::now());
            }
            Some(Err(TryRecvError::Empty)) | None => {}
        }

        if self.outline_update.is_none()
            && self
                .outline_refresh_after
                .is_some_and(|refresh_after| refresh_after <= std::time::Instant::now())
        {
            let source = self.document.text.clone();
            let revision = self.outline_revision;
            let (sender, receiver) = mpsc::channel();
            thread::spawn(move || {
                let _ = sender.send((revision, parse_outline(&source)));
            });
            self.outline_update = Some(receiver);
            self.outline_refresh_after = None;
        }

        if self.outline_update.is_some() || self.outline_refresh_after.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn save_document(&mut self, ctx: &egui::Context, parent: &eframe::Frame) {
        if let Some(path) = self.document.path.clone() {
            self.start_save(ctx, path, false);
        } else {
            self.save_as(ctx, parent);
        }
    }

    fn save_as(&mut self, ctx: &egui::Context, parent: &eframe::Frame) {
        let mut dialog = rfd::FileDialog::new()
            .set_parent(parent)
            .add_filter("MASM assembly", &["asm"])
            .set_file_name(&self.document.title);
        if let Some(parent) = self.document.path.as_deref().and_then(Path::parent) {
            dialog = dialog.set_directory(parent);
        }
        if let Some(path) = dialog.save_file() {
            self.start_save(ctx, path, true);
        }
    }

    fn start_save(&mut self, ctx: &egui::Context, path: PathBuf, rename: bool) {
        self.commit_editor_page();
        let text = Arc::clone(&self.document.text);
        self.pending = Some(PendingJob::spawn(
            ctx,
            JobKind::SaveAssembly,
            move |reporter| {
                reporter.save_source(&path, &text)?;
                Ok(JobResult::Saved {
                    renamed_to: rename.then_some(path),
                })
            },
        ));
        self.status = self
            .language
            .text("Saving assembly…", "正在保存汇编…")
            .into();
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        use egui::{Key, Modifiers};
        let code = self.view == MainView::Code;
        let (project, open, save_as, save) = ctx.input_mut(|input| {
            let project = input.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::O);
            let open = !project && input.consume_key(Modifiers::COMMAND, Key::O);
            let save_as = code && input.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::S);
            let save = code && !save_as && input.consume_key(Modifiers::COMMAND, Key::S);
            (project, open, save_as, save)
        });
        if project {
            self.open_project_dialog(ctx, frame);
        } else if open {
            self.open_dialog(ctx, frame);
        } else if save_as {
            self.save_as(ctx, frame);
        } else if save {
            self.save_document(ctx, frame);
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|input| input.raw.dropped_files.clone());
        if let Some(path) = dropped.into_iter().find_map(|file| file.path) {
            self.open_path(ctx, path);
        }
    }

    fn draw_toolbar(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let lang = self.language;
        let mut open_file = false;
        let mut open_project = false;
        let mut save = false;
        let mut save_as = false;
        let mut operation = None;
        let busy = self.pending.is_some();
        egui::TopBottomPanel::top("toolbar")
            .exact_height(45.0)
            .frame(
                Frame::new()
                    .fill(TOOLBAR_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(9.0);
                    if assembly_tree_toggle(ui, self.show_sidebar)
                        .on_hover_text(lang.text("Toggle assembly tree", "显示或隐藏程序集树"))
                        .clicked()
                    {
                        self.show_sidebar = !self.show_sidebar;
                    }
                    ui.separator();
                    if ui
                        .add_enabled(!busy, egui::Button::new(lang.text("Open", "打开")))
                        .on_hover_text(lang.text(
                            "Open assembly or PE (Ctrl+O)",
                            "打开汇编或 PE 文件（Ctrl+O）",
                        ))
                        .clicked()
                    {
                        open_file = true;
                    }
                    if ui
                        .add_enabled(
                            (self.document.dirty
                                || self.editor_page.as_ref().is_some_and(|page| page.dirty))
                                && !busy,
                            egui::Button::new(lang.text("Save", "保存")),
                        )
                        .on_hover_text(lang.text("Save assembly (Ctrl+S)", "保存汇编（Ctrl+S）"))
                        .clicked()
                    {
                        save = true;
                    }
                    ui.add_enabled_ui(!busy, |ui| {
                        ui.menu_button("...", |ui| {
                            if ui
                                .button(lang.text("Open MASM project…", "打开 MASM 工程…"))
                                .on_hover_text("Ctrl+Shift+O")
                                .clicked()
                            {
                                open_project = true;
                                ui.close();
                            }
                            if ui
                                .button(lang.text("Save assembly as…", "另存汇编…"))
                                .on_hover_text("Ctrl+Shift+S")
                                .clicked()
                            {
                                save_as = true;
                                ui.close();
                            }
                        })
                        .response
                        .on_hover_text(lang.text("File actions", "文件操作"));
                    });
                    ui.separator();
                    for item in Operation::MAIN {
                        let active = self.view == MainView::Workspace
                            && self
                                .backend_form
                                .as_ref()
                                .is_some_and(|form| form.operation == item);
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(item.title(lang)).selected(active),
                            )
                            .clicked()
                        {
                            operation = Some(item);
                        }
                    }
                    ui.separator();
                    let tools_active = self.view == MainView::Workspace
                        && self
                            .backend_form
                            .as_ref()
                            .is_some_and(|form| Operation::TOOLS.contains(&form.operation));
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(lang.text("Tools", "工具")).selected(tools_active),
                        )
                        .clicked()
                    {
                        operation = Some(self.last_tool);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(9.0);
                        if ui
                            .add_sized(Vec2::new(27.0, 27.0), egui::Button::new("?").frame(false))
                            .on_hover_text(lang.text("About RecastASM", "关于 RecastASM"))
                            .clicked()
                        {
                            self.show_about = true;
                        }
                        ui.separator();
                        let chinese = ui
                            .add_sized(
                                Vec2::new(38.0, 27.0),
                                egui::Button::new("中").selected(lang == Language::Chinese),
                            )
                            .on_hover_text("简体中文");
                        let english = ui
                            .add_sized(
                                Vec2::new(42.0, 27.0),
                                egui::Button::new("EN").selected(lang == Language::English),
                            )
                            .on_hover_text("English");
                        if chinese.clicked() {
                            self.language = Language::Chinese;
                        }
                        if english.clicked() {
                            self.language = Language::English;
                        }
                    });
                });
            });
        if open_file {
            self.open_dialog(ctx, frame);
        }
        if open_project {
            self.open_project_dialog(ctx, frame);
        }
        if save {
            self.save_document(ctx, frame);
        }
        if save_as {
            self.save_as(ctx, frame);
        }
        if let Some(operation) = operation {
            self.configure_backend(operation, None);
        }
    }
}

fn assembly_tree_toggle(ui: &mut egui::Ui, selected: bool) -> egui::Response {
    let response = ui.add_sized(
        Vec2::new(30.0, 27.0),
        egui::Button::new("").selected(selected),
    );
    let color = ui
        .style()
        .interact_selectable(&response, selected)
        .fg_stroke
        .color;
    let icon = egui::Rect::from_center_size(response.rect.center(), Vec2::new(15.0, 12.0));
    let stroke = Stroke::new(1.25_f32, color);
    ui.painter()
        .rect_stroke(icon, 2, stroke, egui::StrokeKind::Inside);
    ui.painter()
        .vline(icon.left() + 5.0, icon.y_range(), stroke);
    response
}

fn same_path(first: &Path, second: &Path) -> bool {
    first == second
        || fs::canonicalize(first)
            .ok()
            .zip(fs::canonicalize(second).ok())
            .is_some_and(|(first, second)| first == second)
}

fn exported_assembly(input: &Path, output: &Path, debug: bool) -> Result<PathBuf, String> {
    let mut file = input.file_stem().ok_or("Invalid EXE file name")?.to_owned();
    file.push(if debug { ".debug.asm" } else { ".asm" });
    Ok(output.join(file))
}

fn install_fonts(ctx: &egui::Context) {
    #[cfg(windows)]
    {
        let path = Path::new(r"C:\Windows\Fonts\simhei.ttf");
        if let Ok(bytes) = fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "recastasm-cjk".into(),
                egui::FontData::from_owned(bytes).into(),
            );
            for family in [FontFamily::Proportional, FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .push("recastasm-cjk".into());
            }
            ctx.set_fonts(fonts);
        }
    }
}

pub fn run() -> Result<(), String> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!(concat!(
        env!("OUT_DIR"),
        "/window-icon.png"
    )))
    .map_err(|error| format!("Could not decode the RecastASM icon: {error}"))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RecastASM")
            .with_icon(icon)
            .with_inner_size([1120.0, 680.0])
            .with_min_inner_size([960.0, 550.0]),
        ..Default::default()
    };
    eframe::run_native(
        "RecastASM",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
    .map_err(|error| error.to_string())
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if self.initial_redraw_pending {
            self.initial_redraw_pending = false;
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        self.poll_job(ctx);
        self.poll_outline(ctx);
        if self.pending.is_none() && self.pending_open.is_none() {
            self.handle_shortcuts(ctx, frame);
            self.handle_drops(ctx);
        }
        self.draw_toolbar(ctx, frame);
        self.draw_main_tabs(ctx);
        self.draw_status(ctx);
        if self.show_sidebar {
            self.draw_sidebar(ctx);
        }
        self.draw_document(ctx, frame);
        self.draw_about(ctx);
        self.draw_open_confirmation(ctx);
        if let Some(job) = &mut self.pending {
            progress::dialog(ctx, self.language, job.kind, job.progress());
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        Color32::from_rgb(247, 248, 248).to_normalized_gamma_f32()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_editor_pages_use_exact_line_boundaries() {
        let text = (0..1_001)
            .map(|line| format!("line {line}\r\n"))
            .collect::<String>();
        let document = Document {
            title: "large.asm".into(),
            path: None,
            original_exe: None,
            large_line_starts: Some(compute_line_starts(&text)),
            text: Arc::new(text),
            dirty: false,
            temporary_files: None,
            project: None,
        };

        let first = EditorPage::load(&document, 0).unwrap();
        let second = EditorPage::load(&document, 500).unwrap();
        let last = EditorPage::load(&document, 1_000).unwrap();

        assert_eq!(first.source_line_count, 500);
        assert!(first.text.starts_with("line 0\r\n"));
        assert!(first.text.ends_with("line 499\r\n"));
        assert_eq!(second.source_line_count, 500);
        assert!(second.text.starts_with("line 500\r\n"));
        assert!(second.text.ends_with("line 999\r\n"));
        assert_eq!(last.source_line_count, 1);
        assert_eq!(last.text, "line 1000\r\n");
    }

    #[test]
    fn large_line_index_keeps_crlf_and_utf8_byte_boundaries() {
        assert_eq!(compute_line_starts("first\r\n中\r\nlast"), [0, 7, 12]);
        assert_eq!(compute_line_starts("a\nb\n"), [0, 2]);
        assert_eq!(compute_line_starts(""), [0]);
    }

    #[test]
    fn language_switch_uses_distinct_chinese_and_english_labels() {
        assert_eq!(Language::Chinese.text("Open", "打开"), "打开");
        assert_eq!(Language::English.text("Open", "打开"), "Open");
    }

    #[test]
    fn export_opens_the_requested_listing() {
        let input = Path::new("some folder/Test.Sample.exe");
        let output = Path::new("output folder");
        assert_eq!(
            exported_assembly(input, output, true).unwrap(),
            output.join("Test.Sample.debug.asm")
        );
        assert_eq!(
            exported_assembly(input, output, false).unwrap(),
            output.join("Test.Sample.asm")
        );
    }
}
