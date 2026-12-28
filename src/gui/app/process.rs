// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
};

use eframe::egui;
use tempfile::TempDir;

use recastasm::{
    progress::{self, Stage},
    shared::{BackendDefaults, PeInfo},
};

use super::{
    Document, EditorPage,
    backend::Operation,
    outline::{FilteredOutline, Outline, parse_outline},
    progress::{JobKind, Progress},
    project_files::{ProjectFiles, artifact_path, read_rebuild_artifacts},
};

pub(super) struct LoadedDocument {
    pub(super) document: Document,
    pub(super) outline: Outline,
    pub(super) filtered_outline: FilteredOutline,
    pub(super) editor_page: Option<EditorPage>,
}

pub(super) enum JobResult {
    OpenDocument(Box<LoadedDocument>),
    Backend(Box<BackendResult>),
    Inspection { info: PeInfo, log: String },
    Saved { renamed_to: Option<PathBuf> },
}

#[derive(Clone)]
pub(super) struct AssemblyArtifact {
    pub(super) path: PathBuf,
    pub(super) project: Option<Arc<ProjectFiles>>,
    pub(super) original: Option<PathBuf>,
    pub(super) temporary_files: Option<Arc<TempDir>>,
}

pub(super) enum OpenSource {
    Assembly(AssemblyArtifact),
    Project(PathBuf),
}

impl OpenSource {
    pub(super) fn load(
        self,
        filter: String,
        reporter: &JobReporter,
    ) -> Result<LoadedDocument, String> {
        let source = match self {
            Self::Assembly(source) => source,
            Self::Project(directory) => {
                reporter.set(Progress::FindingSources);
                let directory = std::path::absolute(directory).map_err(|err| err.to_string())?;
                let mut root = directory.clone();
                let mut entry = None;
                let mut original = None;
                if let Some(report_dir) = std::iter::once(directory.as_path())
                    .chain(directory.parent())
                    .find(|dir| dir.join("rebuild.json").is_file())
                    && let Ok(report) = read_rebuild_artifacts(report_dir)
                    && let Some(project) = report.project
                    && let Ok(project) = artifact_path(report_dir, &project)
                    && (report_dir == directory || project == directory)
                {
                    entry = Some(artifact_path(report_dir, &report.assembly)?);
                    root = project;
                    if let Ok(files) = fs::read_dir(report_dir.join("input")) {
                        original =
                            files
                                .filter_map(Result::ok)
                                .map(|file| file.path())
                                .find(|path| {
                                    super::project_files::is_extension(path, "exe")
                                        && path.is_file()
                                });
                    }
                }
                let project = Arc::new(ProjectFiles::discover(root, entry.as_deref())?);
                AssemblyArtifact {
                    path: project.paths[0].clone(),
                    project: Some(project),
                    original,
                    temporary_files: None,
                }
            }
        };
        open_artifact(source, filter, reporter)
    }
}

pub(super) struct BackendResult {
    pub(super) operation: Operation,
    pub(super) directory: Option<PathBuf>,
    pub(super) log: String,
    pub(super) artifact: Option<AssemblyArtifact>,
    pub(super) loaded: Option<LoadedDocument>,
    pub(super) info: Option<PeInfo>,
}

pub(super) enum AssemblySource {
    Report,
    Listing(PathBuf),
    Project(PathBuf),
    None,
}

pub(super) struct BackendTask {
    pub(super) operation: Operation,
    pub(super) args: Vec<OsString>,
    pub(super) directory: Option<PathBuf>,
    pub(super) source: AssemblySource,
    pub(super) original: Option<PathBuf>,
    pub(super) temporary_files: Option<Arc<TempDir>>,
    pub(super) auto_open: bool,
    pub(super) filter: String,
}

pub(super) struct JobCompletion {
    pub(super) result: Result<JobResult, String>,
    pub(super) saved_source: bool,
}

pub(super) struct PendingJob {
    pub(super) receiver: mpsc::Receiver<JobCompletion>,
    pub(super) kind: JobKind,
    reporter: JobReporter,
    last_progress: Progress,
}

#[derive(Clone)]
pub(super) struct JobReporter(Arc<Mutex<JobState>>);

struct JobState {
    progress: Progress,
    saved_source: bool,
}

impl JobReporter {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(JobState {
            progress: Progress::Preparing,
            saved_source: false,
        })))
    }

    pub(super) fn set(&self, progress: Progress) {
        self.0.lock().expect("job progress lock poisoned").progress = progress;
    }

    pub(super) fn save_source(&self, path: &Path, text: &str) -> Result<(), String> {
        self.set(Progress::SavingAssembly);
        fs::write(path, text).map_err(|error| format!("write {}: {error}", path.display()))?;
        self.0
            .lock()
            .expect("job progress lock poisoned")
            .saved_source = true;
        Ok(())
    }
}

impl PendingJob {
    pub(super) fn spawn(
        ctx: &egui::Context,
        kind: JobKind,
        work: impl FnOnce(&JobReporter) -> Result<JobResult, String> + Send + 'static,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let reporter = JobReporter::new();
        let worker_reporter = reporter.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = work(&worker_reporter);
            let saved_source = worker_reporter
                .0
                .lock()
                .expect("job progress lock poisoned")
                .saved_source;
            let _ = sender.send(JobCompletion {
                result,
                saved_source,
            });
            ctx.request_repaint();
        });
        Self {
            receiver,
            kind,
            reporter,
            last_progress: Progress::Preparing,
        }
    }

    pub(super) fn progress(&mut self) -> Progress {
        if let Ok(progress) = self.reporter.0.try_lock() {
            self.last_progress = progress.progress;
        }
        self.last_progress
    }
}

pub(super) fn resolve_cli_executable() -> Result<PathBuf, String> {
    let gui =
        std::env::current_exe().map_err(|error| format!("resolve GUI executable: {error}"))?;
    let directory = gui
        .parent()
        .ok_or("GUI executable has no parent directory")?;
    let cli = directory.join(format!("recastasm{}", std::env::consts::EXE_SUFFIX));
    if cli.is_file() {
        Ok(cli)
    } else {
        Err(format!(
            "RecastASM CLI not found: {}. Keep recastasm.exe next to recastasm-gui.exe.",
            cli.display()
        ))
    }
}

fn run_cli(
    executable: &Path,
    args: &[OsString],
    reporter: Option<&JobReporter>,
) -> io::Result<Output> {
    let mut command = Command::new(executable);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command.args(args);
    let Some(reporter) = reporter else {
        return command.output();
    };
    let mut child = command
        .env(progress::ENV, progress::VERSION)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().expect("stderr was piped");
    thread::scope(|threads| {
        // Drain both pipes concurrently. Only the versioned progress records leave the log.
        let stderr = threads.spawn(move || read_stderr(BufReader::new(stderr), reporter));
        let output = child.wait_with_output();
        let stderr = stderr
            .join()
            .map_err(|_| io::Error::other("progress reader stopped unexpectedly"))??;
        Ok(Output { stderr, ..output? })
    })
}

fn read_stderr(mut reader: impl BufRead, reporter: &JobReporter) -> io::Result<Vec<u8>> {
    let mut log = Vec::new();
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? != 0 {
        if let Some(stage) = progress::parse(&line) {
            reporter.set(Progress::Backend(stage));
        } else {
            log.extend_from_slice(&line);
        }
        line.clear();
    }
    Ok(log)
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn command_line(executable: &Path, args: &[OsString]) -> String {
    let mut text = String::from("&");
    for value in std::iter::once(executable.as_os_str()).chain(args.iter().map(OsString::as_os_str))
    {
        text.push_str(" '");
        text.push_str(&value.to_string_lossy().replace('\'', "''"));
        text.push('\'');
    }
    text
}

fn run_logged(
    executable: &Path,
    args: &[OsString],
    reporter: Option<&JobReporter>,
) -> Result<(String, String), String> {
    let command = command_line(executable, args);
    let result = run_cli(executable, args, reporter)
        .map_err(|error| format!("{command}\n\nStart RecastASM CLI: {error}"))?;
    let output = output_text(&result);
    if result.status.success() {
        Ok((command, output))
    } else {
        Err(format!("{command}\n\n{}\n{output}", result.status))
    }
}

fn inspect(
    executable: &Path,
    args: &[OsString],
    reporter: &JobReporter,
) -> Result<(PeInfo, String), String> {
    reporter.set(Progress::Backend(Stage::InspectingPe));
    let (command, output) = run_logged(executable, args, Some(reporter))?;
    let info = serde_json::from_str(&output)
        .map_err(|error| format!("{command}\n\nInvalid PE information: {error}\n{output}"))?;
    Ok((info, format!("{command}\n\n{output}")))
}

pub(super) fn query_defaults(input: Option<&Path>) -> Result<BackendDefaults, String> {
    let cli = resolve_cli_executable()?;
    let mut args = vec!["parameter-defaults".into()];
    args.extend(input.map(|path| path.as_os_str().to_owned()));
    let (command, output) = run_logged(&cli, &args, None)?;
    serde_json::from_str(&output)
        .map_err(|error| format!("{command}\n\nInvalid backend defaults: {error}\n{output}"))
}

pub(super) fn run_backend(
    cli: PathBuf,
    task: BackendTask,
    reporter: &JobReporter,
) -> Result<JobResult, String> {
    if task.operation == Operation::Inspect {
        let (info, log) = inspect(&cli, &task.args, reporter)?;
        return Ok(JobResult::Inspection { info, log });
    }
    let (command, output) = run_logged(&cli, &task.args, Some(reporter))?;
    let info = task.original.as_ref().and_then(|original| {
        inspect(
            &cli,
            &["inspect-pe".into(), original.as_os_str().to_owned()],
            reporter,
        )
        .ok()
        .map(|(info, _)| info)
    });
    let mut result = BackendResult {
        operation: task.operation,
        directory: task.directory.clone(),
        log: format!("{command}\n\n{output}"),
        artifact: None,
        loaded: None,
        info,
    };
    let artifact = task.artifact();
    match artifact {
        Ok(artifact) => {
            if let Some(artifact) = artifact {
                if task.auto_open {
                    match open_artifact(artifact.clone(), task.filter, reporter) {
                        Ok(document) => result.loaded = Some(document),
                        Err(error) => result.log.push_str(&format!("\n{error}\n")),
                    }
                }
                result.artifact = Some(artifact);
            }
        }
        Err(error) => result.log.push_str(&format!("\n{error}\n")),
    }
    Ok(JobResult::Backend(Box::new(result)))
}

impl BackendTask {
    fn artifact(&self) -> Result<Option<AssemblyArtifact>, String> {
        let Some(directory) = &self.directory else {
            return Ok(None);
        };
        let (path, project) = match &self.source {
            AssemblySource::None => return Ok(None),
            AssemblySource::Listing(path) => (path.clone(), None),
            AssemblySource::Project(path) => (path.clone(), Some(directory.clone())),
            AssemblySource::Report => {
                let artifacts = read_rebuild_artifacts(directory)?;
                (
                    artifact_path(directory, &artifacts.assembly)?,
                    artifacts
                        .project
                        .as_deref()
                        .map(|path| artifact_path(directory, path))
                        .transpose()?,
                )
            }
        };
        let project = project
            .map(|root| ProjectFiles::discover(root, Some(&path)).map(Arc::new))
            .transpose()?;
        Ok(Some(AssemblyArtifact {
            path,
            project,
            original: self.original.clone(),
            temporary_files: self.temporary_files.clone(),
        }))
    }
}

fn open_artifact(
    source: AssemblyArtifact,
    filter: String,
    reporter: &JobReporter,
) -> Result<LoadedDocument, String> {
    let AssemblyArtifact {
        path,
        original,
        temporary_files,
        project,
    } = source;
    reporter.set(Progress::ReadingAssembly(None));
    let bytes = read_assembly(&path, reporter)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    reporter.set(Progress::IndexingAssembly);
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
    let mut document = Document::from_text(path, text, original, temporary_files);
    document.project = project;
    let outline = parse_outline(&document.text);
    let filtered_outline = FilteredOutline::new(&outline, filter);
    let editor_page = EditorPage::load(&document, 0);
    Ok(LoadedDocument {
        document,
        outline,
        filtered_outline,
        editor_page,
    })
}

fn read_assembly(path: &Path, reporter: &JobReporter) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let total = file.metadata().ok().map_or(0, |metadata| metadata.len());
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 128 * 1024];
    let mut last = read_percent(0, total);
    reporter.set(Progress::ReadingAssembly(last));
    loop {
        let count = match file.read(&mut buffer) {
            Ok(0) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        bytes.extend_from_slice(&buffer[..count]);
        let progress = read_percent(bytes.len() as u64, total);
        if progress != last {
            reporter.set(Progress::ReadingAssembly(progress));
            last = progress;
        }
    }
    Ok(bytes)
}

fn read_percent(read: u64, total: u64) -> Option<u8> {
    (total != 0 && read <= total).then(|| (u128::from(read) * 100 / u128::from(total)) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_records_are_delivered_without_polluting_stderr() {
        let reporter = JobReporter::new();
        let stderr = b"warning: example\r\nrecastasm-progress-v1 \"inferring\"\r\n\
                       recastasm-progress-v1 \"future_stage\"\nlast line";
        let log = read_stderr(&stderr[..], &reporter).unwrap();
        assert_eq!(
            log,
            b"warning: example\r\nrecastasm-progress-v1 \"future_stage\"\nlast line"
        );
        assert_eq!(
            reporter.0.lock().unwrap().progress,
            Progress::Backend(Stage::Inferring)
        );
    }

    #[test]
    fn percentages_only_exist_for_a_known_consistent_total() {
        assert_eq!(read_percent(0, 0), None);
        assert_eq!(read_percent(0, 20), Some(0));
        assert_eq!(read_percent(10, 20), Some(50));
        assert_eq!(read_percent(u64::MAX, u64::MAX), Some(100));
        assert_eq!(read_percent(21, 20), None);
    }

    #[test]
    fn reopening_a_rebuild_directory_uses_the_report_entry_and_editable_sources() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let main = root.join("project/src/z_entry.asm");
        let helper = root.join("project/src/a_helper.asm");
        fs::create_dir_all(main.parent().unwrap()).unwrap();
        fs::write(&main, "first PROC\nfirst ENDP\nEND\n").unwrap();
        fs::write(&helper, "; helper\n").unwrap();
        fs::write(
            root.join("rebuild.json"),
            r#"{"Project":"project","Assembly":"project/src/z_entry.asm"}"#,
        )
        .unwrap();
        for path in [root.to_owned(), root.join("project")] {
            let loaded = OpenSource::Project(path)
                .load(String::new(), &JobReporter::new())
                .unwrap();
            assert_eq!(loaded.document.path.as_deref(), Some(main.as_path()));
            assert_eq!(
                loaded.document.project.unwrap().paths,
                [main.clone(), helper.clone()]
            );
        }
    }

    #[test]
    fn worker_reports_progress_before_completion_and_remembers_saved_source_on_error() {
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("edited.asm");
        let write_path = path.clone();
        let (started, observed) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let mut job = PendingJob::spawn(
            &egui::Context::default(),
            JobKind::Backend(Operation::Project),
            move |reporter| {
                reporter.save_source(&write_path, "END\n")?;
                reporter.set(Progress::Backend(Stage::CreatingProject));
                started.send(()).unwrap();
                paused.recv().unwrap();
                Err("project failed".into())
            },
        );
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            job.receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert_eq!(job.progress(), Progress::Backend(Stage::CreatingProject));
        resume.send(()).unwrap();
        let completion = job.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(completion.saved_source);
        assert_eq!(completion.result.err().as_deref(), Some("project failed"));
        assert_eq!(fs::read_to_string(path).unwrap(), "END\n");
    }
}
