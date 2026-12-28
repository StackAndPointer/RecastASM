// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use recastasm::progress::{Stage, report};

use crate::toolchain::Tools;

pub(crate) mod feedback;

pub fn hash(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest).map_err(error)?;
    Ok(format!("{:X}", digest.finalize()))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let mut data = serde_json::to_vec_pretty(value).map_err(error)?;
    data.push(b'\n');
    fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub struct Engine {
    ddisasm: PathBuf,
    printer: PathBuf,
    identity: Value,
    cache: PathBuf,
}

pub struct Options<'a> {
    pub input: &'a Path,
    pub input_hash: &'a str,
    pub output: &'a Path,
    pub hints: Option<&'a Path>,
    pub threads: u8,
    pub cache_only: bool,
    pub no_cache: bool,
    pub debug: bool,
    pub skip_function_analysis: bool,
    pub index_working_mib: Option<u32>,
    pub has_resources: bool,
}

pub struct Request {
    input: PathBuf,
    output: PathBuf,
    hints: Option<PathBuf>,
    threads: u8,
    cache_only: bool,
    no_cache: bool,
    debug: bool,
    skip_function_analysis: bool,
    index_working_mib: Option<u32>,
}

pub fn default_threads() -> u8 {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(8) as u8)
}

impl Request {
    pub fn parse(input: PathBuf, mut args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        use crate::{option_value, rebuild::bounded};
        let (mut output, mut hints, mut index_working_mib) = (None, None, None);
        let (mut cache_only, mut no_cache, mut debug, mut skip_function_analysis) =
            (false, false, false, false);
        let mut threads = default_threads();
        while let Some(flag) = args.next() {
            let flag = flag.to_string_lossy();
            let mut value = || option_value(&mut args, &flag);
            let mut number = |min, max| bounded(&value()?.to_string_lossy(), min, max, &flag);
            match flag.as_ref() {
                "-o" | "--out" => output = Some(value()?.into()),
                "--code-hints" => hints = Some(value()?.into()),
                "--threads" => threads = number(1, 64)? as u8,
                "--index-working-mib" => index_working_mib = Some(number(0, 1_048_576)? as u32),
                "--cache-only" => cache_only = true,
                "--no-cache" => no_cache = true,
                "--debug-listing" => debug = true,
                "--skip-function-analysis" => skip_function_analysis = true,
                _ => return Err(format!("unknown export option '{flag}'")),
            }
        }
        if cache_only && no_cache {
            return Err("Choose --cache-only or --no-cache, not both".into());
        }
        Ok(Self {
            input,
            output: output.ok_or("export requires --out")?,
            hints,
            threads,
            cache_only,
            no_cache,
            debug,
            skip_function_analysis,
            index_working_mib,
        })
    }

    pub fn run(self) -> Result<(), String> {
        report(Stage::InspectingPe);
        let input = crate::rebuild::input_exe(&self.input)?;
        let metadata = crate::scan::pe_metadata(&input)?;
        let output = crate::rebuild::empty_directory(&self.output)?;
        let hints = self
            .hints
            .map(std::path::absolute)
            .transpose()
            .map_err(error)?;
        let tools = Tools::discover(metadata.arch)?;
        let result = Engine::new(&tools)?.run(
            &tools,
            &Options {
                input: &input,
                input_hash: &hash(&input)?,
                output: &output,
                hints: hints.as_deref(),
                threads: self.threads,
                cache_only: self.cache_only,
                no_cache: self.no_cache,
                debug: self.debug,
                skip_function_analysis: self.skip_function_analysis,
                index_working_mib: self.index_working_mib,
                has_resources: metadata.resources,
            },
        )?;
        println!("{}", result.assembly.display());
        Ok(())
    }
}

pub struct Report {
    pub key: String,
    pub ir: PathBuf,
    pub cache_hit: bool,
    pub debug_hit: bool,
    pub hints_hash: Option<String>,
    pub assembly: PathBuf,
    pub debug_listing: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Saved {
    key: String,
    files: BTreeMap<String, u64>,
    structures_hash: String,
    analysis_seconds: f64,
    print_seconds: f64,
}

const STRUCTURES: &str = "msvc-structures.tsv";
const STRUCTURES_HEADER: &str = crate::scan::STRUCTURES_HEADER;

impl Engine {
    pub fn new(tools: &Tools) -> Result<Self, String> {
        report(Stage::CheckingCache);
        let executable = std::env::current_exe().map_err(error)?;
        let parent = executable.parent().ok_or("No executable directory")?;
        let mut directories = Vec::new();
        if let Some(override_dir) = std::env::var_os("RECASTASM_DDISASM_DIR") {
            directories.push(PathBuf::from(override_dir));
        }
        directories.push(parent.join("ddisasm"));
        if cfg!(debug_assertions) {
            directories.push(parent.with_file_name("release").join("ddisasm"));
            directories
                .push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/release/ddisasm"));
        }
        let directory = directories
            .iter()
            .find(|directory| {
                directory.join("ddisasm.exe").is_file()
                    && directory.join("gtirb-pprinter.exe").is_file()
            })
            .cloned()
            .unwrap_or_else(|| directories[0].clone());
        let ddisasm = directory.join("ddisasm.exe");
        let printer = directory.join("gtirb-pprinter.exe");
        if !ddisasm.is_file() || !printer.is_file() {
            return Err(format!(
                "DDisasm backend not found. Set RECASTASM_DDISASM_DIR or place ddisasm.exe and gtirb-pprinter.exe in one of: {}",
                directories
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        let mut files = BTreeMap::new();
        for entry in fs::read_dir(directory).map_err(error)? {
            let path = entry.map_err(error)?.path();
            if path == ddisasm || path == printer || extension(&path, "dll") {
                let name = path.file_name().ok_or("Missing backend file name")?;
                files.insert(name.to_string_lossy().into_owned(), hash(&path)?);
            }
        }
        let identity = json!({
            "ToolHashes": files, "LibrarianSha256": hash(&tools.find("lib.exe")?)?,
        });
        let cache = if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())
        {
            PathBuf::from(local).join("RecastASM/cache/ddisasm-v1")
        } else {
            parent.join("artifacts/cache/ddisasm-v1")
        };
        Ok(Self {
            ddisasm,
            printer,
            identity,
            cache,
        })
    }

    pub fn run(&self, tools: &Tools, options: &Options<'_>) -> Result<Report, String> {
        self.run_inner(tools, options, None)
    }

    pub(crate) fn run_with_feedback(
        &self,
        tools: &Tools,
        options: &Options<'_>,
        feedback: &mut Option<feedback::Session>,
    ) -> Result<Report, String> {
        if !options.no_cache || options.cache_only {
            return Err("Incremental DDisasm must run without the export cache".into());
        }
        self.run_inner(tools, options, Some(feedback))
    }

    fn run_inner(
        &self,
        tools: &Tools,
        options: &Options<'_>,
        mut feedback: Option<&mut Option<feedback::Session>>,
    ) -> Result<Report, String> {
        report(Stage::CheckingCache);
        let start = Instant::now();
        let stem = options
            .input
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Invalid input file name")?;
        let ir = format!("{stem}.gtirb");
        let asm = format!("{stem}.asm");
        let hints_hash = options.hints.map(validate_hints).transpose()?;
        let data_hints = crate::scan::copy_table_hints(options.input)?
            + &crate::scan::direct_input_data_hints(options.input)?
            + &crate::scan::shader_hints(options.input)?;
        let data_hints_hash = (!data_hints.is_empty())
            .then(|| format!("{:X}", Sha256::digest(data_hints.as_bytes())));
        let mut settings = self.identity.clone();
        settings["Schema"] = 1.into();
        settings["InputName"] = options.input.file_name().and_then(|s| s.to_str()).into();
        settings["InputSha256"] = options.input_hash.into();
        settings["Threads"] = options.threads.into();
        settings["NativeMsvc"] = 1.into();
        settings["SkipFunctionAnalysis"] = options.skip_function_analysis.into();
        settings["CodeHintsSha256"] = json!(hints_hash);
        if feedback.is_some() {
            settings["FeedbackProtocol"] = 1.into();
        }
        if let Some(hash) = data_hints_hash {
            settings["DataHintsSha256"] = hash.into();
        }
        let key = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&settings).map_err(error)?)
        );
        let slot = self.cache.join(&key);
        let mut saved = (!options.no_cache)
            .then(|| read_saved(&slot, &key, &ir, &asm))
            .flatten();
        let cache_hit = saved.is_some();
        let incremental_update = feedback.as_ref().is_some_and(|session| session.is_some());
        let output = options.output;
        fs::create_dir_all(output).map_err(error)?;
        if let Some(hit) = &saved {
            report(Stage::RestoringCache);
            for name in hit.files.keys() {
                fs::copy(slot.join(name), output.join(name)).map_err(error)?;
            }
            println!(
                "Export cache hit: {} ({} requested threads; DDisasm not started)",
                slot.display(),
                options.threads
            );
        } else {
            if options.cache_only {
                return Err(format!(
                    "No valid cached export for {key}. DDisasm was not started."
                ));
            }
            let mut command = tools.command(&self.ddisasm);
            command
                .current_dir(output)
                .arg("--ir")
                .arg(&ir)
                .arg("--threads")
                .arg(options.threads.to_string())
                .args([
                    "--generate-import-libs",
                    "--generate-resources",
                    "--msvc-structures",
                    STRUCTURES,
                ]);
            if !incremental_update {
                if data_hints.is_empty() {
                    if let Some(hints) = options.hints {
                        command.arg("--hints").arg(hints);
                    }
                } else {
                    let path = output.join("analysis-hints.tsv");
                    let mut text = data_hints;
                    if let Some(hints) = options.hints {
                        text.push_str(&fs::read_to_string(hints).map_err(error)?);
                    }
                    fs::write(&path, text).map_err(error)?;
                    command.arg("--hints").arg(path);
                }
            }
            if options.skip_function_analysis {
                command.arg("--skip-function-analysis");
            }
            if let Some(mib) = options.index_working_mib {
                command
                    .env("DDISASM_MAPPED_INDEX", "1")
                    .env("DDISASM_INDEX_WORKING_MIB", mib.to_string());
            }
            let log = output.join("ddisasm.log");
            let timer = Instant::now();
            report(Stage::Inferring);
            if let Some(session) = feedback.take() {
                if let Some(child) = session {
                    println!("Updating retained DDisasm analysis. Log: {}", log.display());
                    child.update(options.hints, output, &ir, &log)?;
                } else {
                    println!(
                        "Starting retained DDisasm with {} threads. Log: {}",
                        options.threads,
                        log.display()
                    );
                    *session = Some(feedback::Session::start(
                        command.arg("--feedback-stdin").arg(options.input),
                        output,
                        &log,
                    )?);
                }
            } else {
                println!(
                    "Running DDisasm with {} threads. Log: {}",
                    options.threads,
                    log.display()
                );
                logged(command.arg(options.input), &log)?;
            }
            let text = String::from_utf8_lossy(&fs::read(&log).map_err(error)?).into_owned();
            if let Some(threads) = text
                .lines()
                .find(|line| line.starts_with("Datalog threads: "))
            {
                println!("{threads}");
            }
            if text.contains("index cache: writeback disabled") {
                eprintln!("warning: index writeback failed; see {}", log.display());
            }
            if settings.get("DataHintsSha256").is_some() || options.hints.is_some() {
                if text.contains("ignoring hint") || text.contains("could not find hints") {
                    return Err(format!(
                        "DDisasm rejected analysis evidence. See {}",
                        log.display()
                    ));
                }
                if options.hints.map(hash).transpose()? != hints_hash {
                    return Err("Code hints changed during analysis".into());
                }
            }
            let analysis_seconds = timer.elapsed().as_secs_f64();
            let timer = Instant::now();
            report(Stage::WritingAssembly);
            self.print(tools, output, &ir, &asm, false)?;
            let print_seconds = timer.elapsed().as_secs_f64();
            let files = validate_output(output, &ir, &asm, stem, options.has_resources)?;
            if hash(options.input)? != options.input_hash {
                return Err("The input executable changed during export".into());
            }
            let result = Saved {
                key: key.clone(),
                files,
                structures_hash: hash(&output.join(STRUCTURES))?,
                analysis_seconds,
                print_seconds,
            };
            if !options.no_cache && !slot.exists() {
                let publish = || -> Result<(), String> {
                    fs::create_dir_all(&self.cache).map_err(error)?;
                    let temp = tempfile::tempdir_in(&self.cache).map_err(error)?;
                    for name in result.files.keys() {
                        fs::copy(output.join(name), temp.path().join(name)).map_err(error)?;
                    }
                    write_json(&temp.path().join("cache-manifest.json"), &result)?;
                    publish_rename(temp.path(), &slot).map_err(error)
                };
                if let Err(e) = publish() {
                    if !slot.is_dir() {
                        eprintln!("warning: could not publish export cache: {e}");
                    }
                }
            }
            saved = Some(result);
        }
        let saved = saved.ok_or("No export results")?;
        let debug = format!("{stem}.debug.asm");
        let mut debug_hit = false;
        if options.debug {
            report(Stage::WritingDebugListing);
            let debug_cache = slot.join(format!("debug-{}", hash(&output.join(&ir))?));
            let cached = debug_cache.join("listing.asm");
            debug_hit = !options.no_cache
                && fs::read_to_string(debug_cache.join("listing.sha256"))
                    .ok()
                    .is_some_and(|expected| hash(&cached).is_ok_and(|actual| actual == expected));
            if debug_hit {
                fs::copy(cached, output.join(&debug)).map_err(error)?;
                fs::write(
                    output.join("debug-printer.log"),
                    "Reused cached debug listing.\n",
                )
                .map_err(error)?;
            } else {
                if options.cache_only {
                    return Err(format!(
                        "No valid debug listing for {key}. The printer was not started."
                    ));
                }
                self.print(tools, output, &ir, &debug, true)?;
                if !nonempty(&output.join(&debug)) {
                    return Err("Debug printing produced an empty listing".into());
                }
                if !options.no_cache && slot.is_dir() {
                    let publish = || -> Result<(), String> {
                        fs::create_dir_all(&debug_cache).map_err(error)?;
                        let mut temp =
                            tempfile::NamedTempFile::new_in(&debug_cache).map_err(error)?;
                        io::copy(
                            &mut File::open(output.join(&debug)).map_err(error)?,
                            &mut temp,
                        )
                        .map_err(error)?;
                        let temp = temp.into_temp_path();
                        publish_rename(&temp, &cached).map_err(error)?;
                        fs::write(
                            debug_cache.join("listing.sha256"),
                            hash(&output.join(&debug))?,
                        )
                        .map_err(error)
                    };
                    if let Err(e) = publish() {
                        eprintln!("warning: could not publish debug listing: {e}");
                    }
                }
            }
        }
        settings["MsvcStructuresSha256"] = json!(saved.structures_hash);
        write_json(
            &output.join("export-manifest.json"),
            &json!({
                "Input": options.input, "CacheKey": key, "Settings": settings,
                "CacheHit": cache_hit, "DebugCacheHit": debug_hit, "DebugListing": options.debug,
                "IncrementalUpdate": incremental_update,
                "RequestedMappedIndex": options.index_working_mib.is_some(),
                "RequestedIndexWorkingMiB": options.index_working_mib,
                "AnalysisSeconds": saved.analysis_seconds, "PrintSeconds": saved.print_seconds,
                "ElapsedSeconds": start.elapsed().as_secs_f64(),
            }),
        )?;
        Ok(Report {
            key,
            ir: output.join(ir),
            cache_hit,
            debug_hit,
            hints_hash,
            assembly: output.join(asm),
            debug_listing: output.join(debug),
        })
    }

    fn print(
        &self,
        tools: &Tools,
        dir: &Path,
        ir: &str,
        asm: &str,
        debug: bool,
    ) -> Result<(), String> {
        let mut command = tools.command(&self.printer);
        command.current_dir(dir).args([
            "--ir", ir, "--asm", asm, "--format", "pe", "--syntax", "masm",
        ]);
        if debug {
            command.args(["--listing-mode", "debug"]);
        }
        logged(
            &mut command,
            &dir.join(if debug {
                "debug-printer.log"
            } else {
                "pprinter.log"
            }),
        )
    }
}

fn publish_rename(from: &Path, to: &Path) -> io::Result<()> {
    // A Windows scanner can briefly hold a newly copied file without delete sharing.
    for delay_ms in [25, 50, 100, 200, 400] {
        match fs::rename(from, to) {
            Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            result => return result,
        }
    }
    fs::rename(from, to)
}

fn logged(command: &mut Command, log: &Path) -> Result<(), String> {
    let file = File::create(log).map_err(error)?;
    command
        .stdout(file.try_clone().map_err(error)?)
        .stderr(file);
    crate::toolchain::check(command).map_err(|e| format!("{e}. See {}", log.display()))
}

fn extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

fn nonempty(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.len() != 0)
}

fn allowed(name: &str, ir: &str, asm: &str) -> bool {
    let path = Path::new(name);
    path.file_name().is_some_and(|s| s == name)
        && !name.contains([':', '\\', '/'])
        && ([ir, asm, STRUCTURES, "ddisasm.log", "pprinter.log"].contains(&name)
            || extension(path, "lib")
            || extension(path, "res"))
}

fn read_saved(dir: &Path, key: &str, ir: &str, asm: &str) -> Option<Saved> {
    let saved: Saved =
        serde_json::from_reader(File::open(dir.join("cache-manifest.json")).ok()?).ok()?;
    (saved.key == key
        && [ir, asm, STRUCTURES]
            .iter()
            .all(|name| saved.files.get(*name).is_some_and(|n| *n != 0))
        && saved.files.iter().all(|(name, size)| {
            allowed(name, ir, asm)
                && fs::symlink_metadata(dir.join(name))
                    .is_ok_and(|file| file.is_file() && file.len() == *size)
        })
        && hash(&dir.join(STRUCTURES)).ok()? == saved.structures_hash)
        .then_some(saved)
}

fn validate_hints(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(error)?;
    if text.is_empty()
        || !text.lines().all(|line| {
            line.strip_prefix("disassembly.known_code\t0x")
                .is_some_and(|v| {
                    !v.is_empty() && v.len() <= 16 && v.bytes().all(|b| b.is_ascii_hexdigit())
                })
        })
    {
        return Err("Expected nonempty disassembly.known_code hints from RecastASM".into());
    }
    hash(path)
}

fn validate_output(
    dir: &Path,
    ir: &str,
    asm: &str,
    stem: &str,
    resources: bool,
) -> Result<BTreeMap<String, u64>, String> {
    for name in [ir, asm] {
        if !nonempty(&dir.join(name)) {
            return Err(format!("Missing or empty export: {name}"));
        }
    }
    if resources && !nonempty(&dir.join(format!("{stem}.res"))) {
        return Err(format!("Missing resource file {stem}.res; see ddisasm.log"));
    }
    let mut header = String::new();
    BufReader::new(File::open(dir.join(STRUCTURES)).map_err(error)?)
        .read_line(&mut header)
        .map_err(error)?;
    if header.trim_end_matches(['\r', '\n']) != STRUCTURES_HEADER {
        return Err("Invalid native MSVC structure output".into());
    }
    for line in BufReader::new(File::open(dir.join(asm)).map_err(error)?).lines() {
        let line = line.map_err(error)?;
        let Some((keyword, arg)) = line.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        if keyword.eq_ignore_ascii_case("includelib") {
            let arg = arg.trim_start();
            let name = if let Some(quoted) = arg.strip_prefix('"') {
                quoted.split_once('"').map(|(name, _)| name)
            } else {
                arg.split(|c: char| c.is_whitespace() || c == ';').next()
            };
            let name = name
                .and_then(|name| Path::new(name).file_name())
                .ok_or("Invalid INCLUDELIB directive")?;
            if !nonempty(&dir.join(name)) {
                return Err(format!(
                    "Missing import library {}; see ddisasm.log",
                    name.to_string_lossy()
                ));
            }
        }
    }
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).map_err(error)? {
        let entry = entry.map_err(error)?;
        let name = entry.file_name();
        if let Some(name) = name.to_str().filter(|name| allowed(name, ir, asm)) {
            // Windows directory enumeration can return stale sizes after a child
            // writes to inherited log handles. Query the open file instead.
            let meta = File::open(entry.path())
                .and_then(|file| file.metadata())
                .map_err(error)?;
            if meta.is_file() {
                files.insert(name.to_owned(), meta.len());
            }
        }
    }
    Ok(files)
}
