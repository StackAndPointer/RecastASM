// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use super::{STRUCTURES, error, extension, publish_rename};

pub(crate) struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    root: PathBuf,
    log: PathBuf,
    log_offset: u64,
    round: u32,
}

impl Session {
    pub(super) fn start(command: &mut Command, root: &Path, log: &Path) -> Result<Self, String> {
        let session_log = root.join("ddisasm-session.log");
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(&session_log).map_err(error)?)
            .spawn()
            .map_err(error)?;
        let mut session = Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().expect("piped DDisasm stdout")),
            child,
            root: root.to_owned(),
            log: session_log,
            log_offset: 0,
            round: 1,
        };
        session.wait_ready(log)?;
        Ok(session)
    }

    pub(super) fn update(
        &mut self,
        hints: Option<&Path>,
        output: &Path,
        ir: &str,
        log: &Path,
    ) -> Result<(), String> {
        let text = hints.map(fs::read_to_string).transpose().map_err(error)?;
        let mut request = String::from("replace");
        for line in text.as_deref().unwrap_or_default().lines() {
            let address = line
                .strip_prefix("disassembly.known_code\t")
                .ok_or("Invalid DDisasm code hint")?;
            request.push(' ');
            request.push_str(address);
        }
        request.push('\n');
        self.round += 1;
        if let Err(cause) = self
            .input
            .as_mut()
            .ok_or("DDisasm feedback session is closed")?
            .write_all(request.as_bytes())
        {
            return Err(format!(
                "Could not send DDisasm feedback: {cause}. See {}",
                self.log.display()
            ));
        }
        self.wait_ready(log)?;
        let source = self.root.join(format!("feedback-{}", self.round));
        for name in [ir, STRUCTURES] {
            publish_rename(&source.join(name), &output.join(name)).map_err(error)?;
        }
        fs::remove_dir(source).map_err(error)?;
        // These are generated from immutable PE metadata on the first pass.
        for entry in fs::read_dir(&self.root).map_err(error)? {
            let path = entry.map_err(error)?.path();
            if path.is_file() && (extension(&path, "lib") || extension(&path, "res")) {
                fs::copy(&path, output.join(path.file_name().unwrap())).map_err(error)?;
            }
        }
        Ok(())
    }

    fn wait_ready(&mut self, log: &Path) -> Result<(), String> {
        let expected = format!("feedback-v1 ready {}", self.round);
        let mut output = File::create(log).map_err(error)?;
        let mut reply = Vec::new();
        let ready = loop {
            reply.clear();
            match self.output.read_until(b'\n', &mut reply) {
                Ok(0) => break false,
                Ok(_) => {
                    let line = reply.strip_suffix(b"\n").unwrap_or(&reply);
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if line.starts_with(b"feedback-v1 ") {
                        break line == expected.as_bytes();
                    }
                    output.write_all(&reply).map_err(error)?;
                }
                Err(cause) => {
                    return Err(format!(
                        "Could not read DDisasm feedback: {cause}. See {}",
                        self.log.display()
                    ));
                }
            }
        };
        let mut stream = File::open(&self.log).map_err(error)?;
        stream
            .seek(SeekFrom::Start(self.log_offset))
            .map_err(error)?;
        self.log_offset += io::copy(&mut stream, &mut output).map_err(error)?;
        if !ready {
            return Err(format!(
                "DDisasm did not acknowledge feedback round {} (reply {:?}). See {}",
                self.round,
                String::from_utf8_lossy(&reply).trim_end(),
                log.display()
            ));
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), String> {
        drop(self.input.take());
        let status = self.child.wait().map_err(error)?;
        if !status.success() {
            return Err(format!(
                "DDisasm feedback session failed: {status}. See {}",
                self.log.display()
            ));
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.input.is_some() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export, scan, toolchain::Tools};

    #[test]
    #[ignore = "requires the native backend, Visual Studio and RECASTASM_FEEDBACK_TEST_PE"]
    fn feedback_exports_all_rounds() {
        let input = std::path::absolute(
            std::env::var_os("RECASTASM_FEEDBACK_TEST_PE").expect("MSVC fixture path"),
        )
        .unwrap();
        let hints = std::env::var("RECASTASM_FEEDBACK_TEST_HINTS").expect("two hex addresses");
        let hints: Vec<_> = hints.split_ascii_whitespace().collect();
        assert_eq!(hints.len(), 2);
        assert_ne!(hints[0], hints[1]);
        let metadata = scan::pe_metadata(&input).unwrap();
        let tools = Tools::discover(metadata.arch).unwrap();
        let engine = export::Engine::new(&tools).unwrap();
        let root = tempfile::tempdir().unwrap();
        let input_hash = export::hash(&input).unwrap();
        let mut session = None;
        let mut pid = None;
        for (index, hint) in [None, Some(hints[0]), Some(hints[1]), None]
            .into_iter()
            .enumerate()
        {
            let output = root.path().join(format!("pass-{}", index + 1));
            let hint_file = root.path().join(format!("{index}.tsv"));
            if let Some(address) = hint {
                fs::write(&hint_file, format!("disassembly.known_code\t{address}\n")).unwrap();
            }
            let result = engine
                .run_with_feedback(
                    &tools,
                    &export::Options {
                        input: &input,
                        input_hash: &input_hash,
                        output: &output,
                        hints: hint.map(|_| hint_file.as_path()),
                        threads: 1,
                        cache_only: false,
                        no_cache: true,
                        debug: true,
                        skip_function_analysis: false,
                        index_working_mib: None,
                        has_resources: metadata.resources,
                    },
                    &mut session,
                )
                .unwrap();
            let session = session.as_ref().unwrap();
            assert_eq!(session.round as usize, index + 1);
            assert_eq!(
                *pid.get_or_insert_with(|| session.child.id()),
                session.child.id()
            );
            assert!(result.ir.is_file() && result.debug_listing.is_file());
            let manifest: serde_json::Value =
                serde_json::from_reader(File::open(output.join("export-manifest.json")).unwrap())
                    .unwrap();
            assert_eq!(manifest["IncrementalUpdate"], index != 0);
            assert!(!result.cache_hit);
        }
        session.take().unwrap().finish().unwrap();
    }
}
