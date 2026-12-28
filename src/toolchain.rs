// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

use crate::project::Architecture;

pub struct Tools(BTreeMap<String, OsString>);

impl Tools {
    pub fn discover(arch: Architecture) -> Result<Self, String> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;

            let program_files =
                env::var_os("ProgramFiles(x86)").ok_or("ProgramFiles(x86) is not set")?;
            let vswhere =
                PathBuf::from(program_files).join("Microsoft Visual Studio/Installer/vswhere.exe");
            if !vswhere.is_file() {
                return Err("Install Visual Studio C++ x86/x64 Build Tools and Windows SDK (vswhere.exe not found)".into());
            }
            let output = Command::new(vswhere)
                .args([
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                    "-utf8",
                ])
                .output()
                .map_err(|e| format!("vswhere: {e}"))?;
            let installation = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
            if !output.status.success() || installation.trim().is_empty() {
                return Err("Install Visual Studio C++ x86/x64 Build Tools and Windows SDK".into());
            }
            let dev = Path::new(installation.trim()).join(r"Common7\Tools\VsDevCmd.bat");
            let dev = dev
                .to_str()
                .filter(|s| !s.contains(['"', '%', '\r', '\n']))
                .ok_or("Unsupported Visual Studio installation path")?;
            let system = env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
            // Only the VS installation path and the fixed target name reach cmd.exe.
            // User input, output and PDB paths never go through command-shell parsing.
            let output = Command::new(PathBuf::from(system).join(r"System32\cmd.exe"))
                .args(["/d", "/u", "/v:off", "/s", "/c"])
                .raw_arg(format!(
                    r#"call "{}" -no_logo -arch={} -host_arch=x64 >nul && set"#,
                    dev,
                    arch.name()
                ))
                .env("VSLANG", "1033")
                .output()
                .map_err(|e| format!("VsDevCmd.bat: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "VsDevCmd.bat failed: {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            let words: Vec<_> = output
                .stdout
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let text = String::from_utf16_lossy(&words);
            let mut vars = BTreeMap::new();
            for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
                if !key.is_empty() {
                    vars.insert(key.to_ascii_uppercase(), value.into());
                }
            }
            vars.insert("VSLANG".into(), "1033".into());
            let tools = Self(vars);
            if tools.get("VSCMD_ARG_TGT_ARCH").and_then(|s| s.to_str()) != Some(arch.name()) {
                return Err(format!(
                    "Visual Studio did not configure the {} toolchain",
                    arch.name()
                ));
            }
            for name in [arch.masm(), "link.exe", "lib.exe"] {
                tools.find(name)?;
            }
            Ok(tools)
        }
        #[cfg(not(windows))]
        {
            let _ = arch;
            Err("Native PE rebuild requires Windows".into())
        }
    }

    fn get(&self, key: &str) -> Option<&OsString> {
        self.0.get(key)
    }

    pub fn find(&self, name: &str) -> Result<PathBuf, String> {
        self.get("PATH")
            .into_iter()
            .flat_map(env::split_paths)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| format!("{name} not found in the Visual Studio toolchain"))
    }

    pub fn command(&self, program: impl AsRef<Path>) -> Command {
        let mut cmd = Command::new(program.as_ref());
        cmd.env_clear().envs(&self.0);
        cmd
    }

    pub fn run(&self, name: &str) -> Result<Command, String> {
        Ok(self.command(self.find(name)?))
    }
}

pub fn check(command: &mut Command) -> Result<(), String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = command.status().map_err(|e| format!("{program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} failed: {status}"))
    }
}
