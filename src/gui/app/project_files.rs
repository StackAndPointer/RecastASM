// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct RebuildArtifacts {
    pub(super) assembly: PathBuf,
    pub(super) project: Option<PathBuf>,
}

pub(super) struct ProjectFiles {
    pub(super) root: PathBuf,
    pub(super) paths: Vec<PathBuf>,
}

impl ProjectFiles {
    pub(super) fn discover(root: PathBuf, entry: Option<&Path>) -> Result<Self, String> {
        let mut paths = Vec::new();
        let mut directories = vec![root.clone()];
        while let Some(directory) = directories.pop() {
            let entries = source_entries(&directory).map_err(|error| {
                format!("Read project directory {}: {error}", directory.display())
            })?;
            for entry in entries {
                match entry {
                    Source::Folder(path) => directories.push(path),
                    Source::Assembly(path) => paths.push(path),
                }
            }
        }
        let src = root.join("src");
        let fixed = root.join("code.asm");
        let src_main = src.join("main.asm");
        let root_main = root.join("main.asm");
        // Generated projects keep their entry at code.asm or directly under src/.
        paths.sort_by(|a, b| {
            let rank = |path: &Path| {
                if entry == Some(path) {
                    0
                } else if path == fixed {
                    1
                } else if path == src_main || path == root_main {
                    2
                } else if is_extension(path, "asm") && path.parent() == Some(&src) {
                    3
                } else if is_extension(path, "asm") {
                    4
                } else {
                    5
                }
            };
            rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
        });
        if let Some(entry) = entry
            && paths.first().is_none_or(|path| path != entry)
        {
            return Err(format!(
                "Project assembly not found under {}: {}",
                root.display(),
                entry.display()
            ));
        }
        if paths.is_empty() {
            return Err(format!("No .asm or .inc files under {}", root.display()));
        }
        Ok(Self { root, paths })
    }
}

enum Source {
    Folder(PathBuf),
    Assembly(PathBuf),
}

fn source_entries(directory: &Path) -> io::Result<Vec<Source>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let contains_sources = entry.file_name().to_str().is_some_and(|name| {
            !name.starts_with('.')
                && !["build", "bin", "obj", "target", "debug", "release"]
                    .iter()
                    .any(|skip| name.eq_ignore_ascii_case(skip))
        });
        if kind.is_dir() && contains_sources {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if entry.metadata()?.file_attributes() & 0x400 != 0 {
                    continue; // Do not follow junctions or other reparse points.
                }
            }
            result.push(Source::Folder(entry.path()));
        } else if kind.is_file() {
            let path = entry.path();
            if is_extension(&path, "asm") || is_extension(&path, "inc") {
                result.push(Source::Assembly(path));
            }
        }
    }
    Ok(result)
}

pub(super) fn is_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

pub(super) fn read_rebuild_artifacts(directory: &Path) -> Result<RebuildArtifacts, String> {
    let path = directory.join("rebuild.json");
    let report = fs::read(&path).map_err(|error| format!("Read {}: {error}", path.display()))?;
    serde_json::from_slice(&report).map_err(|error| format!("Read {}: {error}", path.display()))
}

pub(super) fn artifact_path(root: &Path, relative: &Path) -> Result<PathBuf, String> {
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(format!(
            "Invalid project artifact path: {}",
            relative.display()
        ));
    }
    Ok(root.join(relative))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_project_main_first_and_ignores_build_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for file in [
            "src/main.asm",
            "src/parts/helper.asm",
            "shared/types.INC",
            "build/tmp.asm",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        let project = ProjectFiles::discover(root.to_owned(), None).unwrap();
        assert_eq!(
            project.paths,
            [
                root.join("src/main.asm"),
                root.join("src/parts/helper.asm"),
                root.join("shared/types.INC")
            ]
        );
        let helper = root.join("src/parts/helper.asm");
        let project = ProjectFiles::discover(root.to_owned(), Some(&helper)).unwrap();
        assert_eq!(project.paths[0], helper);
        assert!(ProjectFiles::discover(root.to_owned(), Some(&root.join("missing.asm"))).is_err());
    }

    #[test]
    fn report_artifacts_stay_relative_to_the_project() {
        let root = Path::new("root");
        assert_eq!(
            artifact_path(root, Path::new("project/src/main.asm")).unwrap(),
            root.join("project/src/main.asm")
        );
        assert!(artifact_path(root, Path::new("../outside.asm")).is_err());
    }
}
