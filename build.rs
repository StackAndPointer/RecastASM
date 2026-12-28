// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

fn main() {
    icon::build().expect("build RecastASM icons");
}

mod icon {
    use image::{
        ExtendedColorType, ImageFormat, RgbaImage,
        codecs::ico::{IcoEncoder, IcoFrame},
        imageops::{FilterType, resize},
    };
    use std::{env, error::Error, fs, path::Path, path::PathBuf, process::Command};

    pub(super) fn build() -> Result<(), Box<dyn Error>> {
        println!("cargo:rerun-if-changed=icon.png");
        let windows_msvc = env::var("CARGO_CFG_TARGET_OS")? == "windows"
            && env::var("CARGO_CFG_TARGET_ENV")? == "msvc";
        if !cfg!(feature = "gui") && !windows_msvc {
            return Ok(());
        }
        let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
        let icon = image::open("icon.png")?.into_rgba8();
        if cfg!(feature = "gui") {
            resize(&icon, 64, 64, FilterType::Lanczos3)
                .save_with_format(out.join("window-icon.png"), ImageFormat::Png)?;
        }
        if windows_msvc {
            embed_windows_icon(&icon, &out)?;
            let resource = out.join("recastasm-icon.res");
            println!("cargo:rustc-link-arg-bin=recastasm={}", resource.display());
            if cfg!(feature = "gui") {
                println!(
                    "cargo:rustc-link-arg-bin=recastasm-gui={}",
                    resource.display()
                );
            }
        }
        Ok(())
    }

    fn embed_windows_icon(icon: &RgbaImage, out: &Path) -> Result<(), Box<dyn Error>> {
        let frames = [16, 24, 32, 48, 64, 128, 256]
            .into_iter()
            .map(|size| {
                let pixels = resize(icon, size, size, FilterType::Lanczos3);
                IcoFrame::as_png(pixels.as_raw(), size, size, ExtendedColorType::Rgba8)
            })
            .collect::<Result<Vec<_>, _>>()?;
        IcoEncoder::new(fs::File::create(out.join("recastasm-icon.ico"))?)
            .encode_images(&frames)?;
        fs::write(
            out.join("recastasm-icon.rc"),
            "1 ICON \"recastasm-icon.ico\"\n",
        )?;

        // Find the SDK's resource compiler even outside a Visual Studio shell.
        let rc = find_msvc_tools::find_windows_sdk(env::consts::ARCH)
            .and_then(|sdk| {
                sdk.path()
                    .map(|path| path.join("rc.exe"))
                    .find(|p| p.is_file())
            })
            .unwrap_or_else(|| PathBuf::from("rc.exe"));
        let status = Command::new(rc)
            .current_dir(out)
            .args(["/nologo", "/fo", "recastasm-icon.res", "recastasm-icon.rc"])
            .status()
            .map_err(|e| format!("could not run rc.exe from the Windows SDK: {e}"))?;
        if !status.success() {
            return Err(format!("rc.exe failed with {status}").into());
        }
        Ok(())
    }
}
