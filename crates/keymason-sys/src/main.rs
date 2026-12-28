// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Run `keymason-sys <output folder>` to build OpenSSL and SoftHSM2.
//! Standard output contains the Cargo `[env]` table. Diagnostics about
//! skipped directories on `PATH` go to standard error.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(out_dir), None) = (arguments.next(), arguments.next()) else {
        eprintln!("Usage: keymason-sys <output folder>");
        return ExitCode::FAILURE;
    };
    let install = match keymason_sys::Build::new()
        .out_dir(PathBuf::from(out_dir))
        .build()
    {
        Ok(install) => install,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    if !install.left_out_path().is_empty() {
        eprintln!(
            "The build did not look for programs in these PATH folders, for the reason given with each:\n  {}",
            install.left_out_path().join("\n  ")
        );
    }
    let Some(root) = install.root().to_str() else {
        eprintln!(
            "The install folder is not valid Unicode: {}",
            install.root().display()
        );
        return ExitCode::FAILURE;
    };
    let quote = |text: &str| toml::Value::String(text.to_owned()).to_string();
    println!("# Set these variables in your shell or local Cargo configuration.");
    println!("[env]");
    println!("OPENSSL_DIR = {}", quote(root));
    println!("OPENSSL_STATIC = \"1\"");
    println!("OPENSSL_LIBS = {}", quote(&install.libs().join(":")));
    ExitCode::SUCCESS
}
