//! Puts the program's icon and its file details - what it is, which version, whose
//! and under which licence - into `secure-my-website.exe` on Windows, where a file
//! manager, a shortcut and the task manager show them.
//!
//! The product name, the author and the copyright are read from the window's
//! `tauri.conf.json`, which the window's build reads for the same details, so the
//! two executables describe themselves one way. The version is this package's, the
//! one `--version` prints. The description is a resource string, like every text
//! the program shows. Nothing is done for other targets: their file managers do
//! not read details from an executable.

use std::fs;

const CONFIG: &str = "../desktop/src-tauri/tauri.conf.json";
const ICON: &str = "../desktop/src-tauri/icons/icon.ico";
const TEXTS: &str = "../../resources/en.json";
const PROGRAM: &str = "secure-my-website";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={CONFIG}");
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed={TEXTS}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let config = read(CONFIG);
    let texts = read(TEXTS);
    // The resource script is written to the build's output folder, so the icon is
    // named by its full path. A build script runs in the package's folder.
    let icon = std::env::current_dir()
        .expect("the package folder must be known")
        .join(ICON);
    let icon = icon.to_str().expect("the icon path must be valid Unicode");
    let mut resource = tauri_winres::WindowsResource::new();
    resource
        .set_icon(icon)
        .set("ProductName", text(&config, "/productName"))
        .set("FileDescription", text(&texts, "/cli.fileDescription"))
        .set("CompanyName", text(&config, "/bundle/publisher"))
        .set("LegalCopyright", text(&config, "/bundle/copyright"))
        .set("InternalName", PROGRAM)
        .set("OriginalFilename", &format!("{PROGRAM}.exe"));
    // A build that cannot embed the resource fails rather than shipping a program
    // that shows no icon and says nothing about itself.
    resource
        .compile_for(&[PROGRAM])
        .expect("the icon and the file details must be embedded in the executable");
}

fn read(path: &str) -> serde_json::Value {
    let source = fs::read_to_string(path).unwrap_or_else(|error| panic!("{path}: {error}"));
    serde_json::from_str(&source).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// A string at a JSON pointer. `/cli.fileDescription` names a top-level key that
/// contains a dot, which a pointer allows.
fn text<'a>(value: &'a serde_json::Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("{pointer} must be a string"))
}
