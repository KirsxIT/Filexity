[![Filexity monochrome File Explorer logo](assets/filexity-logo.png)](assets/filexity-logo.png)

# Filexity
[](./README.md#filexity)
**A Windows file explorer and IT toolkit, built in Rust.**

Browse files, inspect metadata, run focused file-security utilities, and monitor
Windows processes from one dark, multi-panel workspace.

[![Windows](https://img.shields.io/badge/platform-Windows-555555?style=flat-square&logo=windows&logoColor=white)](#requirements) [![Rust](https://img.shields.io/badge/built%20with-Rust-555555?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/) [![egui](https://img.shields.io/badge/UI-egui-555555?style=flat-square)](https://github.com/emilk/egui)

[![Get started](https://img.shields.io/badge/Get%20started-444444?style=for-the-badge)](#quick-start)

## What Filexity does
[](./README.md#what-filexity-does)

Filexity keeps the Explorer visible while giving IT Tools and Task Manager
dedicated docks. The top-level tabs focus each workspace; folder tabs keep
independent paths and navigation history.

- **File Explorer.** Browse in Grid, Cloud, or List view. Use quick access,
  search, hidden-file controls, sorting, breadcrumbs, and independent folder
  tabs. Open, move, copy, cut, paste, rename, delete, and inspect files from
  context menus. Existing files are never overwritten by paste or move actions.
- **IT Tools.** Calculate SHA-256 in the background; inspect signatures,
  metadata, PE/ELF headers, and entropy without executing files. On Windows,
  encrypt or decrypt a copy using DPAPI tied to the current account. A reference
  catalog links to specialist analysis tools but does not install or launch them.
- **Task Manager.** View and filter Windows processes, inspect reported memory,
  and request process termination with confirmation. System and unverifiable
  processes are protected. The dock also tracks background app tasks and their
  results.
- **File icons.** The bundled VSCode Icons catalog resolves file names,
  extensions, and language IDs. The Cloud view color-codes file families and
  previews the corresponding icon on hover.

## Quick start
[](./README.md#quick-start)

### Requirements

- Windows
- Rust stable toolchain with Cargo

### Run from source

```powershell
cargo run
```

### Build a release executable

```powershell
cargo build --release
```

The Windows executable is created at `target\release\filexity.exe`.

## Safety notes
[](./README.md#safety-notes)

- File analysis is static; selected files are not executed.
- Encryption and decryption produce copies and do not overwrite existing
  destinations.
- The external-tool catalog contains references only; it does not install or
  run those tools.
- Process termination requires confirmation and excludes protected processes.

## Repository contents
[](./README.md#repository-contents)

- `main.rs` — application shell and Explorer UI
- `tabs.rs` — extensible workspace tabs and folder navigation tabs
- `tasks.rs` — background-task tracking
- `process_manager.rs` — native Windows process management
- `security_tools.rs` and `security_catalog.rs` — file analysis and tool
  references
- `assets/` — Filexity logo, file icons, and third-party icon license

## License
[](./README.md#license)

MIT License 

No project-level license has been selected yet. The MIT license in
`assets/vscode-icons/LICENSE.txt` applies to those bundled icons only. Add the
project's chosen license before publishing.
