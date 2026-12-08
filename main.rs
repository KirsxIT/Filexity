#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use eframe::egui::{self, Align2, Color32, FontId, Sense, Stroke, Vec2};
use include_dir::{include_dir, Dir};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::SystemTime;
mod process_manager;
mod security_catalog;
mod security_tools;
mod tabs;
mod tasks;
use process_manager::{is_terminable, list_processes, terminate_process, ProcessInfo};
use security_catalog::CATEGORIES as SECURITY_TOOL_CATEGORIES;
use security_tools::FileAnalysis;
use tabs::{draw_explorer_tab_bar, draw_tab_bar, AppTab, ExplorerTabAction, ExplorerTabs};
use tasks::{TaskKind, TaskManager, TaskStatus};

const BACKGROUND: Color32 = Color32::from_rgb(13, 13, 13);
const PANEL: Color32 = Color32::from_rgb(25, 25, 25);
const CANVAS: Color32 = Color32::from_rgb(16, 16, 16);
const TEXT: Color32 = Color32::from_rgb(245, 245, 245);
const BLACK: Color32 = Color32::BLACK;
const MUTED: Color32 = Color32::from_rgb(165, 165, 165);
const ACCENT: Color32 = Color32::from_rgb(225, 225, 225);
const PREVIEW_LIMIT: usize = 64 * 1024;
const NAV_PREVIOUS_ICON: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M19 12H5M12 5l-7 7 7 7" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="2.2"/></svg>"##;
const NAV_NEXT_ICON: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M5 12h14m-7-7 7 7-7 7" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="2.2"/></svg>"##;
const NAV_PARENT_ICON: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M3 7.5h7l2 2H21v10H3z" fill="none" stroke="#fff" stroke-linejoin="round" stroke-width="1.8"/><path d="M12 16V11m-3 3 3-3 3 3" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8"/></svg>"##;
static ICON_ASSETS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/assets/vscode-icons/icons");
static EMBEDDED_ICON_THEME: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/vscode-icons/icon-theme.json"
));
const ICONS_LICENSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/vscode-icons/LICENSE.txt"
));
const FILEXITY_LOGO_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "\\assets\\filexity-logo.png"
));

fn draw_filexity_logo(ui: &mut egui::Ui) {
    ui.add(
        egui::Image::from_bytes("bytes://filexity/logo.png", FILEXITY_LOGO_PNG)
            .fit_to_exact_size(Vec2::splat(32.0)),
    );
}

fn main() -> eframe::Result<()> {
    let app_icon = eframe::icon_data::from_png_bytes(FILEXITY_LOGO_PNG)
        .expect("the embedded Filexity logo must be a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 820.0])
            .with_min_inner_size([1024.0, 640.0])
            .with_icon(std::sync::Arc::new(app_icon)),
        ..Default::default()
    };

    eframe::run_native(
        "Filexity",
        options,
        Box::new(|creation_context| Ok(Box::new(ExplorerApp::new(creation_context)))),
    )
}

struct ExplorerEntry {
    path: PathBuf,
    name: String,
    is_directory: bool,
    is_hidden: bool,
    is_readonly: bool,
    size: Option<u64>,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

#[derive(Deserialize)]
struct RawIconCatalog {
    file: String,
    folder: String,
    #[serde(rename = "iconDefinitions")]
    icon_definitions: HashMap<String, IconDefinition>,
    #[serde(rename = "fileExtensions")]
    file_extensions: HashMap<String, String>,
    #[serde(rename = "fileNames")]
    file_names: HashMap<String, String>,
    #[serde(rename = "folderNames")]
    folder_names: HashMap<String, String>,
    #[serde(rename = "languageIds")]
    language_ids: HashMap<String, String>,
}

#[derive(Deserialize)]
struct IconDefinition {
    #[serde(rename = "iconPath")]
    icon_path: String,
}

struct IconCatalog {
    file_icon: String,
    folder_icon: String,
    icon_definitions: HashMap<String, IconDefinition>,
    file_extensions: HashMap<String, String>,
    file_names: HashMap<String, String>,
    folder_names: HashMap<String, String>,
    language_ids: HashMap<String, String>,
}

impl IconCatalog {
    fn embedded() -> Result<Self, serde_json::Error> {
        let raw: RawIconCatalog = serde_json::from_slice(EMBEDDED_ICON_THEME)?;
        Ok(Self {
            file_icon: raw.file,
            folder_icon: raw.folder,
            icon_definitions: raw.icon_definitions,
            file_extensions: raw
                .file_extensions
                .into_iter()
                .map(|(extension, icon)| (extension.to_lowercase(), icon))
                .collect(),
            file_names: raw.file_names,
            folder_names: raw.folder_names,
            language_ids: raw
                .language_ids
                .into_iter()
                .map(|(language_id, icon)| (language_id.to_lowercase(), icon))
                .collect(),
        })
    }

    fn icon_for(&self, name: &str, is_directory: bool) -> Option<(&str, &'static [u8])> {
        let icon = if is_directory {
            let lowercase_name = name.to_lowercase();
            self.folder_names
                .get(name)
                .or_else(|| self.folder_names.get(&lowercase_name))
                .unwrap_or(&self.folder_icon)
        } else {
            let lowercase_name = name.to_lowercase();
            let icon = self.file_names.get(name).or_else(|| {
                self.file_names.get(&lowercase_name).or_else(|| {
                    lowercase_name.match_indices('.').find_map(|(index, _)| {
                        self.file_extensions.get(&lowercase_name[index + 1..])
                    })
                })
            });
            icon.or_else(|| {
                let extension = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
                let language_id = language_id_for_extension(&extension).unwrap_or(&extension);
                self.language_ids.get(language_id)
            })
            .unwrap_or(&self.file_icon)
        };
        self.icon_by_id(icon)
    }

    fn icon_by_id(&self, icon: &str) -> Option<(&str, &'static [u8])> {
        let definition = self.icon_definitions.get(icon)?;
        let filename = Path::new(&definition.icon_path).file_name()?.to_str()?;
        let asset = ICON_ASSETS.get_file(filename)?;
        Some((filename, asset.contents()))
    }
}

fn language_id_for_extension(extension: &str) -> Option<&'static str> {
    match extension {
        "rs" => Some("rust"),
        "js" | "mjs" | "cjs" => Some("javascript"),
        "jsx" => Some("javascriptreact"),
        "ts" | "mts" | "cts" => Some("typescript"),
        "tsx" => Some("typescriptreact"),
        "py" | "pyw" => Some("python"),
        "go" => Some("go"),
        "java" => Some("java"),
        "c" | "h" => Some("c"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some("cpp"),
        _ => None,
    }
}

struct HashTask {
    task_id: u64,
    path: PathBuf,
    result: Receiver<Result<String, String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileSecurityOperation {
    Analyze,
    Encrypt,
    Decrypt,
}

struct FileSecurityRequest {
    operation: FileSecurityOperation,
    source: PathBuf,
    destination: Option<PathBuf>,
}

enum FileSecurityOutput {
    Analysis(FileAnalysis),
    FileOperation,
}

struct FileSecurityTask {
    task_id: u64,
    operation: FileSecurityOperation,
    source: PathBuf,
    destination: Option<PathBuf>,
    result: Receiver<Result<FileSecurityOutput, String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileClipboardMode {
    Copy,
    Cut,
}

struct FileClipboard {
    path: PathBuf,
    mode: FileClipboardMode,
}

#[derive(Default)]
struct FileContextActions {
    clipboard: Option<FileClipboard>,
    rename: Option<PathBuf>,
    delete: Option<PathBuf>,
    paste_to: Option<PathBuf>,
    new_folder_in: Option<PathBuf>,
    properties: Option<PathBuf>,
}

struct RenameDialog {
    path: PathBuf,
    new_name: String,
}

struct NewFolderDialog {
    directory: PathBuf,
    name: String,
}

struct FileProperties {
    path: PathBuf,
    name: String,
    is_directory: bool,
    is_hidden: bool,
    is_readonly: bool,
    size: Option<u64>,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

struct GitCommandOutput {
    command: String,
    output: String,
    succeeded: bool,
    exit_code: Option<i32>,
}

struct GitTask {
    task_id: u64,
    command: String,
    result: Receiver<Result<GitCommandOutput, String>>,
}

struct ProcessRefreshTask {
    task_id: u64,
    result: Receiver<Result<Vec<ProcessInfo>, String>>,
}

struct ProcessTerminationTask {
    task_id: u64,
    process: ProcessInfo,
    result: Receiver<Result<(), String>>,
}

struct TextPreview {
    path: PathBuf,
    text: String,
    truncated: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExplorerView {
    Grid,
    Cloud,
    List,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RightPanelView {
    Details,
    ItTools,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    Name,
    Type,
    Size,
    Modified,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Nom",
            Self::Type => "Type",
            Self::Size => "Taille",
            Self::Modified => "Date",
        }
    }
}

struct NavigationPlace {
    label: String,
    path: PathBuf,
}

struct ExplorerApp {
    active_tab: AppTab,
    right_panel_view: RightPanelView,
    task_manager_panel_open: bool,
    current_directory: PathBuf,
    home_directory: PathBuf,
    location_tabs: ExplorerTabs,
    entries: Vec<ExplorerEntry>,
    icon_catalog: Option<IconCatalog>,
    places: Vec<NavigationPlace>,
    drives: Vec<PathBuf>,
    selected: Option<PathBuf>,
    preview: Option<TextPreview>,
    search: String,
    status: Option<String>,
    show_hidden: bool,
    file_clipboard: Option<FileClipboard>,
    rename_dialog: Option<RenameDialog>,
    delete_confirmation: Option<PathBuf>,
    new_folder_dialog: Option<NewFolderDialog>,
    properties_dialog: Option<FileProperties>,
    git_command: String,
    git_task: Option<GitTask>,
    git_result: Option<GitCommandOutput>,
    show_git_output: bool,
    view: ExplorerView,
    sort_mode: SortMode,
    zoom: f32,
    pan: Vec2,
    hash_task: Option<HashTask>,
    hash_result: Option<(PathBuf, String)>,
    it_tool_file: Option<PathBuf>,
    file_security_task: Option<FileSecurityTask>,
    file_security_result: Option<(PathBuf, FileAnalysis)>,
    file_security_error: Option<String>,
    task_manager: TaskManager,
    processes: Vec<ProcessInfo>,
    process_filter: String,
    process_refresh_task: Option<ProcessRefreshTask>,
    process_termination_task: Option<ProcessTerminationTask>,
    process_refreshed_at: Option<SystemTime>,
    process_error: Option<String>,
    process_termination_confirmation: Option<ProcessInfo>,
}

struct ViewInteraction<'a> {
    zoom: &'a mut f32,
    pan: &'a mut Vec2,
    navigate_to: &'a mut Option<PathBuf>,
    open_file: &'a mut Option<PathBuf>,
    move_requested: &'a mut Option<(PathBuf, PathBuf)>,
    file_actions: &'a mut FileContextActions,
    can_paste: bool,
}

fn navigation_places() -> Vec<NavigationPlace> {
    let mut places = Vec::new();
    add_place(&mut places, "Accueil", dirs::home_dir());
    add_place(&mut places, "Bureau", dirs::desktop_dir());
    add_place(&mut places, "Documents", dirs::document_dir());
    add_place(&mut places, "Téléchargements", dirs::download_dir());
    add_place(&mut places, "Images", dirs::picture_dir());
    add_place(&mut places, "Musique", dirs::audio_dir());
    add_place(&mut places, "Vidéos", dirs::video_dir());
    places
}

fn add_place(places: &mut Vec<NavigationPlace>, label: &str, path: Option<PathBuf>) {
    if let Some(path) = path.filter(|path| path.is_dir()) {
        if !places.iter().any(|place| place.path == path) {
            places.push(NavigationPlace {
                label: label.to_owned(),
                path,
            });
        }
    }
}

fn is_hidden(name: &str, metadata: Option<&fs::Metadata>) -> bool {
    if name.starts_with('.') {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_some_and(|metadata| metadata.file_attributes() & 0x2 != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

fn drive_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        ('A'..='Z')
            .map(|letter| PathBuf::from(format!("{letter}:\\")))
            .filter(|path| path.is_dir())
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

fn breadcrumbs(path: &Path) -> Vec<(String, PathBuf)> {
    let mut current = PathBuf::new();
    let mut result = Vec::new();
    for component in path.components() {
        current.push(component.as_os_str());
        result.push((
            component.as_os_str().to_string_lossy().into_owned(),
            current.clone(),
        ));
    }
    result
}

impl ExplorerApp {
    fn new(creation_context: &eframe::CreationContext<'_>) -> Self {
        egui_extras::install_image_loaders(&creation_context.egui_ctx);
        let (icon_catalog, icon_error) = match IconCatalog::embedded() {
            Ok(catalog) => (Some(catalog), None),
            Err(error) => (
                None,
                Some(format!(
                    "Impossible de charger le catalogue d’icônes : {error}"
                )),
            ),
        };
        let mut visuals = egui::Visuals::dark();
        visuals.window_fill = BACKGROUND;
        visuals.panel_fill = PANEL;
        visuals.extreme_bg_color = BACKGROUND;
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(38, 38, 38);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(58, 58, 58);
        visuals.selection.bg_fill = Color32::from_rgb(75, 75, 75);
        visuals.widgets.active.bg_fill = ACCENT;
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, BLACK);
        creation_context.egui_ctx.set_visuals(visuals);

        let (current_directory, startup_error) =
            if let Some(home) = dirs::home_dir().filter(|path| path.is_dir()) {
                (home, None)
            } else {
                match env::current_dir() {
                    Ok(path) => (path, None),
                    Err(error) => (
                        PathBuf::from("."),
                        Some(format!(
                            "Impossible de trouver le dossier de départ : {error}"
                        )),
                    ),
                }
            };
        let home_directory = dirs::home_dir()
            .filter(|path| path.is_dir())
            .unwrap_or_else(|| current_directory.clone());
        let location_tabs = ExplorerTabs::new(current_directory.clone());
        let mut app = Self {
            active_tab: AppTab::Explorer,
            right_panel_view: RightPanelView::ItTools,
            task_manager_panel_open: true,
            current_directory,
            home_directory,
            location_tabs,
            entries: Vec::new(),
            icon_catalog,
            places: navigation_places(),
            drives: drive_roots(),
            selected: None,
            preview: None,
            search: String::new(),
            status: None,
            show_hidden: false,
            file_clipboard: None,
            rename_dialog: None,
            delete_confirmation: None,
            new_folder_dialog: None,
            properties_dialog: None,
            git_command: "git status".to_owned(),
            git_task: None,
            git_result: None,
            show_git_output: false,
            view: ExplorerView::Grid,
            sort_mode: SortMode::Name,
            zoom: 1.0,
            pan: Vec2::ZERO,
            hash_task: None,
            hash_result: None,
            it_tool_file: None,
            file_security_task: None,
            file_security_result: None,
            file_security_error: None,
            task_manager: TaskManager::default(),
            processes: Vec::new(),
            process_filter: String::new(),
            process_refresh_task: None,
            process_termination_task: None,
            process_refreshed_at: None,
            process_error: None,
            process_termination_confirmation: None,
        };
        app.refresh();
        if let Some(error) = startup_error.or(icon_error) {
            app.status = Some(error);
        }
        app
    }

    fn refresh(&mut self) {
        let directory = match fs::read_dir(&self.current_directory) {
            Ok(directory) => directory,
            Err(error) => {
                self.entries.clear();
                self.status = Some(format!(
                    "Impossible de lire {} : {error}",
                    self.current_directory.display()
                ));
                return;
            }
        };

        let mut entries = Vec::new();
        let mut errors = Vec::new();
        for result in directory {
            let entry = match result {
                Ok(entry) => entry,
                Err(error) => {
                    errors.push(error.to_string());
                    continue;
                }
            };
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    errors.push(format!("{}: {error}", entry.path().display()));
                    continue;
                }
            };
            let metadata = match entry.metadata() {
                Ok(metadata) => Some(metadata),
                Err(error) => {
                    errors.push(format!("{}: {error}", entry.path().display()));
                    None
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let is_hidden = is_hidden(&name, metadata.as_ref());
            let modified = match metadata.as_ref() {
                Some(metadata) => match metadata.modified() {
                    Ok(modified) => Some(modified),
                    Err(error) => {
                        errors.push(format!("{}: {error}", path.display()));
                        None
                    }
                },
                None => None,
            };
            let created = metadata
                .as_ref()
                .and_then(|metadata| metadata.created().ok());
            let is_readonly = metadata
                .as_ref()
                .map(|metadata| metadata.permissions().readonly())
                .unwrap_or(false);
            entries.push(ExplorerEntry {
                path,
                name,
                is_directory: metadata
                    .as_ref()
                    .map(|metadata| metadata.is_dir())
                    .unwrap_or_else(|| file_type.is_dir()),
                is_hidden,
                is_readonly,
                size: metadata.map(|metadata| metadata.len()),
                modified,
                created,
            });
        }

        entries.sort_by_key(|entry| (!entry.is_directory, entry.name.to_lowercase()));
        let count = entries.len();
        self.entries = entries;
        self.status = Some(if errors.is_empty() {
            format!("{count} éléments")
        } else {
            format!(
                "{count} éléments ; {} erreurs ({})",
                errors.len(),
                errors[0]
            )
        });
    }

    fn navigate(&mut self, path: PathBuf) {
        match path.canonicalize() {
            Ok(path) if path.is_dir() => {
                if path != self.current_directory {
                    self.location_tabs.navigate(path.clone());
                    self.set_directory(path);
                }
            }
            Ok(_) => {
                self.status = Some(format!(
                    "Ce chemin n’est pas un dossier : {}",
                    path.display()
                ))
            }
            Err(error) => self.status = Some(format!("Impossible d’ouvrir le dossier : {error}")),
        }
    }

    fn go_back(&mut self) {
        if let Some(result) = self.location_tabs.go_back(Path::is_dir) {
            match result {
                Ok(path) => self.set_directory(path),
                Err(path) => {
                    self.status = Some(format!("Le dossier n’existe plus : {}", path.display()));
                }
            }
        }
    }

    fn go_forward(&mut self) {
        if let Some(result) = self.location_tabs.go_forward(Path::is_dir) {
            match result {
                Ok(path) => self.set_directory(path),
                Err(path) => {
                    self.status = Some(format!("Le dossier n’existe plus : {}", path.display()));
                }
            }
        }
    }

    fn set_directory(&mut self, path: PathBuf) {
        self.current_directory = path;
        self.selected = None;
        self.preview = None;
        self.search.clear();
        self.zoom = 1.0;
        self.pan = Vec2::ZERO;
        self.refresh();
    }

    fn apply_location_tab_action(&mut self, action: ExplorerTabAction) {
        let path = match action {
            ExplorerTabAction::Activate(index) => self.location_tabs.activate(index),
            ExplorerTabAction::Add => Some(self.location_tabs.add(self.home_directory.clone())),
            ExplorerTabAction::Close(index) => {
                self.location_tabs.close(index, &self.home_directory)
            }
        };
        if let Some(path) = path {
            if path != self.current_directory {
                self.set_directory(path);
            }
        }
    }

    fn select_path(&mut self, path: PathBuf) {
        if self.selected.as_ref() != Some(&path) {
            self.preview = None;
        }
        self.selected = Some(path);
    }

    fn open_file(&mut self, path: PathBuf) {
        match open_path(&path) {
            Ok(()) => self.status = Some(format!("Ouverture de {}", path.display())),
            Err(error) => {
                self.status = Some(format!("Impossible d’ouvrir {} : {error}", path.display()))
            }
        }
    }

    fn load_preview(&mut self, path: PathBuf) {
        match read_text_preview(&path) {
            Ok((text, truncated)) => {
                self.preview = Some(TextPreview {
                    path,
                    text,
                    truncated,
                });
            }
            Err(error) => {
                self.preview = None;
                self.status = Some(format!("Impossible de lire l’aperçu : {error}"));
            }
        }
    }

    fn start_hash(&mut self, path: PathBuf) -> std::io::Result<()> {
        let (sender, result) = mpsc::channel();
        let worker_path = path.clone();
        std::thread::Builder::new()
            .name("file-sha256".to_owned())
            .spawn(move || {
                let result = sha256_file(&worker_path).map_err(|error| error.to_string());
                let _ = sender.send(result);
            })?;
        let task_id = self
            .task_manager
            .start(TaskKind::Sha256, path.display().to_string());
        self.hash_result = None;
        self.status = Some(format!("Calcul SHA-256 : {}", path.display()));
        self.hash_task = Some(HashTask {
            task_id,
            path,
            result,
        });
        Ok(())
    }

    fn poll_hash(&mut self, context: &egui::Context) {
        let result = match self.hash_task.as_ref() {
            Some(task) => task.result.try_recv(),
            None => return,
        };
        match result {
            Ok(result) => {
                if let Some(task) = self.hash_task.take() {
                    match result {
                        Ok(hash) => {
                            self.status =
                                Some(format!("SHA-256 calculé : {}", task.path.display()));
                            self.hash_result = Some((task.path, hash));
                            self.finish_background_task(task.task_id, Ok(()));
                        }
                        Err(error) => {
                            self.status =
                                Some(format!("Impossible de calculer le SHA-256 : {error}"));
                            self.finish_background_task(task.task_id, Err(error));
                        }
                    }
                }
            }
            Err(TryRecvError::Empty) => {
                context.request_repaint_after(std::time::Duration::from_millis(100));
            }
            Err(TryRecvError::Disconnected) => {
                if let Some(task) = self.hash_task.take() {
                    let error = format!(
                        "Le calcul SHA-256 s’est interrompu : {}",
                        task.path.display()
                    );
                    self.status = Some(error.clone());
                    self.finish_background_task(task.task_id, Err(error));
                }
            }
        }
    }

    fn start_file_security_task(&mut self, request: FileSecurityRequest) -> io::Result<()> {
        if self.file_security_task.is_some() {
            return Err(io::Error::other(
                "Une opération de sécurité de fichier est déjà en cours.",
            ));
        }

        let operation = request.operation;
        let source = request.source;
        let destination = request.destination;
        let (sender, result) = mpsc::channel();
        let worker_source = source.clone();
        let worker_destination = destination.clone();
        std::thread::Builder::new()
            .name("file-security".to_owned())
            .spawn(move || {
                let result = match operation {
                    FileSecurityOperation::Analyze => security_tools::analyze_file(&worker_source)
                        .map(FileSecurityOutput::Analysis)
                        .map_err(|error| error.to_string()),
                    FileSecurityOperation::Encrypt => worker_destination
                        .as_deref()
                        .ok_or_else(|| "Destination de chiffrement manquante.".to_owned())
                        .and_then(|path| {
                            security_tools::encrypt_file(&worker_source, path)
                                .map(|()| FileSecurityOutput::FileOperation)
                        }),
                    FileSecurityOperation::Decrypt => worker_destination
                        .as_deref()
                        .ok_or_else(|| "Destination de déchiffrement manquante.".to_owned())
                        .and_then(|path| {
                            security_tools::decrypt_file(&worker_source, path)
                                .map(|()| FileSecurityOutput::FileOperation)
                        }),
                };
                let _ = sender.send(result);
            })?;

        let kind = match operation {
            FileSecurityOperation::Analyze => TaskKind::FileSecurityAnalysis,
            FileSecurityOperation::Encrypt => TaskKind::FileEncryption,
            FileSecurityOperation::Decrypt => TaskKind::FileDecryption,
        };
        let task_id = self.task_manager.start(kind, source.display().to_string());
        self.file_security_error = None;
        self.status = Some(match operation {
            FileSecurityOperation::Analyze => {
                format!("Analyse du fichier : {}", source.display())
            }
            FileSecurityOperation::Encrypt => {
                format!("Chiffrement du fichier : {}", source.display())
            }
            FileSecurityOperation::Decrypt => {
                format!("Déchiffrement du fichier : {}", source.display())
            }
        });
        self.file_security_task = Some(FileSecurityTask {
            task_id,
            operation,
            source,
            destination,
            result,
        });
        Ok(())
    }

    fn poll_file_security_task(&mut self, context: &egui::Context) {
        let result = self
            .file_security_task
            .as_ref()
            .map(|task| task.result.try_recv());
        match result {
            Some(Ok(result)) => {
                if let Some(task) = self.file_security_task.take() {
                    match result {
                        Ok(FileSecurityOutput::Analysis(analysis)) => {
                            self.file_security_result = Some((task.source.clone(), analysis));
                            self.file_security_error = None;
                            self.status =
                                Some(format!("Analyse terminée : {}", task.source.display()));
                            self.finish_background_task(task.task_id, Ok(()));
                        }
                        Ok(FileSecurityOutput::FileOperation) => {
                            self.file_security_error = None;
                            let destination = task
                                .destination
                                .as_deref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "destination inconnue".to_owned());
                            self.status = Some(format!(
                                "{} : {}",
                                match task.operation {
                                    FileSecurityOperation::Encrypt => "Copie chiffrée créée",
                                    FileSecurityOperation::Decrypt => "Copie déchiffrée créée",
                                    FileSecurityOperation::Analyze => "Analyse terminée",
                                },
                                destination
                            ));
                            self.finish_background_task(task.task_id, Ok(()));
                        }
                        Err(error) => {
                            self.file_security_error = Some(error.clone());
                            self.status = Some(format!(
                                "Opération de sécurité impossible pour {} : {error}",
                                task.source.display()
                            ));
                            self.finish_background_task(task.task_id, Err(error));
                        }
                    }
                }
            }
            Some(Err(TryRecvError::Empty)) => {
                context.request_repaint_after(std::time::Duration::from_millis(150));
            }
            Some(Err(TryRecvError::Disconnected)) => {
                if let Some(task) = self.file_security_task.take() {
                    let error = format!(
                        "L’opération de sécurité s’est interrompue : {}",
                        task.source.display()
                    );
                    self.file_security_error = Some(error.clone());
                    self.status = Some(error.clone());
                    self.finish_background_task(task.task_id, Err(error));
                }
            }
            None => {}
        }
    }

    fn finish_background_task(&mut self, task_id: u64, result: Result<(), String>) {
        if let Err(error) = self.task_manager.finish(task_id, result) {
            self.status = Some(format!("Impossible d’actualiser les tâches : {error}"));
        }
    }

    fn start_git(&mut self, command: String) -> Result<(), String> {
        let arguments = parse_git_command(&command)?;
        let (sender, result) = mpsc::channel();
        let directory = self.current_directory.clone();
        let worker_command = command.clone();
        std::thread::Builder::new()
            .name("git-command".to_owned())
            .spawn(move || {
                let result = run_git_command(&worker_command, &directory, &arguments);
                let _ = sender.send(result);
            })
            .map_err(|error| format!("Impossible de démarrer la commande Git : {error}"))?;

        let task_id = self
            .task_manager
            .start(TaskKind::GitCommand, command.clone());
        self.git_result = None;
        self.show_git_output = false;
        self.status = Some(format!("Exécution de « {command} »…"));
        self.git_task = Some(GitTask {
            task_id,
            command,
            result,
        });
        Ok(())
    }

    fn poll_git(&mut self, context: &egui::Context) {
        let result = match self.git_task.as_ref() {
            Some(task) => task.result.try_recv(),
            None => return,
        };
        match result {
            Ok(result) => {
                let Some(task) = self.git_task.take() else {
                    let error = "Résultat Git reçu sans tâche suivie".to_owned();
                    self.status = Some(error.clone());
                    self.git_result = Some(GitCommandOutput {
                        command: self.git_command.clone(),
                        output: error,
                        succeeded: false,
                        exit_code: None,
                    });
                    self.show_git_output = true;
                    return;
                };
                let task_id = task.task_id;
                let command = task.command;
                match result {
                    Ok(output) => {
                        if output.succeeded {
                            self.refresh();
                        }
                        let task_result = if output.succeeded {
                            Ok(())
                        } else {
                            Err(format!(
                                "La commande Git a échoué (code {}).",
                                output
                                    .exit_code
                                    .map_or_else(|| "inconnu".to_owned(), |code| code.to_string())
                            ))
                        };
                        self.status = Some(if output.succeeded {
                            format!("Commande Git terminée : {}", output.command)
                        } else {
                            format!(
                                "Commande Git en échec (code {}) : {}",
                                output
                                    .exit_code
                                    .map_or_else(|| "inconnu".to_owned(), |code| code.to_string()),
                                output.command
                            )
                        });
                        self.git_result = Some(output);
                        self.finish_background_task(task_id, task_result);
                    }
                    Err(error) => {
                        self.status = Some(error.clone());
                        self.git_result = Some(GitCommandOutput {
                            command,
                            output: error.clone(),
                            succeeded: false,
                            exit_code: None,
                        });
                        self.finish_background_task(task_id, Err(error));
                    }
                }
                self.show_git_output = true;
            }
            Err(TryRecvError::Empty) => {
                context.request_repaint_after(std::time::Duration::from_millis(100));
            }
            Err(TryRecvError::Disconnected) => {
                let Some(task) = self.git_task.take() else {
                    self.status =
                        Some("La tâche Git a été déconnectée sans suivi actif.".to_owned());
                    return;
                };
                let error = "Le processus Git s’est interrompu sans résultat".to_owned();
                self.status = Some(error.clone());
                self.git_result = Some(GitCommandOutput {
                    command: task.command,
                    output: error.clone(),
                    succeeded: false,
                    exit_code: None,
                });
                self.finish_background_task(task.task_id, Err(error));
                self.show_git_output = true;
            }
        }
    }

    fn start_process_refresh(&mut self) -> io::Result<()> {
        if self.process_refresh_task.is_some() {
            return Ok(());
        }

        let (sender, result) = mpsc::channel();
        std::thread::Builder::new()
            .name("process-refresh".to_owned())
            .spawn(move || {
                let _ = sender.send(list_processes());
            })?;
        let task_id = self
            .task_manager
            .start(TaskKind::ProcessRefresh, "Liste des processus".to_owned());
        self.process_error = None;
        self.status = Some("Actualisation des processus Windows…".to_owned());
        self.process_refresh_task = Some(ProcessRefreshTask { task_id, result });
        Ok(())
    }

    fn start_process_termination(&mut self, process: ProcessInfo) -> io::Result<()> {
        if self.process_termination_task.is_some() {
            return Err(io::Error::other("Un arrêt de processus est déjà en cours."));
        }
        if self.process_refresh_task.is_some() {
            return Err(io::Error::other(
                "Attendez la fin du rafraîchissement avant d’arrêter un processus.",
            ));
        }
        if !is_terminable(&process) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Ce processus système ou l’application elle-même est protégé.",
            ));
        }

        let (sender, result) = mpsc::channel();
        let worker_process = process.clone();
        std::thread::Builder::new()
            .name("process-termination".to_owned())
            .spawn(move || {
                let _ = sender.send(terminate_process(&worker_process));
            })?;
        let task_id = self.task_manager.start(
            TaskKind::ProcessTermination,
            format!("{} (PID {})", process.name, process.pid),
        );
        self.status = Some(format!(
            "Demande d’arrêt envoyée pour {} (PID {})",
            process.name, process.pid
        ));
        self.process_termination_task = Some(ProcessTerminationTask {
            task_id,
            process,
            result,
        });
        Ok(())
    }

    fn poll_process_tasks(&mut self, context: &egui::Context) {
        let refresh_result = self
            .process_refresh_task
            .as_ref()
            .map(|task| task.result.try_recv());
        match refresh_result {
            Some(Ok(result)) => {
                if let Some(task) = self.process_refresh_task.take() {
                    match result {
                        Ok(processes) => {
                            self.processes = processes;
                            self.process_refreshed_at = Some(SystemTime::now());
                            self.process_error = None;
                            self.status =
                                Some(format!("{} processus chargés", self.processes.len()));
                            self.finish_background_task(task.task_id, Ok(()));
                        }
                        Err(error) => {
                            self.process_error = Some(error.clone());
                            self.status =
                                Some(format!("Impossible de lister les processus : {error}"));
                            self.finish_background_task(task.task_id, Err(error));
                        }
                    }
                }
            }
            Some(Err(TryRecvError::Empty)) => {
                context.request_repaint_after(std::time::Duration::from_millis(150));
            }
            Some(Err(TryRecvError::Disconnected)) => {
                if let Some(task) = self.process_refresh_task.take() {
                    let error = "Le rafraîchissement des processus s’est interrompu.".to_owned();
                    self.process_error = Some(error.clone());
                    self.status = Some(error.clone());
                    self.finish_background_task(task.task_id, Err(error));
                }
            }
            None => {}
        }

        let termination_result = self
            .process_termination_task
            .as_ref()
            .map(|task| task.result.try_recv());
        match termination_result {
            Some(Ok(result)) => {
                if let Some(task) = self.process_termination_task.take() {
                    match result {
                        Ok(()) => {
                            self.status = Some(format!(
                                "Processus arrêté : {} (PID {})",
                                task.process.name, task.process.pid
                            ));
                            self.finish_background_task(task.task_id, Ok(()));
                            if let Err(error) = self.start_process_refresh() {
                                self.process_error = Some(error.to_string());
                                self.status = Some(format!(
                                    "Processus arrêté, mais impossible d’actualiser la liste : {error}"
                                ));
                            }
                        }
                        Err(error) => {
                            self.process_error = Some(error.clone());
                            self.status = Some(format!(
                                "Impossible d’arrêter {} (PID {}) : {error}",
                                task.process.name, task.process.pid
                            ));
                            self.finish_background_task(task.task_id, Err(error));
                        }
                    }
                }
            }
            Some(Err(TryRecvError::Empty)) => {
                context.request_repaint_after(std::time::Duration::from_millis(150));
            }
            Some(Err(TryRecvError::Disconnected)) => {
                if let Some(task) = self.process_termination_task.take() {
                    let error = "La demande d’arrêt du processus s’est interrompue.".to_owned();
                    self.process_error = Some(error.clone());
                    self.status = Some(error.clone());
                    self.finish_background_task(task.task_id, Err(error));
                }
            }
            None => {}
        }
    }

    fn draw_it_tools(
        &mut self,
        ui: &mut egui::Ui,
        hash_requested: &mut Option<PathBuf>,
        file_security_requested: &mut Option<FileSecurityRequest>,
    ) {
        ui.add_space(18.0);
        ui.heading("Outils IT");
        ui.label(
            egui::RichText::new("Des utilitaires extensibles, regroupés dans un espace dédié.")
                .color(MUTED),
        );
        ui.add_space(16.0);

        let selected_file = self
            .selected
            .as_ref()
            .and_then(|path| self.entries.iter().find(|entry| &entry.path == path))
            .filter(|entry| !entry.is_directory)
            .map(|entry| entry.path.clone());

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Empreinte SHA-256");
            ui.label("Calcule l’empreinte d’un fichier en arrière-plan.");

            let current_file = self.it_tool_file.clone().or_else(|| selected_file.clone());
            if let Some(path) = current_file.as_ref() {
                ui.add_space(6.0);
                ui.label(egui::RichText::new(path.display().to_string()).small());
            } else {
                ui.add_space(6.0);
                ui.label(egui::RichText::new("Aucun fichier sélectionné").color(MUTED));
            }

            ui.horizontal(|ui| {
                if ui.button("Choisir un fichier…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_directory(&self.current_directory)
                        .pick_file()
                    {
                        self.it_tool_file = Some(path);
                    }
                }
                if let Some(path) = selected_file.as_ref() {
                    if ui.button("Utiliser la sélection").clicked() {
                        self.it_tool_file = Some(path.clone());
                    }
                }
            });

            let target_file = self.it_tool_file.clone().or(selected_file.clone());
            let can_start = target_file.is_some() && self.hash_task.is_none();
            if ui
                .add_enabled(can_start, egui::Button::new("Calculer le SHA-256"))
                .clicked()
            {
                *hash_requested = target_file.clone();
            }

            if self
                .hash_task
                .as_ref()
                .is_some_and(|task| Some(&task.path) == target_file.as_ref())
            {
                ui.label(egui::RichText::new("Calcul en cours…").color(MUTED));
            }

            if let Some((path, hash)) = self
                .hash_result
                .as_ref()
                .filter(|(path, _)| Some(path) == target_file.as_ref())
            {
                ui.add_space(8.0);
                ui.label(egui::RichText::new("Résultat SHA-256").small().color(MUTED));
                ui.monospace(hash);
                if ui.button("Copier le hash").clicked() {
                    ui.ctx().copy_text(hash.clone());
                    self.status = Some(format!("SHA-256 copié : {}", path.display()));
                }
            }
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Sécurité des fichiers");
            ui.label(
                egui::RichText::new(
                    "Analyse statique, sans exécuter le fichier. L’entropie seule ne permet pas de conclure qu’un fichier est malveillant.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);

            let target_file = self.it_tool_file.clone().or(selected_file);
            let operation_available = target_file.is_some() && self.file_security_task.is_none();
            if let Some(path) = target_file.as_ref() {
                ui.label(egui::RichText::new(path.display().to_string()).small());
            } else {
                ui.label(egui::RichText::new("Choisissez un fichier à analyser.").color(MUTED));
            }

            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        operation_available,
                        egui::Button::new("Analyser le fichier"),
                    )
                    .clicked()
                {
                    if let Some(source) = target_file.clone() {
                        *file_security_requested = Some(FileSecurityRequest {
                            operation: FileSecurityOperation::Analyze,
                            source,
                            destination: None,
                        });
                    }
                }

                if cfg!(windows) {
                    if ui
                        .add_enabled(
                            operation_available,
                            egui::Button::new("Chiffrer une copie…"),
                        )
                        .clicked()
                    {
                        if let Some(source) = target_file.clone() {
                            let file_name = security_output_name(&source, true);
                            if let Some(destination) = rfd::FileDialog::new()
                                .set_directory(
                                    source
                                        .parent()
                                        .unwrap_or(&self.current_directory),
                                )
                                .set_file_name(&file_name)
                                .save_file()
                            {
                                *file_security_requested = Some(FileSecurityRequest {
                                    operation: FileSecurityOperation::Encrypt,
                                    source,
                                    destination: Some(destination),
                                });
                            }
                        }
                    }
                    if ui
                        .add_enabled(
                            operation_available,
                            egui::Button::new("Déchiffrer une copie…"),
                        )
                        .clicked()
                    {
                        if let Some(source) = target_file.clone() {
                            let file_name = security_output_name(&source, false);
                            if let Some(destination) = rfd::FileDialog::new()
                                .set_directory(
                                    source
                                        .parent()
                                        .unwrap_or(&self.current_directory),
                                )
                                .set_file_name(&file_name)
                                .save_file()
                            {
                                *file_security_requested = Some(FileSecurityRequest {
                                    operation: FileSecurityOperation::Decrypt,
                                    source,
                                    destination: Some(destination),
                                });
                            }
                        }
                    }
                } else {
                    ui.label(
                        egui::RichText::new("Le chiffrement DPAPI nécessite Windows.")
                            .small()
                            .color(MUTED),
                    );
                }
            });

            if self.file_security_task.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Opération de sécurité en cours…");
                });
            }
            if let Some(error) = &self.file_security_error {
                ui.label(egui::RichText::new(error).color(Color32::from_rgb(235, 125, 125)));
            }
            if let Some((path, report)) = self
                .file_security_result
                .as_ref()
                .filter(|(path, _)| Some(path) == target_file.as_ref())
            {
                ui.separator();
                ui.label(format!("Type détecté : {}", report.detected_type));
                if let Some(details) = &report.binary_details {
                    ui.label(details);
                }
                ui.label(format!("Taille : {}", format_size(report.size_bytes)));
                ui.label(format!(
                    "Attributs : {} · {}",
                    if report.is_hidden { "caché" } else { "visible" },
                    if report.is_readonly {
                        "lecture seule"
                    } else {
                        "modifiable"
                    }
                ));
                if let Some(created_at) = report.created_at {
                    ui.label(format!("Créé : {}", format_modified(created_at)));
                }
                if let Some(modified_at) = report.modified_at {
                    ui.label(format!("Modifié : {}", format_modified(modified_at)));
                }
                ui.label(format!(
                    "Entropie : {:.2} bits/octet",
                    report.entropy_bits_per_byte
                ));
                ui.label(egui::RichText::new("SHA-256").small().color(MUTED));
                ui.monospace(&report.sha256);
                if ui.button("Copier le SHA-256").clicked() {
                    ui.ctx().copy_text(report.sha256.clone());
                    self.status = Some(format!("SHA-256 copié : {}", path.display()));
                }
            }
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Le chiffrement DPAPI (fichiers jusqu’à 256 Mo) est lié à ce compte Windows et ne crée pas de mot de passe exportable. L’original est conservé ; les destinations existantes ne sont jamais écrasées.",
                )
                .small()
                .color(MUTED),
            );
        });

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.collapsing("Références : outils spécialisés", |ui| {
                ui.label(
                    egui::RichText::new(
                        "Liens de référence uniquement : ces outils ne sont ni installés ni exécutés par l’application.",
                    )
                    .small()
                    .color(MUTED),
                );
                for category in SECURITY_TOOL_CATEGORIES {
                    ui.collapsing(category.name, |ui| {
                        for tool in category.tools {
                            ui.horizontal_wrapped(|ui| {
                                if let Some(url) = tool.url {
                                    ui.hyperlink_to(tool.name, url);
                                } else {
                                    ui.strong(tool.name);
                                }
                                ui.label(tool.purpose);
                            });
                            if let Some(note) = tool.note {
                                ui.label(
                                    egui::RichText::new(note)
                                        .small()
                                        .color(MUTED),
                                );
                            }
                            ui.add_space(4.0);
                        }
                    });
                }
            });
        });
    }

    fn draw_task_manager(
        &mut self,
        ui: &mut egui::Ui,
        refresh_requested: &mut bool,
        terminate_requested: &mut Option<ProcessInfo>,
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (label, value) in [
                    ("PROCESSUS", self.processes.len()),
                    ("TÂCHES ACTIVES", self.task_manager.running_count()),
                    ("HISTORIQUE", self.task_manager.finished_count()),
                ] {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_min_width(126.0);
                        ui.label(egui::RichText::new(label).small().color(MUTED));
                        ui.label(
                            egui::RichText::new(value.to_string())
                                .size(18.0)
                                .strong()
                                .color(TEXT),
                        );
                    });
                }
            });
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.heading("Processus Windows");
                if ui
                    .add_enabled(
                        self.process_refresh_task.is_none()
                            && self.process_termination_task.is_none(),
                        egui::Button::new("Actualiser"),
                    )
                    .clicked()
                {
                    *refresh_requested = true;
                }
                if let Some(refreshed_at) = self.process_refreshed_at {
                    ui.label(
                        egui::RichText::new(format!("Actualisé {}", format_modified(refreshed_at)))
                            .small()
                            .color(MUTED),
                    );
                }
            });
            if self.process_refresh_task.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Chargement de la liste des processus…");
                });
            }
            if let Some(task) = &self.process_termination_task {
                ui.label(format!(
                    "Arrêt en cours : {} (PID {})",
                    task.process.name, task.process.pid
                ));
            }
            if let Some(error) = &self.process_error {
                ui.label(egui::RichText::new(error).color(Color32::from_rgb(235, 125, 125)));
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.process_filter)
                    .hint_text("Filtrer par nom ou PID")
                    .desired_width(300.0),
            );

            let query = self.process_filter.trim().to_lowercase();
            let processes: Vec<_> = self
                .processes
                .iter()
                .filter(|process| {
                    query.is_empty()
                        || process.name.to_lowercase().contains(&query)
                        || process.pid.to_string().contains(&query)
                })
                .collect();
            ui.label(
                egui::RichText::new(format!(
                    "{} sur {} processus",
                    processes.len(),
                    self.processes.len()
                ))
                .small()
                .color(MUTED),
            );
            egui::Frame::group(ui.style()).show(ui, |ui| {
                if self.processes.is_empty() && self.process_refresh_task.is_none() {
                    ui.label("Cliquez sur Actualiser pour charger les processus.");
                } else if processes.is_empty() && self.process_refresh_task.is_none() {
                    ui.label("Aucun processus ne correspond au filtre.");
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(340.0)
                        .show(ui, |ui| {
                            egui::Grid::new("process-list")
                                .striped(true)
                                .min_col_width(72.0)
                                .show(ui, |ui| {
                                    ui.strong("Nom");
                                    ui.strong("PID");
                                    ui.strong("Mémoire");
                                    ui.strong("Action");
                                    ui.end_row();

                                    for process in processes {
                                        ui.label(&process.name);
                                        ui.monospace(process.pid.to_string());
                                        ui.label(
                                            process
                                                .memory_bytes
                                                .map(format_size)
                                                .unwrap_or_else(|| "Indisponible".to_owned()),
                                        );
                                        if is_terminable(process) {
                                            if ui
                                                .add_enabled(
                                                    self.process_termination_task.is_none()
                                                        && self.process_refresh_task.is_none(),
                                                    egui::Button::new("Terminer…"),
                                                )
                                                .clicked()
                                            {
                                                *terminate_requested = Some(process.clone());
                                            }
                                        } else {
                                            ui.label(
                                                egui::RichText::new(
                                                    if process.creation_time.is_some() {
                                                        "Protégé"
                                                    } else {
                                                        "Non vérifiable"
                                                    },
                                                )
                                                .small()
                                                .color(MUTED),
                                            );
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });

            ui.add_space(12.0);
            let finished_count = self.task_manager.finished_count();
            let mut clear_history = false;
            ui.collapsing(
                format!(
                    "Tâches de fond de l’application — {} en cours",
                    self.task_manager.running_count()
                ),
                |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        clear_history = ui
                            .add_enabled(
                                finished_count > 0,
                                egui::Button::new("Effacer l’historique"),
                            )
                            .clicked();
                    });
                    if clear_history {
                        self.task_manager.clear_finished();
                        self.hash_result = None;
                        self.git_result = None;
                        self.show_git_output = false;
                        self.status = Some("Historique des tâches effacé".to_owned());
                    }
                    let records: Vec<_> = self.task_manager.records().cloned().collect();
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        if records.is_empty() {
                            ui.label(egui::RichText::new("Aucune tâche enregistrée").color(MUTED));
                        }
                        for task in &records {
                            let status_color = match task.status {
                                TaskStatus::Running => ACCENT,
                                TaskStatus::Completed => Color32::from_rgb(145, 210, 155),
                                TaskStatus::Failed => Color32::from_rgb(235, 125, 125),
                            };
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.strong(format!(
                                        "#{} · {} — {}",
                                        task.id,
                                        task.kind.label(),
                                        task.description
                                    ));
                                    ui.label(
                                        egui::RichText::new(task.status.label())
                                            .color(status_color),
                                    );
                                });
                                ui.label(format!("Démarrée {}", format_modified(task.started_at)));
                                if let Some(finished_at) = task.finished_at {
                                    ui.label(format!("Terminée {}", format_modified(finished_at)));
                                }
                                if let Some(error) = &task.error {
                                    ui.label(egui::RichText::new(error).color(status_color));
                                }
                            });
                            ui.add_space(6.0);
                        }
                    });

                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.heading("Derniers résultats");
                        let mut has_result = false;
                        if let Some((path, hash)) = &self.hash_result {
                            has_result = true;
                            ui.label(format!("SHA-256 — {}", path.display()));
                            ui.monospace(hash);
                            if ui.button("Copier le hash").clicked() {
                                ui.ctx().copy_text(hash.clone());
                                self.status = Some(format!("SHA-256 copié : {}", path.display()));
                            }
                        }
                        if let Some(result) = &self.git_result {
                            has_result = true;
                            ui.separator();
                            ui.label(format!(
                                "Git — {} ({})",
                                result.command,
                                if result.succeeded {
                                    "terminé"
                                } else {
                                    "échec"
                                }
                            ));
                            if ui.button("Afficher la sortie Git").clicked() {
                                self.show_git_output = true;
                            }
                        }
                        if !has_result {
                            ui.label(egui::RichText::new("Aucun résultat disponible").color(MUTED));
                        }
                    });
                },
            );
        });
    }

    fn visible_entry_indices(&self) -> Vec<usize> {
        let query = self.search.trim().to_lowercase();
        let mut indices: Vec<_> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                ((!entry.is_hidden || self.show_hidden)
                    && (query.is_empty() || entry.name.to_lowercase().contains(&query)))
                .then_some(index)
            })
            .collect();
        indices.sort_by(|left, right| {
            let left = &self.entries[*left];
            let right = &self.entries[*right];
            left.is_directory
                .cmp(&right.is_directory)
                .reverse()
                .then_with(|| match self.sort_mode {
                    SortMode::Name => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
                    SortMode::Type => file_type_label(left)
                        .to_lowercase()
                        .cmp(&file_type_label(right).to_lowercase())
                        .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase())),
                    SortMode::Size => left
                        .size
                        .cmp(&right.size)
                        .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase())),
                    SortMode::Modified => right
                        .modified
                        .cmp(&left.modified)
                        .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase())),
                })
        });
        indices
    }
}

impl eframe::App for ExplorerApp {
    fn update(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_hash(context);
        self.poll_file_security_task(context);
        self.poll_git(context);
        self.poll_process_tasks(context);

        egui::TopBottomPanel::top("brand-header").show(context, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                draw_filexity_logo(ui);
                ui.label(
                    egui::RichText::new("Filexity")
                        .strong()
                        .size(19.0)
                        .color(TEXT),
                );
                ui.separator();
                ui.label(egui::RichText::new("FILE SYSTEM HUB").small().color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("FILES  ·  SECURITY  ·  SYSTEM")
                            .small()
                            .color(MUTED),
                    );
                });
            });
            ui.add_space(3.0);
        });

        let mut app_tab_action = None;
        egui::TopBottomPanel::top("app-tabs").show(context, |ui| {
            app_tab_action = draw_tab_bar(ui, &mut self.active_tab);
        });
        match app_tab_action {
            Some(AppTab::Explorer) => self.right_panel_view = RightPanelView::Details,
            Some(AppTab::ItTools) => self.right_panel_view = RightPanelView::ItTools,
            Some(AppTab::TaskManager) => self.task_manager_panel_open = true,
            None => {}
        }

        let mut location_tab_action = None;
        egui::TopBottomPanel::top("explorer-location-tabs").show(context, |ui| {
            location_tab_action =
                draw_explorer_tab_bar(ui, &self.location_tabs, &self.home_directory);
        });
        if let Some(action) = location_tab_action {
            self.apply_location_tab_action(action);
        }
        let mut navigate_to = None;
        let mut open_file = None;
        let mut preview_requested = None;
        let mut hash_requested = None;
        let mut file_security_requested = None;
        let mut hash_copy = None;
        let mut git_requested = None;
        let mut git_focused = false;
        let mut file_actions = FileContextActions::default();
        let mut selected_from_list = None;
        let mut selected_from_cloud = None;
        let mut move_requested = None;
        let mut process_refresh_requested = false;
        let mut process_to_confirm = None;
        let mut go_back = false;
        let mut go_forward = false;
        let mut search_focused = false;
        let can_paste = self.file_clipboard.is_some();

        let (
            back_shortcut,
            forward_shortcut,
            parent_shortcut,
            refresh_shortcut,
            clear_search,
            open_selected,
            copy_selected,
            cut_selected,
            paste_selected,
            rename_selected,
            delete_selected,
        ) = context.input(|input| {
            (
                input.modifiers.alt && input.key_pressed(egui::Key::ArrowLeft),
                input.modifiers.alt && input.key_pressed(egui::Key::ArrowRight),
                input.modifiers.alt && input.key_pressed(egui::Key::ArrowUp),
                input.key_pressed(egui::Key::F5)
                    || (input.modifiers.ctrl && input.key_pressed(egui::Key::R)),
                input.key_pressed(egui::Key::Escape),
                input.key_pressed(egui::Key::Enter),
                input.modifiers.ctrl && input.key_pressed(egui::Key::C),
                input.modifiers.ctrl && input.key_pressed(egui::Key::X),
                input.modifiers.ctrl && input.key_pressed(egui::Key::V),
                input.key_pressed(egui::Key::F2),
                input.key_pressed(egui::Key::Delete),
            )
        });
        if back_shortcut {
            self.go_back();
        }
        if forward_shortcut {
            self.go_forward();
        }
        if parent_shortcut {
            if let Some(parent) = self.current_directory.parent() {
                navigate_to = Some(parent.to_path_buf());
            }
        }
        if refresh_shortcut {
            self.refresh();
        }
        if clear_search && !self.search.is_empty() {
            self.search.clear();
        }
        let dropped_path = context.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .find_map(|file| file.path.clone())
        });
        if let Some(path) = dropped_path {
            if path.is_dir() {
                navigate_to = Some(path);
            } else {
                open_file = Some(path);
            }
        }
        let external_file_hovered = context.input(|input| !input.raw.hovered_files.is_empty());

        let git_running = self.git_task.is_some();
        egui::TopBottomPanel::top("toolbar").show(context, |ui| {
            ui.horizontal(|ui| {
                if navigation_button(
                    ui,
                    self.location_tabs.can_go_back(),
                    "previous",
                    NAV_PREVIOUS_ICON,
                    "Précédent",
                )
                .on_hover_text("Revenir au dossier précédent")
                .clicked()
                {
                    go_back = true;
                }
                if navigation_button(
                    ui,
                    self.location_tabs.can_go_forward(),
                    "next",
                    NAV_NEXT_ICON,
                    "Suivant",
                )
                .on_hover_text("Aller au dossier suivant")
                .clicked()
                {
                    go_forward = true;
                }
                let parent = self.current_directory.parent().map(Path::to_path_buf);
                if navigation_button(ui, parent.is_some(), "parent", NAV_PARENT_ICON, "Parent")
                    .on_hover_text("Ouvrir le dossier parent")
                    .clicked()
                {
                    navigate_to = parent;
                }
                if ui.button("Actualiser").clicked() {
                    self.refresh();
                }
                if ui.button("Choisir un dossier").clicked() {
                    if let Some(folder) = rfd::FileDialog::new()
                        .set_directory(&self.current_directory)
                        .pick_folder()
                    {
                        navigate_to = Some(folder);
                    }
                }
                ui.separator();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Rechercher ici")
                            .desired_width(190.0),
                    );
                    search_focused = response.has_focus();
                    ui.label(egui::RichText::new("RECHERCHE").small().color(MUTED));
                });
            });
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("GIT").small().color(MUTED));
                let command_response = ui.add(
                    egui::TextEdit::singleline(&mut self.git_command)
                        .hint_text("git status, git clone …")
                        .desired_width(420.0)
                        .interactive(!git_running),
                );
                git_focused = command_response.has_focus();
                let submit = command_response.lost_focus()
                    && ui.input(|input| input.key_pressed(egui::Key::Enter));
                let run_clicked = ui
                    .add_enabled(!git_running, egui::Button::new("Exécuter"))
                    .clicked();
                if (submit || run_clicked) && !git_running {
                    git_requested = Some(self.git_command.clone());
                }
                if ui.button("Nouveau dossier").clicked() {
                    file_actions.new_folder_in = Some(self.current_directory.clone());
                }
                if ui
                    .add_enabled(can_paste, egui::Button::new("Coller"))
                    .clicked()
                {
                    file_actions.paste_to = Some(self.current_directory.clone());
                }
                if git_running {
                    ui.label(egui::RichText::new("Git en cours…").small().color(MUTED));
                }
            });
            ui.horizontal_wrapped(|ui| {
                for (index, (label, path)) in
                    breadcrumbs(&self.current_directory).iter().enumerate()
                {
                    if index > 0 {
                        ui.label(egui::RichText::new("›").color(MUTED));
                    }
                    if ui.small_button(label).clicked() {
                        navigate_to = Some(path.clone());
                    }
                }
            });
        });

        egui::TopBottomPanel::bottom("status").show(context, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(self.active_tab.label().to_uppercase())
                        .small()
                        .color(ACCENT),
                );
                if let Some(status) = &self.status {
                    ui.separator();
                    ui.label(egui::RichText::new(status).small().color(MUTED));
                }
            });
        });
        egui::SidePanel::left("browser")
            .default_width(230.0)
            .resizable(true)
            .show(context, |ui| {
                ui.add_space(8.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("ACCÈS RAPIDE");
                    for place in &self.places {
                        ui.horizontal(|ui| {
                            draw_icon_by_id(
                                ui,
                                self.icon_catalog.as_ref(),
                                shortcut_icon_id(&place.label),
                                18.0,
                            );
                            let response = ui.selectable_label(
                                self.current_directory.as_path() == place.path.as_path(),
                                egui::RichText::new(&place.label).color(TEXT),
                            );
                            if response.clicked() {
                                navigate_to = Some(place.path.clone());
                            }
                        });
                    }

                    ui.add_space(12.0);
                    ui.heading("CE PC");
                    if self.drives.is_empty() {
                        ui.label(
                            egui::RichText::new("Aucun lecteur détecté")
                                .small()
                                .color(MUTED),
                        );
                    }
                    for drive in &self.drives {
                        let label = drive.display().to_string();
                        let response = ui.selectable_label(
                            self.current_directory.as_path() == drive.as_path(),
                            egui::RichText::new(format!("▣  {label}")).color(TEXT),
                        );
                        if response.clicked() {
                            navigate_to = Some(drive.clone());
                        }
                    }

                    ui.add_space(14.0);
                    ui.heading("WORKSPACE");
                    if ui
                        .selectable_label(
                            self.right_panel_view == RightPanelView::ItTools,
                            "IT Tools",
                        )
                        .clicked()
                    {
                        self.active_tab = AppTab::ItTools;
                        self.right_panel_view = RightPanelView::ItTools;
                    }
                    if ui
                        .selectable_label(self.task_manager_panel_open, "Task Manager")
                        .clicked()
                    {
                        self.active_tab = AppTab::TaskManager;
                        self.task_manager_panel_open = true;
                    }
                    ui.add_space(14.0);
                    ui.checkbox(&mut self.show_hidden, "Afficher les éléments cachés");
                    ui.separator();
                    ui.collapsing("Licence des icônes", |ui| {
                        ui.label(egui::RichText::new(ICONS_LICENSE).small().color(MUTED));
                    });
                });
            });

        egui::CentralPanel::default().show(context, |ui| {
            if self.task_manager_panel_open {
                egui::TopBottomPanel::bottom("task-manager-dock")
                    .default_height(270.0)
                    .resizable(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.heading("Task Manager");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("×").on_hover_text("Fermer").clicked() {
                                        self.task_manager_panel_open = false;
                                        if self.active_tab == AppTab::TaskManager {
                                            self.active_tab = AppTab::Explorer;
                                        }
                                    }
                                },
                            );
                        });
                        ui.separator();
                        self.draw_task_manager(
                            ui,
                            &mut process_refresh_requested,
                            &mut process_to_confirm,
                        );
                    });
            }

            egui::SidePanel::right("details")
                .default_width(340.0)
                .resizable(true)
                .show_inside(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(
                            &mut self.right_panel_view,
                            RightPanelView::ItTools,
                            "IT Tools",
                        );
                        ui.selectable_value(
                            &mut self.right_panel_view,
                            RightPanelView::Details,
                            "Détails",
                        );
                    });
                    ui.separator();
                    if self.right_panel_view == RightPanelView::ItTools {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            self.draw_it_tools(
                                ui,
                                &mut hash_requested,
                                &mut file_security_requested,
                            );
                        });
                    } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add_space(8.0);
                        ui.heading("DÉTAILS");
                        ui.add_space(10.0);
                        if let Some(selected) = self
                            .selected
                            .as_ref()
                            .and_then(|path| self.entries.iter().find(|entry| &entry.path == path))
                        {
                        ui.label(egui::RichText::new(&selected.name).size(18.0).color(TEXT));
                        ui.label(
                            egui::RichText::new(file_type_label(selected))
                                .small()
                                .color(MUTED),
                        );
                        ui.add_space(10.0);
                        ui.label(egui::RichText::new("ATTRIBUTS").small().color(MUTED));
                        let attributes = [
                            selected.is_hidden.then_some("Caché"),
                            selected.is_readonly.then_some("Lecture seule"),
                        ]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>();
                        ui.label(if attributes.is_empty() {
                            "Standard".to_owned()
                        } else {
                            attributes.join(" · ")
                        });
                        ui.add_space(12.0);
                        ui.label(egui::RichText::new("EMPLACEMENT").small().color(MUTED));
                        ui.label(
                            egui::RichText::new(selected.path.display().to_string())
                                .small()
                                .color(TEXT),
                        );
                        if !selected.is_directory {
                            if let Some(size) = selected.size {
                                ui.add_space(10.0);
                                ui.label(egui::RichText::new("TAILLE").small().color(MUTED));
                                ui.label(format_size(size));
                            }
                        }
                        if let Some(modified) = selected.modified {
                            ui.add_space(10.0);
                            ui.label(egui::RichText::new("MODIFIÉ").small().color(MUTED));
                            ui.label(format_modified(modified));
                        }
                        if let Some(created) = selected.created {
                            ui.add_space(10.0);
                            ui.label(egui::RichText::new("CRÉÉ").small().color(MUTED));
                            ui.label(format_modified(created));
                        }
                        if !selected.is_directory {
                            ui.collapsing("Outils IT", |ui| {
                                if self.hash_task.is_some() {
                                    ui.add_enabled(
                                        false,
                                        egui::Button::new("Calcul SHA-256 en cours…"),
                                    );
                                } else if ui.button("Calculer le SHA-256").clicked() {
                                    hash_requested = Some(selected.path.clone());
                                }
                                if let Some((hash_path, hash)) = &self.hash_result {
                                    if hash_path == &selected.path {
                                        ui.label(
                                            egui::RichText::new("SHA-256").small().color(MUTED),
                                        );
                                        ui.monospace(hash);
                                        if ui.button("Copier le hash").clicked() {
                                            hash_copy = Some(hash.clone());
                                        }
                                    }
                                }
                            });
                        }
                        if is_text_previewable(&selected.path) {
                            ui.add_space(12.0);
                            if ui.button("Aperçu du texte").clicked() {
                                preview_requested = Some(selected.path.clone());
                            }
                            if let Some(preview) = self
                                .preview
                                .as_ref()
                                .filter(|preview| preview.path == selected.path)
                            {
                                ui.label(
                                    egui::RichText::new("Aperçu en lecture seule")
                                        .small()
                                        .color(MUTED),
                                );
                                egui::ScrollArea::both()
                                    .max_height(240.0)
                                    .show(ui, |ui| ui.monospace(&preview.text));
                                if preview.truncated {
                                    ui.label(
                                        egui::RichText::new("Aperçu limité aux premiers 64 Ko.")
                                            .small()
                                            .color(MUTED),
                                    );
                                }
                            }
                        }
                        if selected.is_directory {
                            ui.add_space(16.0);
                            if ui.button("Ouvrir le dossier").clicked() {
                                navigate_to = Some(selected.path.clone());
                            }
                        } else if ui.button("Ouvrir le fichier").clicked() {
                            open_file = Some(selected.path.clone());
                        }
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Sélectionnez un point ou un élément pour voir ses détails.",
                                )
                                .color(MUTED),
                            );
                        }
                    });
                    }
                });

            egui::CentralPanel::default().show_inside(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.heading("Fichiers");
                    ui.selectable_value(&mut self.view, ExplorerView::Grid, "Grille");
                    ui.selectable_value(&mut self.view, ExplorerView::Cloud, "Nuage");
                    ui.selectable_value(&mut self.view, ExplorerView::List, "Liste");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("sort_mode")
                            .selected_text(format!("Trier : {}", self.sort_mode.label()))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.sort_mode, SortMode::Name, "Nom");
                                ui.selectable_value(&mut self.sort_mode, SortMode::Type, "Type");
                                ui.selectable_value(&mut self.sort_mode, SortMode::Size, "Taille");
                                ui.selectable_value(
                                    &mut self.sort_mode,
                                    SortMode::Modified,
                                    "Date",
                                );
                            });
                    });
                });
                if self.view == ExplorerView::Cloud {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(
                                "Molette : zoom · glisser le fond : déplacer la vue · double-clic : ouvrir",
                            )
                            .small()
                            .color(MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Réinitialiser").clicked() {
                                self.zoom = 1.0;
                                self.pan = Vec2::ZERO;
                            }
                            if ui.small_button("+").clicked() {
                                self.zoom = (self.zoom * 1.2).clamp(0.45, 3.0);
                            }
                            ui.label(format!("{:.0}%", self.zoom * 100.0));
                            if ui.small_button("−").clicked() {
                                self.zoom = (self.zoom / 1.2).clamp(0.45, 3.0);
                            }
                        });
                    });
                    draw_legend(ui);
                }
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Glissez un fichier ou un dossier sur un dossier pour le déplacer.",
                    )
                    .small()
                    .color(MUTED),
                );
                let visible_indices = self.visible_entry_indices();
                let visible_entries: Vec<_> = visible_indices
                    .iter()
                    .map(|&index| &self.entries[index])
                    .collect();
                let mut interaction = ViewInteraction {
                    zoom: &mut self.zoom,
                    pan: &mut self.pan,
                    navigate_to: &mut navigate_to,
                    open_file: &mut open_file,
                    move_requested: &mut move_requested,
                    file_actions: &mut file_actions,
                    can_paste,
                };
                match self.view {
                    ExplorerView::Grid => draw_file_grid(
                        ui,
                        self.icon_catalog.as_ref(),
                        &visible_entries,
                        self.selected.as_deref(),
                        &mut selected_from_list,
                        &mut interaction,
                    ),
                    ExplorerView::Cloud => {
                        selected_from_cloud = draw_cloud(
                            ui,
                            &self.current_directory,
                            &visible_entries,
                            self.icon_catalog.as_ref(),
                            self.selected.as_deref(),
                            &mut interaction,
                        );
                    }
                    ExplorerView::List => draw_file_list(
                        ui,
                        self.icon_catalog.as_ref(),
                        &visible_entries,
                        self.selected.as_deref(),
                        &mut selected_from_list,
                        &mut interaction,
                    ),
                }
                if external_file_hovered {
                    let overlay = ui.min_rect().shrink(24.0);
                    ui.painter().rect_filled(
                        overlay,
                        12.0,
                        Color32::from_rgba_unmultiplied(220, 220, 220, 48),
                    );
                    ui.painter().text(
                        overlay.center(),
                        Align2::CENTER_CENTER,
                        "Déposez un dossier pour l’ouvrir ou un fichier pour le lancer",
                        FontId::proportional(16.0),
                        TEXT,
                    );
                }
            });
        });

        if process_refresh_requested {
            if let Err(error) = self.start_process_refresh() {
                self.process_error = Some(error.to_string());
                self.status = Some(format!("Impossible d’actualiser les processus : {error}"));
            }
        }
        if let Some(process) = process_to_confirm {
            self.process_termination_confirmation = Some(process);
        }

        let mut close_process_confirmation = false;
        let mut process_to_terminate = None;
        if let Some(process) = self.process_termination_confirmation.clone() {
            let mut open = true;
            egui::Window::new("Confirmer l’arrêt du processus")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(context, |ui| {
                    ui.label(format!("Terminer {} (PID {}) ?", process.name, process.pid));
                    ui.label(
                        egui::RichText::new(
                            "Les données non enregistrées de ce processus peuvent être perdues.",
                        )
                        .small()
                        .color(MUTED),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Terminer le processus").clicked() {
                            process_to_terminate = Some(process.clone());
                            close_process_confirmation = true;
                        }
                        if ui.button("Annuler").clicked() {
                            close_process_confirmation = true;
                        }
                    });
                });
            if !open {
                close_process_confirmation = true;
            }
        }
        if close_process_confirmation {
            self.process_termination_confirmation = None;
        }
        if let Some(process) = process_to_terminate {
            if let Err(error) = self.start_process_termination(process) {
                self.process_error = Some(error.to_string());
                self.status = Some(format!("Impossible d’arrêter le processus : {error}"));
            }
        }

        if self.show_git_output {
            let mut open = self.show_git_output;
            egui::Window::new("Résultat Git")
                .open(&mut open)
                .default_width(620.0)
                .show(context, |ui| {
                    if let Some(result) = &self.git_result {
                        ui.label(egui::RichText::new(&result.command).strong());
                        ui.label(if result.succeeded {
                            egui::RichText::new("Terminé").color(TEXT)
                        } else {
                            egui::RichText::new(format!(
                                "Échec — code de sortie : {}",
                                result
                                    .exit_code
                                    .map_or_else(|| "inconnu".to_owned(), |code| code.to_string())
                            ))
                            .color(TEXT)
                        });
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .max_height(380.0)
                            .show(ui, |ui| {
                                ui.monospace(if result.output.is_empty() {
                                    "(aucune sortie)"
                                } else {
                                    &result.output
                                });
                            });
                        if ui.button("Copier la sortie").clicked() {
                            context.copy_text(result.output.clone());
                            self.status = Some("Sortie Git copiée".to_owned());
                        }
                    }
                });
            self.show_git_output = open;
        }

        let mut close_properties = false;
        let mut copy_properties_path = None;
        if let Some(properties) = self.properties_dialog.as_ref() {
            let mut open = true;
            egui::Window::new(format!("Propriétés — {}", properties.name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_width(440.0)
                .show(context, |ui| {
                    ui.label(egui::RichText::new(&properties.name).strong().size(18.0));
                    ui.separator();
                    egui::Grid::new("file-properties-grid")
                        .num_columns(2)
                        .spacing([20.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Type");
                            ui.label(file_type_label_for_path(
                                &properties.path,
                                properties.is_directory,
                            ));
                            ui.end_row();

                            ui.label("Emplacement");
                            ui.label(
                                properties
                                    .path
                                    .parent()
                                    .unwrap_or_else(|| Path::new(""))
                                    .display()
                                    .to_string(),
                            );
                            ui.end_row();

                            ui.label("Taille");
                            ui.label(if properties.is_directory {
                                "—".to_owned()
                            } else {
                                properties
                                    .size
                                    .map(format_size)
                                    .unwrap_or_else(|| "—".to_owned())
                            });
                            ui.end_row();

                            ui.label("Créé");
                            ui.label(
                                properties
                                    .created
                                    .map(format_modified)
                                    .unwrap_or_else(|| "Indisponible".to_owned()),
                            );
                            ui.end_row();

                            ui.label("Modifié");
                            ui.label(
                                properties
                                    .modified
                                    .map(format_modified)
                                    .unwrap_or_else(|| "Indisponible".to_owned()),
                            );
                            ui.end_row();

                            ui.label("Attributs");
                            let mut attributes = Vec::new();
                            if properties.is_hidden {
                                attributes.push("Caché");
                            }
                            if properties.is_readonly {
                                attributes.push("Lecture seule");
                            }
                            ui.label(if attributes.is_empty() {
                                "Aucun".to_owned()
                            } else {
                                attributes.join(", ")
                            });
                            ui.end_row();

                            ui.label("Chemin");
                            ui.monospace(properties.path.display().to_string());
                            ui.end_row();
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Copier le chemin").clicked() {
                            copy_properties_path = Some(properties.path.display().to_string());
                        }
                        if ui.button("Fermer").clicked() {
                            close_properties = true;
                        }
                    });
                });
            if !open {
                close_properties = true;
            }
        }
        if close_properties {
            self.properties_dialog = None;
        }
        if let Some(path) = copy_properties_path {
            context.copy_text(path);
            self.status = Some("Chemin copié".to_owned());
        }

        let mut rename_request = None;
        let mut close_rename = false;
        if let Some(dialog) = self.rename_dialog.as_mut() {
            egui::Window::new("Renommer")
                .collapsible(false)
                .resizable(false)
                .show(context, |ui| {
                    ui.label(dialog.path.display().to_string());
                    let response = ui.text_edit_singleline(&mut dialog.new_name);
                    response.request_focus();
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !dialog.new_name.trim().is_empty(),
                                egui::Button::new("Renommer"),
                            )
                            .clicked()
                        {
                            rename_request = Some((dialog.path.clone(), dialog.new_name.clone()));
                            close_rename = true;
                        }
                        if ui.button("Annuler").clicked() {
                            close_rename = true;
                        }
                    });
                });
        }
        if close_rename {
            self.rename_dialog = None;
        }

        let mut delete_request = None;
        let mut close_delete = false;
        if let Some(path) = self.delete_confirmation.as_ref() {
            let path = path.clone();
            let mut open = true;
            egui::Window::new("Confirmer la suppression")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(context, |ui| {
                    ui.label(format!("Supprimer définitivement « {} » ?", path.display()));
                    ui.horizontal(|ui| {
                        if ui.button("Supprimer").clicked() {
                            delete_request = Some(path.clone());
                            close_delete = true;
                        }
                        if ui.button("Annuler").clicked() {
                            close_delete = true;
                        }
                    });
                });
            if !open {
                close_delete = true;
            }
        }
        if close_delete {
            self.delete_confirmation = None;
        }

        let mut new_folder_request = None;
        let mut close_new_folder = false;
        if let Some(dialog) = self.new_folder_dialog.as_mut() {
            egui::Window::new("Nouveau dossier")
                .collapsible(false)
                .resizable(false)
                .show(context, |ui| {
                    ui.label(dialog.directory.display().to_string());
                    let response = ui.text_edit_singleline(&mut dialog.name);
                    response.request_focus();
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!dialog.name.trim().is_empty(), egui::Button::new("Créer"))
                            .clicked()
                        {
                            new_folder_request =
                                Some((dialog.directory.clone(), dialog.name.clone()));
                            close_new_folder = true;
                        }
                        if ui.button("Annuler").clicked() {
                            close_new_folder = true;
                        }
                    });
                });
        }
        if close_new_folder {
            self.new_folder_dialog = None;
        }

        let git_was_requested = git_requested.is_some();
        if let Some(command) = git_requested {
            if let Err(error) = self.start_git(command.clone()) {
                self.status = Some(error.clone());
                self.git_result = Some(GitCommandOutput {
                    command,
                    output: error,
                    succeeded: false,
                    exit_code: None,
                });
                self.show_git_output = true;
            }
        }
        if let Some(clipboard) = file_actions.clipboard.take() {
            self.status = Some(match clipboard.mode {
                FileClipboardMode::Copy => format!("Copié : {}", clipboard.path.display()),
                FileClipboardMode::Cut => format!("Coupé : {}", clipboard.path.display()),
            });
            self.file_clipboard = Some(clipboard);
        }
        if let Some(path) = file_actions.properties.take() {
            match read_file_properties(&path) {
                Ok(properties) => self.properties_dialog = Some(properties),
                Err(error) => {
                    self.status = Some(format!("Impossible de lire les propriétés : {error}"))
                }
            }
        }
        if let Some(path) = file_actions.rename.take() {
            if let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            {
                self.rename_dialog = Some(RenameDialog {
                    path,
                    new_name: name,
                });
            }
        }
        if let Some(path) = file_actions.delete.take() {
            self.delete_confirmation = Some(path);
        }
        if let Some(directory) = file_actions.new_folder_in.take() {
            self.new_folder_dialog = Some(NewFolderDialog {
                directory,
                name: String::new(),
            });
        }
        if let Some(directory) = file_actions.paste_to.take() {
            if let Some(clipboard) = &self.file_clipboard {
                match paste_entry(&clipboard.path, &directory, clipboard.mode) {
                    Ok(destination) => {
                        if clipboard.mode == FileClipboardMode::Cut {
                            self.file_clipboard = None;
                        }
                        self.refresh();
                        self.select_path(destination.clone());
                        self.status = Some(format!("Élément collé dans {}", destination.display()));
                    }
                    Err(error) => {
                        self.status = Some(format!("Impossible de coller l’élément : {error}"));
                    }
                }
            }
            if let Some((source, directory)) = move_requested {
                match paste_entry(&source, &directory, FileClipboardMode::Cut) {
                    Ok(destination) => {
                        if self.selected.as_deref() == Some(source.as_path()) {
                            self.selected = None;
                            self.preview = None;
                        }
                        self.refresh();
                        self.status =
                            Some(format!("Élément déplacé vers {}", destination.display()));
                    }
                    Err(error) => {
                        self.status = Some(format!("Impossible de déplacer l’élément : {error}"));
                    }
                }
            }
        }
        if let Some((path, name)) = rename_request {
            match rename_entry(&path, &name) {
                Ok(destination) => {
                    self.refresh();
                    self.select_path(destination);
                    self.status = Some("Élément renommé".to_owned());
                }
                Err(error) => self.status = Some(format!("Impossible de renommer : {error}")),
            }
        }
        if let Some(path) = delete_request {
            match remove_entry(&path) {
                Ok(()) => {
                    if self.selected.as_ref() == Some(&path) {
                        self.selected = None;
                        self.preview = None;
                    }
                    self.refresh();
                    self.status = Some(format!("Élément supprimé : {}", path.display()));
                }
                Err(error) => self.status = Some(format!("Impossible de supprimer : {error}")),
            }
        }
        if let Some((directory, name)) = new_folder_request {
            match create_folder(&directory, &name) {
                Ok(path) => {
                    self.refresh();
                    self.select_path(path);
                    self.status = Some("Dossier créé".to_owned());
                }
                Err(error) => {
                    self.status = Some(format!("Impossible de créer le dossier : {error}"))
                }
            }
        }

        if let Some(path) = selected_from_list {
            self.select_path(path);
        }
        if let Some(path) = selected_from_cloud {
            self.select_path(path);
        }
        if let Some(path) = hash_requested {
            if let Err(error) = self.start_hash(path.clone()) {
                self.status = Some(format!(
                    "Impossible de démarrer le calcul SHA-256 pour {} : {error}",
                    path.display()
                ));
            }
        }
        if let Some(request) = file_security_requested {
            if let Err(error) = self.start_file_security_task(request) {
                self.file_security_error = Some(error.to_string());
                self.status = Some(format!(
                    "Impossible de démarrer l’opération de sécurité : {error}"
                ));
            }
        }
        if let Some(hash) = hash_copy {
            context.copy_text(hash);
            self.status = Some("SHA-256 copié dans le presse-papiers".to_owned());
        }
        let shortcuts_enabled = !search_focused
            && !git_focused
            && self.rename_dialog.is_none()
            && self.new_folder_dialog.is_none()
            && self.delete_confirmation.is_none();
        if shortcuts_enabled && !git_was_requested && open_selected {
            if let Some(entry) = self
                .selected
                .as_ref()
                .and_then(|path| self.entries.iter().find(|entry| &entry.path == path))
            {
                if entry.is_directory {
                    navigate_to = Some(entry.path.clone());
                } else {
                    open_file = Some(entry.path.clone());
                }
            }
        }
        if shortcuts_enabled && copy_selected {
            if let Some(path) = &self.selected {
                self.file_clipboard = Some(FileClipboard {
                    path: path.clone(),
                    mode: FileClipboardMode::Copy,
                });
                self.status = Some(format!("Copié : {}", path.display()));
            }
        }
        if shortcuts_enabled && cut_selected {
            if let Some(path) = &self.selected {
                self.file_clipboard = Some(FileClipboard {
                    path: path.clone(),
                    mode: FileClipboardMode::Cut,
                });
                self.status = Some(format!("Coupé : {}", path.display()));
            }
        }
        if shortcuts_enabled && paste_selected {
            if let Some(clipboard) = &self.file_clipboard {
                match paste_entry(&clipboard.path, &self.current_directory, clipboard.mode) {
                    Ok(destination) => {
                        if clipboard.mode == FileClipboardMode::Cut {
                            self.file_clipboard = None;
                        }
                        self.refresh();
                        self.select_path(destination.clone());
                        self.status = Some(format!("Élément collé dans {}", destination.display()));
                    }
                    Err(error) => {
                        self.status = Some(format!("Impossible de coller l’élément : {error}"));
                    }
                }
            }
        }
        if shortcuts_enabled && rename_selected {
            if let Some(path) = &self.selected {
                if let Some(name) = path.file_name() {
                    self.rename_dialog = Some(RenameDialog {
                        path: path.clone(),
                        new_name: name.to_string_lossy().into_owned(),
                    });
                }
            }
        }
        if shortcuts_enabled && delete_selected {
            if let Some(path) = &self.selected {
                self.delete_confirmation = Some(path.clone());
            }
        }
        if go_back {
            self.go_back();
        }
        if go_forward {
            self.go_forward();
        }
        if let Some(path) = navigate_to {
            self.navigate(path);
        }
        if let Some(path) = open_file {
            self.open_file(path);
        }
        if let Some(path) = preview_requested {
            self.load_preview(path);
        }
    }
}

fn show_entry_context_menu(
    ui: &mut egui::Ui,
    entry: &ExplorerEntry,
    navigate_to: &mut Option<PathBuf>,
    open_file: &mut Option<PathBuf>,
    actions: &mut FileContextActions,
    can_paste: bool,
) {
    if ui.button("Ouvrir").clicked() {
        if entry.is_directory {
            *navigate_to = Some(entry.path.clone());
        } else {
            *open_file = Some(entry.path.clone());
        }
        ui.close_menu();
    }
    if ui.button("Copier").clicked() {
        actions.clipboard = Some(FileClipboard {
            path: entry.path.clone(),
            mode: FileClipboardMode::Copy,
        });
        ui.close_menu();
    }
    if ui.button("Couper").clicked() {
        actions.clipboard = Some(FileClipboard {
            path: entry.path.clone(),
            mode: FileClipboardMode::Cut,
        });
        ui.close_menu();
    }
    let paste = ui.add_enabled(can_paste, egui::Button::new("Coller"));
    if paste.clicked() {
        actions.paste_to = Some(location_path(&entry.path, entry.is_directory));
        ui.close_menu();
    }
    ui.separator();
    if ui.button("Nouveau dossier").clicked() {
        actions.new_folder_in = Some(location_path(&entry.path, entry.is_directory));
        ui.close_menu();
    }
    if ui.button("Renommer…").clicked() {
        actions.rename = Some(entry.path.clone());
        ui.close_menu();
    }
    if ui.button("Supprimer…").clicked() {
        actions.delete = Some(entry.path.clone());
        ui.close_menu();
    }
    if ui.button("Propriétés").clicked() {
        actions.properties = Some(entry.path.clone());
        ui.close_menu();
    }
    ui.separator();
    if ui.button("Copier le chemin").clicked() {
        ui.ctx().copy_text(entry.path.display().to_string());
        ui.close_menu();
    }
    if ui.button("Afficher dans l’Explorateur").clicked() {
        *open_file = Some(location_path(&entry.path, entry.is_directory));
        ui.close_menu();
    }
}

fn draw_file_list(
    ui: &mut egui::Ui,
    icon_catalog: Option<&IconCatalog>,
    entries: &[&ExplorerEntry],
    selected: Option<&Path>,
    selected_from_list: &mut Option<PathBuf>,
    interaction: &mut ViewInteraction<'_>,
) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("file-list")
            .striped(true)
            .min_col_width(72.0)
            .show(ui, |ui| {
                ui.strong("Nom");
                ui.strong("Type");
                ui.strong("Taille");
                ui.strong("Modifié");
                ui.end_row();

                for entry in entries {
                    let is_selected = selected == Some(entry.path.as_path());
                    let text_color = if is_selected { BLACK } else { TEXT };
                    let drag_response = ui.dnd_drag_source(
                        egui::Id::new(("file-list-entry", entry.path.clone())),
                        entry.path.clone(),
                        |ui| {
                            ui.horizontal(|ui| {
                                draw_file_icon(
                                    ui,
                                    icon_catalog,
                                    &entry.name,
                                    entry.is_directory,
                                    18.0,
                                );
                                ui.selectable_label(
                                    is_selected,
                                    egui::RichText::new(&entry.name).color(text_color),
                                )
                            })
                            .inner
                        },
                    );
                    let response = drag_response.inner;
                    let drop_response = drag_response.response;
                    if entry.is_directory {
                        if drop_response.dnd_hover_payload::<PathBuf>().is_some() {
                            ui.painter().rect_stroke(
                                response.rect.expand(2.0),
                                4.0,
                                Stroke::new(1.5_f32, ACCENT),
                                egui::StrokeKind::Inside,
                            );
                        }
                        if let Some(source) = drop_response.dnd_release_payload::<PathBuf>() {
                            *interaction.move_requested =
                                Some((source.as_ref().clone(), entry.path.clone()));
                        }
                    }

                    if response.clicked() {
                        *selected_from_list = Some(entry.path.clone());
                    }
                    if response.double_clicked() {
                        if entry.is_directory {
                            *interaction.navigate_to = Some(entry.path.clone());
                        } else {
                            *interaction.open_file = Some(entry.path.clone());
                        }
                    }
                    response.context_menu(|ui| {
                        show_entry_context_menu(
                            ui,
                            entry,
                            interaction.navigate_to,
                            interaction.open_file,
                            interaction.file_actions,
                            interaction.can_paste,
                        );
                    });

                    ui.label(file_type_label(entry));
                    ui.label(if entry.is_directory {
                        "—".to_owned()
                    } else {
                        entry
                            .size
                            .map(format_size)
                            .unwrap_or_else(|| "—".to_owned())
                    });
                    ui.label(
                        entry
                            .modified
                            .map(format_modified)
                            .unwrap_or_else(|| "—".to_owned()),
                    );
                    ui.end_row();
                }
            });
    });
}

fn draw_file_grid(
    ui: &mut egui::Ui,
    icon_catalog: Option<&IconCatalog>,
    entries: &[&ExplorerEntry],
    selected: Option<&Path>,
    selected_from_grid: &mut Option<PathBuf>,
    interaction: &mut ViewInteraction<'_>,
) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for entry in entries {
                let is_selected = selected == Some(entry.path.as_path());
                let tile_fill = if is_selected {
                    Color32::from_rgb(64, 64, 64)
                } else {
                    Color32::from_rgb(29, 29, 29)
                };
                let tile_stroke = if is_selected {
                    Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120))
                } else {
                    Stroke::new(1.0_f32, Color32::from_rgb(55, 55, 55))
                };
                let drag_response = ui.dnd_drag_source(
                    egui::Id::new(("file-grid-entry", entry.path.clone())),
                    entry.path.clone(),
                    |ui| {
                        egui::Frame::group(ui.style())
                            .fill(tile_fill)
                            .stroke(tile_stroke)
                            .show(ui, |ui| {
                                ui.set_min_size(Vec2::new(118.0, 126.0));
                                ui.set_max_width(118.0);
                                ui.vertical_centered(|ui| {
                                    draw_file_icon(
                                        ui,
                                        icon_catalog,
                                        &entry.name,
                                        entry.is_directory,
                                        42.0,
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        egui::RichText::new(&entry.name).size(12.0).color(TEXT),
                                    );
                                    ui.label(
                                        egui::RichText::new(file_type_label(entry))
                                            .small()
                                            .color(MUTED),
                                    );
                                });
                                ui.interact(
                                    ui.min_rect(),
                                    egui::Id::new(("file-grid-tile", entry.path.clone())),
                                    Sense::click(),
                                )
                            })
                            .inner
                    },
                );
                let response = drag_response.inner;
                let drop_response = drag_response.response;
                if entry.is_directory {
                    if drop_response.dnd_hover_payload::<PathBuf>().is_some() {
                        ui.painter().rect_stroke(
                            response.rect.expand(2.0),
                            6.0,
                            Stroke::new(1.5_f32, ACCENT),
                            egui::StrokeKind::Inside,
                        );
                    }
                    if let Some(source) = drop_response.dnd_release_payload::<PathBuf>() {
                        *interaction.move_requested =
                            Some((source.as_ref().clone(), entry.path.clone()));
                    }
                }

                if response.clicked() {
                    *selected_from_grid = Some(entry.path.clone());
                }
                if response.double_clicked() {
                    if entry.is_directory {
                        *interaction.navigate_to = Some(entry.path.clone());
                    } else {
                        *interaction.open_file = Some(entry.path.clone());
                    }
                }
                response.context_menu(|ui| {
                    show_entry_context_menu(
                        ui,
                        entry,
                        interaction.navigate_to,
                        interaction.open_file,
                        interaction.file_actions,
                        interaction.can_paste,
                    );
                });
                ui.add_space(6.0);
            }
        });
    });
}

fn draw_legend(ui: &mut egui::Ui) {
    let legend = [
        ("Dossiers", Color32::from_rgb(92, 157, 238)),
        ("Rust", Color32::from_rgb(238, 125, 58)),
        ("C/C++", Color32::from_rgb(67, 190, 198)),
        ("JS/TS", Color32::from_rgb(239, 199, 61)),
        ("Python/Go", Color32::from_rgb(87, 145, 226)),
        ("Java/C#", Color32::from_rgb(221, 105, 127)),
        ("Web", Color32::from_rgb(177, 119, 224)),
        ("Shell/Config", Color32::from_rgb(125, 185, 120)),
        ("Images", Color32::from_rgb(185, 112, 220)),
        ("Documents", Color32::from_rgb(219, 180, 83)),
        ("Audio", Color32::from_rgb(62, 187, 172)),
        ("Vidéo", Color32::from_rgb(226, 105, 139)),
        ("Autres", Color32::from_rgb(112, 124, 144)),
    ];
    ui.horizontal_wrapped(|ui| {
        for (label, color) in legend {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.0, color);
                ui.label(egui::RichText::new(label).small().color(MUTED));
            });
        }
    });
}

fn draw_cloud(
    ui: &mut egui::Ui,
    current_directory: &Path,
    entries: &[&ExplorerEntry],
    icon_catalog: Option<&IconCatalog>,
    selected: Option<&Path>,
    interaction: &mut ViewInteraction<'_>,
) -> Option<PathBuf> {
    let available = ui.available_size().max(Vec2::new(200.0, 200.0));
    let (response, painter) = ui.allocate_painter(available, Sense::click_and_drag());
    let rect = response.rect;
    painter.rect_filled(rect, 14.0, CANVAS);

    let canvas_dragged = response.dragged();
    let pointer_delta = ui.input(|input| input.pointer.delta());
    let pointer = ui.input(|input| input.pointer.hover_pos());
    if response.hovered() {
        let scroll = ui.input(|input| input.raw_scroll_delta.y);
        if scroll != 0.0 {
            let old_zoom = *interaction.zoom;
            let new_zoom = (old_zoom * (scroll * 0.001).exp()).clamp(0.45, 3.0);
            if let Some(pointer) = pointer {
                let center = rect.center() + *interaction.pan;
                *interaction.pan += (pointer - center) * (1.0 - new_zoom / old_zoom);
            }
            *interaction.zoom = new_zoom;
        }
    }

    let center = rect.center() + *interaction.pan;
    let root_name = current_directory
        .file_name()
        .unwrap_or(current_directory.as_os_str())
        .to_string_lossy();
    let root_radius = 11.0 * interaction.zoom.sqrt();
    painter.circle_filled(center, root_radius, ACCENT);
    painter.circle_stroke(
        center,
        root_radius + 3.0,
        Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)),
    );
    painter.text(
        center + Vec2::new(0.0, 18.0),
        Align2::CENTER_TOP,
        root_name.as_ref(),
        FontId::proportional(13.0),
        TEXT,
    );

    let count = entries.len();
    if count == 0 {
        painter.text(
            center + Vec2::new(0.0, 56.0),
            Align2::CENTER_TOP,
            "Aucun fichier ou dossier correspondant",
            FontId::proportional(13.0),
            MUTED,
        );
    }

    let cloud_radius =
        rect.width().min(rect.height()).mul_add(0.34, 0.0).max(56.0) * *interaction.zoom;
    let golden_angle = 2.399_963_1_f32;
    let mut selected_from_cloud = None;
    let mut hovered_entry = None;
    for (index, entry) in entries.iter().enumerate() {
        let progress = ((index as f32 + 0.5) / count as f32).sqrt();
        let distance = cloud_radius * (0.25 + 0.75 * progress);
        let angle = index as f32 * golden_angle;
        let position = center + Vec2::new(angle.cos() * distance, angle.sin() * distance);
        let color = node_color(Path::new(&entry.name), entry.is_directory);
        let radius = if entry.is_directory { 7.0 } else { 5.0 };

        painter.line_segment(
            [center, position],
            Stroke::new(0.8_f32, Color32::from_rgb(65, 65, 65)),
        );
        painter.circle_filled(position, radius, color);
        let is_selected = selected == Some(entry.path.as_path());
        if is_selected {
            painter.circle_stroke(position, radius + 3.0, Stroke::new(1.5_f32, ACCENT));
        }

        let hit_box = egui::Rect::from_center_size(position, Vec2::splat(28.0));
        let node_response = ui.interact(
            hit_box,
            egui::Id::new(("cloud-node", entry.path.clone())),
            Sense::click_and_drag(),
        );
        node_response.dnd_set_drag_payload(entry.path.clone());
        if node_response.hovered() {
            hovered_entry = Some((index, position));
        }
        let drop_hovered =
            entry.is_directory && node_response.dnd_hover_payload::<PathBuf>().is_some();
        if drop_hovered {
            painter.circle_stroke(position, radius + 7.0, Stroke::new(2.0_f32, ACCENT));
        }
        if entry.is_directory {
            if let Some(source) = node_response.dnd_release_payload::<PathBuf>() {
                *interaction.move_requested = Some((source.as_ref().clone(), entry.path.clone()));
            }
        }
        node_response
            .clone()
            .on_hover_text(entry.path.display().to_string());
        let label = short_label(&entry.name, 22);
        let label_position = position + Vec2::new(0.0, radius + 4.0);
        let label_color = if is_selected || node_response.hovered() {
            let font = FontId::proportional(11.0);
            let galley = painter.layout_no_wrap(label.clone(), font.clone(), BLACK);
            let label_rect = egui::Rect::from_center_size(
                label_position + Vec2::new(0.0, galley.size().y * 0.5),
                galley.size() + Vec2::splat(8.0),
            );
            painter.rect_filled(label_rect, 4.0, Color32::from_rgb(235, 235, 235));
            BLACK
        } else {
            TEXT
        };
        painter.text(
            label_position,
            Align2::CENTER_TOP,
            label,
            FontId::proportional(11.0),
            label_color,
        );
        if node_response.clicked() {
            selected_from_cloud = Some(entry.path.clone());
            if node_response.double_clicked() {
                if entry.is_directory {
                    *interaction.navigate_to = Some(entry.path.clone());
                } else {
                    *interaction.open_file = Some(entry.path.clone());
                }
            }
        }
        node_response.context_menu(|ui| {
            show_entry_context_menu(
                ui,
                entry,
                interaction.navigate_to,
                interaction.open_file,
                interaction.file_actions,
                interaction.can_paste,
            );
        });
    }

    if let Some((index, position)) = hovered_entry {
        let entry = entries[index];
        let animation = ui.ctx().animate_value_with_time(
            egui::Id::new(("cloud-file-preview", entry.path.clone())),
            1.0,
            0.16,
        );
        let popup_size = Vec2::new(176.0, 156.0);
        let popup_position = cloud_preview_position(rect, position, popup_size);
        egui::Area::new(egui::Id::new("cloud-file-preview-popup"))
            .order(egui::Order::Tooltip)
            .interactable(false)
            .fixed_pos(popup_position)
            .show(ui.ctx(), |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_min_size(popup_size);
                    ui.vertical_centered(|ui| {
                        let icon_size = 66.0 + animation * 14.0;
                        draw_file_icon(
                            ui,
                            icon_catalog,
                            &entry.name,
                            entry.is_directory,
                            icon_size,
                        );
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new(&entry.name).color(TEXT));
                        ui.label(
                            egui::RichText::new(file_type_label(entry))
                                .small()
                                .color(MUTED),
                        );
                    });
                });
            });
        if animation < 0.99 {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(16));
        }
    }

    if canvas_dragged && !egui::DragAndDrop::has_payload_of_type::<PathBuf>(ui.ctx()) {
        *interaction.pan += pointer_delta;
    }

    selected_from_cloud
}

fn node_color(path: &Path, is_directory: bool) -> Color32 {
    if is_directory {
        return Color32::from_rgb(92, 157, 238);
    }
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with('.'))
    {
        return Color32::from_rgb(78, 86, 100);
    }

    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("rs") => Color32::from_rgb(238, 125, 58),
        Some("c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx") => {
            Color32::from_rgb(67, 190, 198)
        }
        Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts") => {
            Color32::from_rgb(239, 199, 61)
        }
        Some("py" | "pyw" | "go") => Color32::from_rgb(87, 145, 226),
        Some("java" | "kt" | "kts" | "cs" | "php" | "rb" | "swift" | "lua") => {
            Color32::from_rgb(221, 105, 127)
        }
        Some("html" | "htm" | "css" | "scss" | "sass" | "less") => Color32::from_rgb(177, 119, 224),
        Some(
            "sh" | "bash" | "zsh" | "ps1" | "psm1" | "bat" | "cmd" | "json" | "yaml" | "yml"
            | "toml" | "xml",
        ) => Color32::from_rgb(125, 185, 120),
        Some("png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "bmp" | "ico" | "tif" | "tiff") => {
            Color32::from_rgb(185, 112, 220)
        }
        Some("md" | "txt" | "pdf" | "doc" | "docx" | "rtf" | "odt") => {
            Color32::from_rgb(219, 180, 83)
        }
        Some("mp3" | "wav" | "flac" | "ogg" | "aac" | "m4a" | "wma") => {
            Color32::from_rgb(62, 187, 172)
        }
        Some("mp4" | "mov" | "mkv" | "webm" | "avi" | "m4v") => Color32::from_rgb(226, 105, 139),
        _ => Color32::from_rgb(112, 124, 144),
    }
}

fn draw_file_icon(
    ui: &mut egui::Ui,
    icon_catalog: Option<&IconCatalog>,
    name: &str,
    is_directory: bool,
    size: f32,
) {
    if let Some((filename, svg)) =
        icon_catalog.and_then(|catalog| catalog.icon_for(name, is_directory))
    {
        draw_svg_icon(ui, filename, svg, size);
    } else {
        ui.label(egui::RichText::new("□").color(MUTED));
    }
}

fn navigation_button(
    ui: &mut egui::Ui,
    enabled: bool,
    icon_name: &str,
    icon_svg: &'static [u8],
    label: &str,
) -> egui::Response {
    let image = egui::Image::from_bytes(format!("bytes://navigation/{icon_name}.svg"), icon_svg)
        .fit_to_exact_size(Vec2::splat(18.0));
    ui.add_enabled(
        enabled,
        egui::Button::image_and_text(image, egui::RichText::new(label).color(TEXT))
            .fill(Color32::from_rgb(38, 38, 38))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(75, 75, 75))),
    )
}

fn cloud_preview_position(cloud: egui::Rect, point: egui::Pos2, popup_size: Vec2) -> egui::Pos2 {
    let margin = 8.0;
    let min_x = cloud.left() + margin;
    let min_y = cloud.top() + margin;
    let max_x = (cloud.right() - popup_size.x - margin).max(min_x);
    let max_y = (cloud.bottom() - popup_size.y - margin).max(min_y);
    let preferred_x = if point.x + popup_size.x + 18.0 <= cloud.right() {
        point.x + 18.0
    } else {
        point.x - popup_size.x - 18.0
    };
    let preferred_y = if point.y - popup_size.y - 12.0 >= cloud.top() {
        point.y - popup_size.y - 12.0
    } else {
        point.y + 12.0
    };
    egui::Pos2::new(
        preferred_x.clamp(min_x, max_x),
        preferred_y.clamp(min_y, max_y),
    )
}

fn draw_icon_by_id(
    ui: &mut egui::Ui,
    icon_catalog: Option<&IconCatalog>,
    icon_id: &str,
    size: f32,
) {
    if let Some((filename, svg)) = icon_catalog.and_then(|catalog| catalog.icon_by_id(icon_id)) {
        draw_svg_icon(ui, filename, svg, size);
    } else {
        ui.label(egui::RichText::new("□").color(MUTED));
    }
}

fn draw_svg_icon(ui: &mut egui::Ui, filename: &str, svg: &'static [u8], size: f32) {
    ui.add(
        egui::Image::from_bytes(format!("bytes://vscode-icons/{filename}"), svg)
            .fit_to_exact_size(Vec2::splat(size)),
    );
}

fn file_type_label(entry: &ExplorerEntry) -> String {
    file_type_label_for_path(&entry.path, entry.is_directory)
}

fn file_type_label_for_path(path: &Path, is_directory: bool) -> String {
    if is_directory {
        return "Dossier".to_owned();
    }

    path.extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_uppercase)
        .unwrap_or_else(|| "Fichier".to_owned())
}

fn read_file_properties(path: &Path) -> io::Result<FileProperties> {
    let metadata = fs::metadata(path)?;
    let name = path
        .file_name()
        .unwrap_or_else(|| path.as_os_str())
        .to_string_lossy()
        .into_owned();
    let is_directory = metadata.is_dir();

    Ok(FileProperties {
        path: path.to_path_buf(),
        is_hidden: is_hidden(&name, Some(&metadata)),
        name,
        is_directory,
        is_readonly: metadata.permissions().readonly(),
        size: (!is_directory).then_some(metadata.len()),
        modified: metadata.modified().ok(),
        created: metadata.created().ok(),
    })
}

fn is_text_previewable(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "bat"
                | "c"
                | "cc"
                | "conf"
                | "cpp"
                | "css"
                | "csv"
                | "go"
                | "h"
                | "html"
                | "ini"
                | "java"
                | "js"
                | "json"
                | "log"
                | "md"
                | "ps1"
                | "py"
                | "rs"
                | "sh"
                | "sql"
                | "toml"
                | "ts"
                | "txt"
                | "xml"
                | "yaml"
                | "yml"
        )
    )
}

fn read_text_preview(path: &Path) -> std::io::Result<(String, bool)> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(PREVIEW_LIMIT + 1);
    file.take((PREVIEW_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(decode_preview(&bytes))
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    sha256_reader(fs::File::open(path)?)
}

fn parse_git_command(line: &str) -> Result<Vec<String>, String> {
    let mut arguments = Vec::new();
    let mut argument = String::new();
    let mut quote = None;
    let mut started = false;
    let mut chars = line.chars().peekable();

    while let Some(character) = chars.next() {
        if let Some(active_quote) = quote {
            if character == active_quote {
                quote = None;
                started = true;
            } else if character == '\\'
                && chars
                    .peek()
                    .is_some_and(|next| *next == active_quote || *next == '\\')
            {
                argument.push(chars.next().expect("peeked character should exist"));
                started = true;
            } else {
                argument.push(character);
                started = true;
            }
        } else {
            match character {
                '\'' | '"' => {
                    quote = Some(character);
                    started = true;
                }
                '\\' if chars
                    .peek()
                    .is_some_and(|next| matches!(next, '"' | '\'' | '\\')) =>
                {
                    argument.push(chars.next().expect("peeked character should exist"));
                    started = true;
                }
                character if character.is_whitespace() => {
                    if started {
                        arguments.push(std::mem::take(&mut argument));
                        started = false;
                    }
                }
                _ => {
                    argument.push(character);
                    started = true;
                }
            }
        }
    }

    if quote.is_some() {
        return Err("Guillemet non fermé dans la commande Git".to_owned());
    }
    if started {
        arguments.push(argument);
    }

    let Some(program) = arguments.first() else {
        return Err("Saisissez une commande Git, par exemple « git status »".to_owned());
    };
    if !program.eq_ignore_ascii_case("git") && !program.eq_ignore_ascii_case("git.exe") {
        return Err("La barre de commande accepte uniquement les commandes « git »".to_owned());
    }
    arguments.remove(0);
    if arguments.is_empty() {
        return Err("La commande Git doit contenir une action, par exemple « status »".to_owned());
    }
    Ok(arguments)
}

fn run_git_command(
    command_line: &str,
    directory: &Path,
    arguments: &[String],
) -> Result<GitCommandOutput, String> {
    let output = std::process::Command::new("git")
        .args(arguments)
        .current_dir(directory)
        .output()
        .map_err(|error| format!("Impossible de démarrer Git : {error}"))?;

    let mut text = String::new();
    if !output.stdout.is_empty() {
        text.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    if !output.stderr.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let truncated = text.len() > 64 * 1024;
    if truncated {
        let mut boundary = 64 * 1024;
        while !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        text.truncate(boundary);
        text.push_str("\n… sortie tronquée après 64 Ko");
    }

    Ok(GitCommandOutput {
        command: command_line.to_owned(),
        output: text,
        succeeded: output.status.success(),
        exit_code: output.status.code(),
    })
}

fn sha256_reader(mut reader: impl Read) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn decode_preview(bytes: &[u8]) -> (String, bool) {
    let truncated = bytes.len() > PREVIEW_LIMIT;
    let preview = &bytes[..bytes.len().min(PREVIEW_LIMIT)];
    (String::from_utf8_lossy(preview).into_owned(), truncated)
}

fn format_modified(modified: SystemTime) -> String {
    let (direction, elapsed) = match SystemTime::now().duration_since(modified) {
        Ok(elapsed) => ("il y a", elapsed),
        Err(error) => ("dans", error.duration()),
    };
    let seconds = elapsed.as_secs();
    if seconds < 5 && direction == "il y a" {
        return "à l’instant".to_owned();
    }
    let (amount, unit) = if seconds < 60 {
        (seconds, "s")
    } else if seconds < 3_600 {
        (seconds / 60, "min")
    } else if seconds < 86_400 {
        (seconds / 3_600, "h")
    } else {
        (seconds / 86_400, "j")
    };
    format!("{direction} {amount} {unit}")
}

fn location_path(path: &Path, is_directory: bool) -> PathBuf {
    if is_directory {
        path.to_path_buf()
    } else {
        path.parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }
}

fn validate_entry_name(name: &str) -> io::Result<()> {
    let path = Path::new(name);
    if name.trim().is_empty()
        || path.components().count() != 1
        || !matches!(
            path.components().next(),
            Some(std::path::Component::Normal(_))
        )
        || name.chars().any(|character| {
            matches!(
                character,
                '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\0' | '/' | '\\'
            )
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Le nom doit être un nom de fichier ou de dossier simple",
        ));
    }
    Ok(())
}

fn ensure_path_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("La destination existe déjà : {}", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn copy_entry(source: &Path, destination: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "La copie de liens symboliques n’est pas prise en charge",
        ));
    }
    let copy_result = if metadata.is_file() {
        fs::copy(source, destination).map(|_| ())
    } else if metadata.is_dir() {
        fs::create_dir(destination)?;
        (|| {
            for item in fs::read_dir(source)? {
                let item = item?;
                copy_entry(&item.path(), &destination.join(item.file_name()))?;
            }
            fs::set_permissions(destination, metadata.permissions())
        })()
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Ce type d’élément ne peut pas être copié",
        ));
    };

    match copy_result {
        Ok(()) => Ok(()),
        Err(copy_error) => {
            if fs::symlink_metadata(destination).is_ok() {
                remove_entry(destination).map_err(|cleanup_error| {
                    io::Error::other(format!(
                        "Échec de copie ({copy_error}) et nettoyage incomplet ({cleanup_error})"
                    ))
                })?;
            }
            Err(copy_error)
        }
    }
}

fn remove_entry(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn paste_entry(source: &Path, directory: &Path, mode: FileClipboardMode) -> io::Result<PathBuf> {
    let source_metadata = fs::symlink_metadata(source)?;
    if source_metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Les liens symboliques ne peuvent pas être copiés ou déplacés",
        ));
    }
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!(
                "La destination n’est pas un dossier : {}",
                directory.display()
            ),
        ));
    }
    let name = source.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Le chemin source n’a pas de nom",
        )
    })?;
    let destination = directory.join(name);
    ensure_path_absent(&destination)?;

    if source_metadata.is_dir() {
        let source_root = source.canonicalize()?;
        let destination_root = directory.canonicalize()?;
        if destination_root.starts_with(&source_root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Un dossier ne peut pas être copié dans lui-même ou l’un de ses sous-dossiers",
            ));
        }
    }

    match mode {
        FileClipboardMode::Copy => copy_entry(source, &destination)?,
        FileClipboardMode::Cut => match fs::rename(source, &destination) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                copy_entry(source, &destination)?;
                remove_entry(source).map_err(|remove_error| {
                    io::Error::other(format!(
                        "Élément copié, mais la suppression de la source a échoué ({error}) : {remove_error}"
                    ))
                })?;
            }
            Err(error) => return Err(error),
        },
    }
    Ok(destination)
}

fn rename_entry(path: &Path, new_name: &str) -> io::Result<PathBuf> {
    validate_entry_name(new_name)?;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Impossible de renommer un lecteur ou un chemin racine",
        )
    })?;
    let destination = parent.join(new_name);
    if destination == path {
        return Ok(destination);
    }
    ensure_path_absent(&destination)?;
    fs::rename(path, &destination)?;
    Ok(destination)
}

fn create_folder(directory: &Path, name: &str) -> io::Result<PathBuf> {
    validate_entry_name(name)?;
    let path = directory.join(name);
    ensure_path_absent(&path)?;
    fs::create_dir(&path)?;
    Ok(path)
}

fn shortcut_icon_id(label: &str) -> &'static str {
    match label {
        "Accueil" => "_root_folder",
        "Bureau" => "_root_folder_open",
        "Documents" => "_fd_docs",
        "Téléchargements" => "_folder",
        "Images" => "_fd_images",
        "Musique" => "_fd_audio",
        "Vidéos" => "_fd_video",
        _ => "_folder",
    }
}

fn short_label(name: &str, max_chars: usize) -> String {
    let mut chars = name.chars();
    let label: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{label}…")
    } else {
        label
    }
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn security_output_name(path: &Path, encrypt: bool) -> String {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    if encrypt {
        return format!("{file_name}.g256");
    }

    if file_name.len() >= 5 && file_name[file_name.len() - 5..].eq_ignore_ascii_case(".g256") {
        file_name[..file_name.len() - 5].to_owned()
    } else {
        format!("{file_name}.decrypted")
    }
}

#[cfg(windows)]
fn open_path(path: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            window: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_command: i32,
        ) -> isize;
    }

    let operation: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if result <= 32 {
        Err(io::Error::other(format!(
            "ShellExecuteW a échoué avec le code {result}."
        )))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn open_path(path: &Path) -> io::Result<()> {
    std::process::Command::new("open")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_path(path: &Path) -> io::Result<()> {
    std::process::Command::new("xdg-open")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(not(any(windows, unix)))]
fn open_path(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "L’ouverture avec l’application par défaut n’est pas disponible sur cette plateforme.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_directory() -> PathBuf {
        let path = env::temp_dir().join(format!(
            "filexity-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("system clock should be after the Unix epoch")
                .as_nanos()
        ));
        fs::create_dir(&path).expect("temporary test directory should be created");
        path
    }

    #[test]
    fn git_command_parser_preserves_quoted_arguments_and_windows_paths() {
        assert_eq!(
            parse_git_command(r#"git commit -m "fix parsing" -- "C:\Users\me\file.txt""#)
                .expect("valid git command should parse"),
            ["commit", "-m", "fix parsing", "--", r"C:\Users\me\file.txt"]
        );
        assert!(parse_git_command("git commit -m 'unfinished").is_err());
        assert!(parse_git_command("powershell Remove-Item file").is_err());
    }

    #[test]
    fn file_names_cannot_escape_the_current_folder() {
        assert!(validate_entry_name("..").is_err());
        assert!(validate_entry_name(r"nested\file.txt").is_err());
        assert!(validate_entry_name("report.txt").is_ok());
    }

    #[test]
    fn paste_copies_directories_and_never_overwrites_or_recurses_into_the_source() {
        let root = temporary_directory();
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir(&source).expect("source folder should be created");
        fs::create_dir(&destination).expect("destination folder should be created");
        fs::write(source.join("notes.txt"), "preserve me").expect("test file should be written");

        let copied = paste_entry(&source, &destination, FileClipboardMode::Copy)
            .expect("directory should copy");
        assert_eq!(
            fs::read_to_string(copied.join("notes.txt")).expect("copied file should exist"),
            "preserve me"
        );
        assert_eq!(
            paste_entry(&source, &destination, FileClipboardMode::Copy)
                .expect_err("existing destinations must not be overwritten")
                .kind(),
            io::ErrorKind::AlreadyExists
        );

        let child = source.join("child");
        fs::create_dir(&child).expect("nested folder should be created");
        assert_eq!(
            paste_entry(&source, &child, FileClipboardMode::Copy)
                .expect_err("a directory cannot be copied into itself")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        fs::remove_dir_all(root).expect("temporary test directory should be removed");
    }

    #[test]
    fn cut_moves_files_and_preserves_them_when_the_destination_exists() {
        let root = temporary_directory();
        let source_directory = root.join("source");
        let destination_directory = root.join("destination");
        fs::create_dir(&source_directory).expect("source folder should be created");
        fs::create_dir(&destination_directory).expect("destination folder should be created");
        let source = source_directory.join("report.txt");
        fs::write(&source, "move me").expect("source file should be written");

        let moved = paste_entry(&source, &destination_directory, FileClipboardMode::Cut)
            .expect("file should move into the destination");
        assert!(!source.exists());
        assert_eq!(
            fs::read_to_string(&moved).expect("moved file should be readable"),
            "move me"
        );

        fs::write(&source, "keep me").expect("second source file should be written");
        assert_eq!(
            paste_entry(&source, &destination_directory, FileClipboardMode::Cut)
                .expect_err("moving must not overwrite an existing destination")
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read_to_string(&source).expect("source should remain after failed move"),
            "keep me"
        );
        fs::remove_dir_all(root).expect("temporary test directory should be removed");
    }

    #[test]
    fn breadcrumbs_end_at_the_current_directory() {
        let path = Path::new(r"C:\Users\example\Desktop");
        let crumbs = breadcrumbs(path);

        assert_eq!(crumbs.last().map(|(_, path)| path.as_path()), Some(path));
    }

    #[test]
    fn icon_catalog_resolves_extensions_filenames_and_language_ids() {
        let catalog = IconCatalog::embedded().expect("embedded icon theme should be valid");

        assert_eq!(
            catalog.icon_for("project.RS", false).map(|icon| icon.0),
            Some("file_type_rust.svg")
        );
        assert_eq!(
            catalog.icon_for("Cargo.toml", false).map(|icon| icon.0),
            Some("file_type_cargo.svg")
        );
        assert_eq!(
            catalog.icon_for("photo.PNG", false).map(|icon| icon.0),
            Some("file_type_image.svg")
        );
        assert_eq!(
            catalog
                .icon_for("script.ACTIONSCRIPT", false)
                .map(|icon| icon.0),
            Some("file_type_actionscript.svg")
        );
        assert_eq!(
            catalog.icon_for("shader.WGSL", false).map(|icon| icon.0),
            Some("file_type_wgsl.svg")
        );
        assert_eq!(
            catalog.icon_for("place.rbxl", false).map(|icon| icon.0),
            Some("default_file.svg")
        );
        assert_eq!(
            catalog
                .icon_for("unknown.custom-extension", false)
                .map(|icon| icon.0),
            Some("default_file.svg")
        );
        assert_eq!(
            catalog.icon_for("Music", true).map(|icon| icon.0),
            Some("default_folder.svg")
        );
        assert_eq!(
            catalog.icon_for("node_modules", true).map(|icon| icon.0),
            Some("folder_type_node.svg")
        );
        for (label, icon_id) in [
            ("Accueil", "_root_folder"),
            ("Bureau", "_root_folder_open"),
            ("Documents", "_fd_docs"),
            ("Téléchargements", "_folder"),
            ("Images", "_fd_images"),
            ("Musique", "_fd_audio"),
            ("Vidéos", "_fd_video"),
        ] {
            assert_eq!(shortcut_icon_id(label), icon_id);
            assert!(
                catalog.icon_by_id(icon_id).is_some(),
                "shortcut icon {icon_id} should exist"
            );
        }
        assert!(catalog.icon_by_id("_folder_open").is_some());
        for (language_id, icon_id) in &catalog.language_ids {
            assert!(
                catalog.icon_by_id(icon_id).is_some(),
                "language id {language_id} should resolve to an embedded icon"
            );
        }
    }

    #[test]
    fn bundled_svg_icons_render_with_the_egui_loader() {
        let catalog = IconCatalog::embedded().expect("embedded icon theme should be valid");
        let (filename, svg) = catalog
            .icon_for("main.rs", false)
            .expect("Rust icon should be available");
        let context = egui::Context::default();
        egui_extras::install_image_loaders(&context);
        let output = context.run(Default::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| {
                ui.add(
                    egui::Image::from_bytes(format!("bytes://test/{filename}"), svg)
                        .fit_to_exact_size(Vec2::splat(18.0)),
                );
                navigation_button(ui, true, "previous-test", NAV_PREVIOUS_ICON, "Précédent");
                navigation_button(ui, true, "next-test", NAV_NEXT_ICON, "Suivant");
                navigation_button(ui, true, "parent-test", NAV_PARENT_ICON, "Parent");
            });
        });

        assert!(
            !output.textures_delta.set.is_empty(),
            "rendering an SVG should upload its texture"
        );
    }

    #[test]
    fn filexity_logo_loads_as_a_square_window_and_ui_icon() {
        let icon = eframe::icon_data::from_png_bytes(FILEXITY_LOGO_PNG)
            .expect("embedded Filexity logo should be a valid PNG");
        assert_eq!(icon.width, icon.height);

        let context = egui::Context::default();
        egui_extras::install_image_loaders(&context);
        let output = context.run(Default::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| {
                ui.add(
                    egui::Image::from_bytes("bytes://filexity/logo-test.png", FILEXITY_LOGO_PNG)
                        .fit_to_exact_size(Vec2::splat(32.0)),
                );
            });
        });

        assert!(
            !output.textures_delta.set.is_empty(),
            "rendering the Filexity logo should upload its texture"
        );
    }

    #[test]
    fn grid_view_renders_original_file_icons() {
        let catalog = IconCatalog::embedded().expect("embedded icon theme should be valid");
        let entry = ExplorerEntry {
            path: PathBuf::from(r"C:\main.rs"),
            name: "main.rs".to_owned(),
            is_directory: false,
            is_hidden: false,
            is_readonly: false,
            size: Some(12),
            modified: None,
            created: None,
        };
        let entries = [&entry];
        let context = egui::Context::default();
        egui_extras::install_image_loaders(&context);
        let mut selected_from_grid = None;
        let mut zoom = 1.0;
        let mut pan = Vec2::ZERO;
        let mut navigate_to = None;
        let mut open_file = None;
        let mut move_requested = None;
        let mut file_actions = FileContextActions::default();
        let mut interaction = ViewInteraction {
            zoom: &mut zoom,
            pan: &mut pan,
            navigate_to: &mut navigate_to,
            open_file: &mut open_file,
            move_requested: &mut move_requested,
            file_actions: &mut file_actions,
            can_paste: false,
        };
        let output = context.run(Default::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| {
                draw_file_grid(
                    ui,
                    Some(&catalog),
                    &entries,
                    None,
                    &mut selected_from_grid,
                    &mut interaction,
                );
            });
        });

        assert!(
            !output.textures_delta.set.is_empty(),
            "rendering a grid tile should load its embedded SVG icon"
        );
    }

    #[test]
    fn sha256_matches_the_standard_test_vector() {
        let digest = sha256_reader(std::io::Cursor::new(b"abc"))
            .expect("hashing an in-memory buffer should succeed");

        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn dotfiles_are_hidden_by_default() {
        assert!(is_hidden(".env", None));
        assert!(!is_hidden("notes.txt", None));
    }

    #[test]
    fn cloud_nodes_use_distinct_colors_for_code_families() {
        let rust = node_color(Path::new("main.rs"), false);
        let javascript = node_color(Path::new("app.ts"), false);
        let python = node_color(Path::new("tool.py"), false);
        let image = node_color(Path::new("photo.png"), false);

        assert_ne!(rust, javascript);
        assert_ne!(javascript, python);
        assert_ne!(python, image);
        assert_eq!(
            node_color(Path::new("src"), true),
            Color32::from_rgb(92, 157, 238)
        );
    }

    #[test]
    fn recent_modifications_have_a_readable_label() {
        assert_eq!(format_modified(SystemTime::now()), "à l’instant");
    }

    #[test]
    fn file_properties_report_file_size_and_hidden_attribute() {
        let root = temporary_directory();
        let file = root.join(".secret.txt");
        fs::write(&file, "contents").expect("test file should be written");

        let properties =
            read_file_properties(&file).expect("properties should be readable for a file");

        assert_eq!(properties.name, ".secret.txt");
        assert!(!properties.is_directory);
        assert!(properties.is_hidden);
        assert_eq!(properties.size, Some(8));
        assert_eq!(
            file_type_label_for_path(&file, properties.is_directory),
            "TXT"
        );

        fs::remove_dir_all(root).expect("temporary test directory should be removed");
    }

    #[test]
    fn directory_properties_do_not_show_directory_metadata_as_file_size() {
        let root = temporary_directory();

        let properties =
            read_file_properties(&root).expect("properties should be readable for a directory");

        assert!(properties.is_directory);
        assert_eq!(properties.size, None);
        assert_eq!(
            file_type_label_for_path(&root, properties.is_directory),
            "Dossier"
        );

        fs::remove_dir_all(root).expect("temporary test directory should be removed");
    }

    #[test]
    fn text_previews_are_type_limited_and_bounded() {
        assert!(is_text_previewable(Path::new("main.rs")));
        assert!(!is_text_previewable(Path::new("photo.png")));

        let contents = vec![b'x'; PREVIEW_LIMIT + 10];
        let (preview, truncated) = decode_preview(&contents);
        assert!(truncated);
        assert_eq!(preview.len(), PREVIEW_LIMIT);
    }

    #[test]
    fn cloud_hover_preview_stays_inside_the_canvas_edges() {
        let canvas = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(320.0, 260.0));
        let preview_size = Vec2::new(176.0, 156.0);
        for point in [
            canvas.left_top(),
            canvas.right_top(),
            canvas.left_bottom(),
            canvas.right_bottom(),
            canvas.center(),
        ] {
            let position = cloud_preview_position(canvas, point, preview_size);
            assert!(position.x >= canvas.left());
            assert!(position.y >= canvas.top());
            assert!(position.x + preview_size.x <= canvas.right());
            assert!(position.y + preview_size.y <= canvas.bottom());
        }
    }

    #[test]
    fn list_sorting_keeps_directories_first_and_hides_hidden_entries() {
        let mut app = ExplorerApp {
            active_tab: AppTab::Explorer,
            right_panel_view: RightPanelView::ItTools,
            task_manager_panel_open: true,
            current_directory: PathBuf::from(r"C:\"),
            home_directory: PathBuf::from(r"C:\"),
            location_tabs: ExplorerTabs::new(PathBuf::from(r"C:\")),
            entries: vec![
                ExplorerEntry {
                    path: PathBuf::from(r"C:\code.rs"),
                    name: "code.rs".to_owned(),
                    is_directory: false,
                    is_hidden: false,
                    is_readonly: false,
                    size: Some(20),
                    modified: Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(300)),
                    created: None,
                },
                ExplorerEntry {
                    path: PathBuf::from(r"C:\photo.png"),
                    name: "photo.png".to_owned(),
                    is_directory: false,
                    is_hidden: false,
                    is_readonly: false,
                    size: Some(10),
                    modified: Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(500)),
                    created: None,
                },
                ExplorerEntry {
                    path: PathBuf::from(r"C:\Folder"),
                    name: "Folder".to_owned(),
                    is_directory: true,
                    is_hidden: false,
                    is_readonly: false,
                    size: None,
                    modified: None,
                    created: None,
                },
                ExplorerEntry {
                    path: PathBuf::from(r"C:\.secret"),
                    name: ".secret".to_owned(),
                    is_directory: false,
                    is_hidden: true,
                    is_readonly: false,
                    size: Some(1),
                    modified: Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100)),
                    created: None,
                },
            ],
            icon_catalog: None,
            places: Vec::new(),
            drives: Vec::new(),
            selected: None,
            preview: None,
            search: String::new(),
            status: None,
            show_hidden: false,
            file_clipboard: None,
            rename_dialog: None,
            delete_confirmation: None,
            new_folder_dialog: None,
            properties_dialog: None,
            git_command: "git status".to_owned(),
            git_task: None,
            git_result: None,
            show_git_output: false,
            view: ExplorerView::List,
            sort_mode: SortMode::Type,
            zoom: 1.0,
            pan: Vec2::ZERO,
            hash_task: None,
            hash_result: None,
            it_tool_file: None,
            file_security_task: None,
            file_security_result: None,
            file_security_error: None,
            task_manager: TaskManager::default(),
            processes: Vec::new(),
            process_filter: String::new(),
            process_refresh_task: None,
            process_termination_task: None,
            process_refreshed_at: None,
            process_error: None,
            process_termination_confirmation: None,
        };

        let names: Vec<_> = app
            .visible_entry_indices()
            .into_iter()
            .map(|index| app.entries[index].name.as_str())
            .collect();
        assert_eq!(names, ["Folder", "photo.png", "code.rs"]);

        app.show_hidden = true;
        assert_eq!(app.visible_entry_indices().len(), 4);
        app.sort_mode = SortMode::Modified;
        let names: Vec<_> = app
            .visible_entry_indices()
            .into_iter()
            .map(|index| app.entries[index].name.as_str())
            .collect();
        assert_eq!(names, ["Folder", "photo.png", "code.rs", ".secret"]);
    }
}
