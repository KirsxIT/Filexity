use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, FontId, Pos2, Rect, Sense, Stroke, Vec2};

const MAX_HISTORY: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AppTab {
    Explorer,
    ItTools,
    TaskManager,
}

impl AppTab {
    const ALL: [Self; 3] = [Self::Explorer, Self::ItTools, Self::TaskManager];

    pub fn label(self) -> &'static str {
        match self {
            Self::Explorer => "File Explorer",
            Self::ItTools => "IT Tools",
            Self::TaskManager => "Task Manager",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExplorerTabAction {
    Activate(usize),
    Add,
    Close(usize),
}

pub struct ExplorerLocationTab {
    path: PathBuf,
    history_back: Vec<PathBuf>,
    history_forward: Vec<PathBuf>,
}

impl ExplorerLocationTab {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            history_back: Vec::new(),
            history_forward: Vec::new(),
        }
    }
}

pub struct ExplorerTabs {
    tabs: Vec<ExplorerLocationTab>,
    active_index: usize,
}

impl ExplorerTabs {
    pub fn new(path: PathBuf) -> Self {
        Self {
            tabs: vec![ExplorerLocationTab::new(path)],
            active_index: 0,
        }
    }

    pub fn tabs(&self) -> &[ExplorerLocationTab] {
        &self.tabs
    }

    pub fn active_index(&self) -> usize {
        self.active_index
    }

    pub fn active_path(&self) -> &Path {
        &self.tabs[self.active_index].path
    }

    pub fn can_go_back(&self) -> bool {
        !self.tabs[self.active_index].history_back.is_empty()
    }

    pub fn can_go_forward(&self) -> bool {
        !self.tabs[self.active_index].history_forward.is_empty()
    }

    pub fn navigate(&mut self, path: PathBuf) -> bool {
        let tab = &mut self.tabs[self.active_index];
        if path == tab.path {
            return false;
        }

        remember_path(&mut tab.history_back, tab.path.clone());
        tab.history_forward.clear();
        tab.path = path;
        true
    }

    pub fn go_back(
        &mut self,
        is_directory: impl FnOnce(&Path) -> bool,
    ) -> Option<Result<PathBuf, PathBuf>> {
        let tab = &mut self.tabs[self.active_index];
        let path = tab.history_back.pop()?;
        if !is_directory(&path) {
            return Some(Err(path));
        }
        remember_path(&mut tab.history_forward, tab.path.clone());
        tab.path = path.clone();
        Some(Ok(path))
    }

    pub fn go_forward(
        &mut self,
        is_directory: impl FnOnce(&Path) -> bool,
    ) -> Option<Result<PathBuf, PathBuf>> {
        let tab = &mut self.tabs[self.active_index];
        let path = tab.history_forward.pop()?;
        if !is_directory(&path) {
            return Some(Err(path));
        }
        remember_path(&mut tab.history_back, tab.path.clone());
        tab.path = path.clone();
        Some(Ok(path))
    }

    pub fn add(&mut self, path: PathBuf) -> PathBuf {
        self.tabs.push(ExplorerLocationTab::new(path.clone()));
        self.active_index = self.tabs.len() - 1;
        path
    }

    pub fn activate(&mut self, index: usize) -> Option<PathBuf> {
        let tab = self.tabs.get(index)?;
        self.active_index = index;
        Some(tab.path.clone())
    }

    pub fn close(&mut self, index: usize, fallback: &Path) -> Option<PathBuf> {
        if index >= self.tabs.len() {
            return None;
        }

        if self.tabs.len() == 1 {
            self.tabs[0] = ExplorerLocationTab::new(fallback.to_path_buf());
            self.active_index = 0;
            return Some(fallback.to_path_buf());
        }

        self.tabs.remove(index);
        if index < self.active_index {
            self.active_index -= 1;
        } else if index == self.active_index {
            self.active_index = index.min(self.tabs.len() - 1);
        }
        Some(self.active_path().to_path_buf())
    }
}

pub fn draw_tab_bar(ui: &mut egui::Ui, active_tab: &mut AppTab) -> Option<AppTab> {
    let mut clicked_tab = None;
    ui.horizontal(|ui| {
        for tab in AppTab::ALL {
            let selected = *active_tab == tab;
            let color = if selected {
                Color32::WHITE
            } else {
                Color32::from_rgb(190, 190, 190)
            };
            let font = FontId::proportional(14.0);
            let galley = ui
                .painter()
                .layout_no_wrap(tab.label().to_owned(), font.clone(), color);
            let size = Vec2::new(galley.size().x + 42.0, 30.0);
            let (rect, response) = ui.allocate_exact_size(size, Sense::click());
            let fill = if selected {
                Color32::from_rgb(48, 48, 48)
            } else if response.hovered() {
                Color32::from_rgb(40, 40, 40)
            } else {
                Color32::TRANSPARENT
            };
            let stroke = if selected {
                Color32::from_rgb(100, 100, 100)
            } else if response.hovered() {
                Color32::from_rgb(65, 65, 65)
            } else {
                Color32::TRANSPARENT
            };
            ui.painter().rect_filled(rect, 8.0, fill);
            ui.painter().rect_stroke(
                rect,
                8.0,
                Stroke::new(1.0_f32, stroke),
                egui::StrokeKind::Inside,
            );
            let icon_rect = Rect::from_center_size(
                Pos2::new(rect.left() + 16.0, rect.center().y),
                Vec2::splat(18.0),
            );
            draw_app_tab_icon(ui.painter(), icon_rect, tab, color);
            ui.painter().text(
                Pos2::new(rect.left() + 31.0, rect.center().y),
                egui::Align2::LEFT_CENTER,
                tab.label(),
                font,
                color,
            );
            if response.clicked() {
                *active_tab = tab;
                clicked_tab = Some(tab);
            }
        }
    });
    clicked_tab
}

fn draw_app_tab_icon(painter: &egui::Painter, rect: Rect, tab: AppTab, color: Color32) {
    let stroke = Stroke::new(1.6_f32, color);
    match tab {
        AppTab::Explorer => {
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(rect.left() + 2.0, rect.top() + 6.0),
                    Pos2::new(rect.right() - 2.0, rect.bottom() - 2.0),
                ),
                2.0,
                color,
            );
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(rect.left() + 3.0, rect.top() + 3.0),
                    Pos2::new(rect.left() + 9.0, rect.top() + 7.0),
                ),
                1.5,
                color,
            );
        }
        AppTab::ItTools => {
            let center = rect.center();
            for index in 0..8 {
                let angle = std::f32::consts::TAU * index as f32 / 8.0;
                let direction = Vec2::new(angle.cos(), angle.sin());
                painter.line_segment([center + direction * 4.5, center + direction * 7.0], stroke);
            }
            painter.circle_stroke(center, 4.5, stroke);
            painter.circle_filled(center, 1.5, color);
        }
        AppTab::TaskManager => {
            let baseline = rect.bottom() - 2.5;
            painter.line_segment(
                [
                    Pos2::new(rect.left() + 2.0, baseline),
                    Pos2::new(rect.right() - 1.0, baseline),
                ],
                stroke,
            );
            for (index, height) in [5.0, 9.0, 6.5].into_iter().enumerate() {
                let left = rect.left() + 3.0 + index as f32 * 4.5;
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(left, baseline - height),
                        Pos2::new(left + 2.5, baseline),
                    ),
                    0.5,
                    color,
                );
            }
        }
    }
}

pub fn draw_explorer_tab_bar(
    ui: &mut egui::Ui,
    tabs: &ExplorerTabs,
    home: &Path,
) -> Option<ExplorerTabAction> {
    let mut action = None;
    ui.set_min_height(36.0);
    ui.horizontal(|ui| {
        let add_button_width = 38.0;
        let tab_viewport_width =
            (ui.available_width() - add_button_width - ui.spacing().item_spacing.x).max(0.0);
        egui::ScrollArea::horizontal()
            .id_salt("explorer-location-tabs-scroll")
            .max_width(tab_viewport_width)
            .auto_shrink([true, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let mut active_bounds = None;
                    for (index, tab) in tabs.tabs().iter().enumerate() {
                        let active = index == tabs.active_index();
                        let title_color = if active {
                            Color32::WHITE
                        } else {
                            Color32::from_rgb(205, 205, 205)
                        };
                        let title = location_tab_title(&tab.path, home);
                        let (title_rect, title_response) =
                            ui.allocate_exact_size(Vec2::new(142.0, 32.0), Sense::click());
                        let title_fill = if active {
                            Color32::from_rgb(48, 48, 48)
                        } else if title_response.hovered() {
                            Color32::from_rgb(40, 40, 40)
                        } else {
                            Color32::from_rgb(25, 25, 25)
                        };
                        let title_stroke = if active {
                            Color32::from_rgb(105, 105, 105)
                        } else if title_response.hovered() {
                            Color32::from_rgb(72, 72, 72)
                        } else {
                            Color32::from_rgb(54, 54, 54)
                        };
                        ui.painter().rect_filled(title_rect, 8.0, title_fill);
                        ui.painter().rect_stroke(
                            title_rect,
                            8.0,
                            Stroke::new(1.0_f32, title_stroke),
                            egui::StrokeKind::Inside,
                        );
                        let icon_rect = Rect::from_center_size(
                            Pos2::new(title_rect.left() + 16.0, title_rect.center().y),
                            Vec2::splat(18.0),
                        );
                        draw_location_tab_icon(
                            ui.painter(),
                            icon_rect,
                            tab.path == home,
                            title_color,
                        );
                        ui.painter().text(
                            Pos2::new(title_rect.left() + 31.0, title_rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            title,
                            FontId::proportional(12.5),
                            title_color,
                        );
                        if title_response.clicked() {
                            action = Some(ExplorerTabAction::Activate(index));
                        }
                        let title_response =
                            title_response.on_hover_text(tab.path.display().to_string());

                        let (close_rect, close_response) =
                            ui.allocate_exact_size(Vec2::new(24.0, 32.0), Sense::click());
                        let close_fill = if close_response.hovered() {
                            Color32::from_rgb(65, 65, 65)
                        } else {
                            title_fill
                        };
                        ui.painter().rect_filled(close_rect, 8.0, close_fill);
                        ui.painter().rect_stroke(
                            close_rect,
                            8.0,
                            Stroke::new(1.0_f32, title_stroke),
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().text(
                            close_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "×",
                            FontId::proportional(17.0),
                            Color32::WHITE,
                        );
                        let close_response = close_response.on_hover_text("Fermer l’onglet");
                        if close_response.clicked() {
                            action = Some(ExplorerTabAction::Close(index));
                        }
                        if active {
                            active_bounds = Some(title_response.rect.union(close_response.rect));
                        }
                        ui.add_space(4.0);
                    }

                    if let Some(active_bounds) = active_bounds {
                        if !ui.clip_rect().contains_rect(active_bounds) {
                            ui.scroll_to_rect(active_bounds, Some(egui::Align::Center));
                        }
                    }
                });
            });

        let (add_rect, add_response) =
            ui.allocate_exact_size(Vec2::new(add_button_width, 32.0), Sense::click());
        ui.painter()
            .rect_filled(add_rect, 8.0, Color32::from_rgb(38, 38, 38));
        ui.painter().rect_stroke(
            add_rect,
            8.0,
            Stroke::new(1.0_f32, Color32::from_rgb(72, 72, 72)),
            egui::StrokeKind::Inside,
        );
        ui.painter().text(
            add_rect.center(),
            egui::Align2::CENTER_CENTER,
            "+",
            FontId::proportional(18.0),
            Color32::WHITE,
        );
        if add_response.on_hover_text("Nouvel onglet").clicked() {
            action = Some(ExplorerTabAction::Add);
        }
    });
    action
}

fn location_tab_title(path: &Path, home: &Path) -> String {
    if path == home {
        return "Accueil".to_owned();
    }

    let title = path
        .file_name()
        .unwrap_or_else(|| path.as_os_str())
        .to_string_lossy();
    let mut chars = title.chars();
    let shortened: String = chars.by_ref().take(13).collect();
    if chars.next().is_some() {
        format!("{shortened}…")
    } else {
        shortened
    }
}

fn draw_location_tab_icon(painter: &egui::Painter, rect: Rect, is_home: bool, color: Color32) {
    let stroke = Stroke::new(1.6_f32, color);
    if is_home {
        let roof_peak = Pos2::new(rect.center().x, rect.top() + 2.0);
        let roof_left = Pos2::new(rect.left() + 2.0, rect.top() + 8.0);
        let roof_right = Pos2::new(rect.right() - 2.0, rect.top() + 8.0);
        let wall_left = Pos2::new(rect.left() + 4.0, rect.top() + 7.0);
        let wall_right = Pos2::new(rect.right() - 4.0, rect.top() + 7.0);
        let wall_bottom = rect.bottom() - 2.0;
        painter.line_segment([roof_left, roof_peak], stroke);
        painter.line_segment([roof_peak, roof_right], stroke);
        painter.line_segment([roof_left, wall_left], stroke);
        painter.line_segment([roof_right, wall_right], stroke);
        painter.line_segment([wall_left, Pos2::new(wall_left.x, wall_bottom)], stroke);
        painter.line_segment([wall_right, Pos2::new(wall_right.x, wall_bottom)], stroke);
        painter.line_segment(
            [
                Pos2::new(wall_left.x, wall_bottom),
                Pos2::new(wall_right.x, wall_bottom),
            ],
            stroke,
        );
        painter.line_segment(
            [
                Pos2::new(rect.center().x, rect.bottom() - 2.0),
                Pos2::new(rect.center().x, rect.bottom() - 6.0),
            ],
            stroke,
        );
    } else {
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(rect.left() + 2.0, rect.top() + 6.0),
                Pos2::new(rect.right() - 2.0, rect.bottom() - 2.0),
            ),
            2.0,
            color,
        );
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(rect.left() + 3.0, rect.top() + 3.0),
                Pos2::new(rect.left() + 9.0, rect.top() + 7.0),
            ),
            1.5,
            color,
        );
    }
}

fn remember_path(history: &mut Vec<PathBuf>, path: PathBuf) {
    history.push(path);
    if history.len() > MAX_HISTORY {
        history.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_tabs_keep_independent_paths_and_histories() {
        let home = PathBuf::from(r"C:\Users\example");
        let documents = home.join("Documents");
        let downloads = home.join("Downloads");
        let mut tabs = ExplorerTabs::new(home.clone());

        assert!(tabs.navigate(documents.clone()));
        tabs.add(downloads.clone());
        assert_eq!(tabs.active_path(), downloads);
        assert_eq!(tabs.activate(0), Some(documents.clone()));
        assert_eq!(tabs.go_back(|_| true), Some(Ok(home)));
        assert_eq!(tabs.go_forward(|_| true), Some(Ok(documents)));
    }

    #[test]
    fn invalid_history_paths_do_not_change_the_active_tab_location() {
        let home = PathBuf::from(r"C:\Users\example");
        let documents = home.join("Documents");
        let mut tabs = ExplorerTabs::new(home.clone());
        tabs.navigate(documents.clone());

        assert_eq!(tabs.go_back(|_| false), Some(Err(home)));
        assert_eq!(tabs.active_path(), documents);
        assert!(!tabs.can_go_back());
    }

    #[test]
    fn closing_tabs_selects_a_neighbor_and_keeps_one_tab() {
        let home = PathBuf::from(r"C:\Users\example");
        let documents = home.join("Documents");
        let downloads = home.join("Downloads");
        let mut tabs = ExplorerTabs::new(home.clone());
        tabs.add(documents);
        tabs.add(downloads.clone());

        assert_eq!(tabs.close(2, &home), Some(home.join("Documents")));
        assert_eq!(tabs.active_index(), 1);
        assert_eq!(tabs.active_path(), home.join("Documents"));
        assert_eq!(tabs.close(0, &home), Some(home.join("Documents")));
        assert_eq!(tabs.active_index(), 0);
        assert_eq!(tabs.close(0, &home), Some(home.clone()));
        assert_eq!(tabs.tabs().len(), 1);
        assert_eq!(tabs.active_path(), home);
    }

    #[test]
    fn tab_bars_render_with_the_home_tab_label() {
        let context = egui::Context::default();
        let home = PathBuf::from(r"C:\Users\example");
        let tabs = ExplorerTabs::new(home.clone());
        let mut active_tab = AppTab::Explorer;
        let mut action = None;
        let output = context.run(Default::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| {
                let _ = draw_tab_bar(ui, &mut active_tab);
                action = draw_explorer_tab_bar(ui, &tabs, &home);
            });
        });

        assert!(action.is_none());
        assert!(!output.shapes.is_empty());
        assert_eq!(location_tab_title(&home, &home), "Accueil");
    }

    #[test]
    fn tab_navigation_history_remains_bounded() {
        let mut history = Vec::new();
        for index in 0..(MAX_HISTORY + 5) {
            remember_path(&mut history, PathBuf::from(format!("folder-{index}")));
        }

        assert_eq!(history.len(), MAX_HISTORY);
        assert_eq!(history.first(), Some(&PathBuf::from("folder-5")));
        assert_eq!(
            history.last(),
            Some(&PathBuf::from(format!("folder-{}", MAX_HISTORY + 4)))
        );
    }
}
