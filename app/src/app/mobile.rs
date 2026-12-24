//! The iPhone layout.
//!
//! The same vault, the same fields and the same actions as the desktop build,
//! arranged the way a phone is used: one column, a navigation stack, grouped
//! cards, large touch targets and a bottom tab bar. Nothing here talks to the
//! network or the file by itself; it sends the existing `Action`s so both
//! fronts stay in step.

use super::*;

const STATUS_H: f32 = 52.0;
const HOME_H: f32 = 30.0;
const TAB_H: f32 = 78.0;
const NAV_H: f32 = 52.0;
const SIDE: f32 = 18.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MobileTab {
    Vault,
    Favorites,
    OneTimeCodes,
    PasswordAudit,
}

pub(super) struct MobileState {
    pub detail_open: bool,
}

impl Default for MobileState {
    fn default() -> Self {
        Self { detail_open: false }
    }
}

impl SifraApp {
    // ------------------------------------------------------------------
    // Frame
    // ------------------------------------------------------------------

    pub(super) fn draw_mobile(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let screen = ctx.content_rect();
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(screen, 0, theme::c_bg());

        match self.screen {
            Screen::Onboarding => self.mobile_onboarding(ctx, actions),
            Screen::Locked => self.mobile_lock(ctx),
            Screen::Unlocked => self.mobile_unlocked(ctx, actions),
        }
    }

    fn mobile_unlocked(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let detail = self.mobile_state.detail_open || self.mode != Mode::View;
        if detail && self.selected.is_some() {
            self.mobile_detail(ctx, actions);
        } else {
            self.mobile_home(ctx, actions);
        }
    }

    fn mobile_status_bar(&self, ui: &mut egui::Ui, rect: Rect) {
        let bar = Rect::from_min_size(rect.min, Vec2::new(rect.width(), STATUS_H));
        ui.painter().rect_filled(bar, 0, theme::c_bg());
        let dim = theme::c_dim();
        let y = bar.top() + 24.0;
        ui.painter().text(
            Pos2::new(bar.left() + 26.0, y),
            Align2::LEFT_CENTER,
            "9:41",
            theme::semibold(14.0),
            theme::c_text(),
        );

        // Signal bars.
        let right = bar.right() - 24.0;
        for (i, h) in [4.0_f32, 6.0, 8.0, 10.0].iter().enumerate() {
            let x = right - 54.0 + i as f32 * 4.0;
            ui.painter().rect_filled(
                Rect::from_min_size(
                    Pos2::new(x, y + 5.0 - h),
                    Vec2::new(2.6, *h),
                ),
                CornerRadius::same(1),
                theme::c_text(),
            );
        }
        // Wi-Fi.
        let wifi_c = Pos2::new(right - 28.0, y + 1.0);
        for (i, r) in [3.5_f32, 6.5, 9.5].iter().enumerate() {
            let mut pts = Vec::new();
            for k in 0..=12 {
                let a = std::f32::consts::PI * (0.18 + 0.64 * k as f32 / 12.0);
                pts.push(Pos2::new(
                    wifi_c.x - r * a.cos(),
                    wifi_c.y + 4.0 - r * a.sin() * 0.85,
                ));
            }
            ui.painter().add(egui::Shape::line(
                pts,
                Stroke::new(1.5_f32 - i as f32 * 0.15, theme::c_text()),
            ));
        }
        ui.painter()
            .circle_filled(Pos2::new(wifi_c.x, y + 5.0), 1.2, theme::c_text());
        // Battery.
        let bat = Rect::from_min_size(Pos2::new(right - 12.0, y - 5.0), Vec2::new(22.0, 11.0));
        ui.painter().rect_stroke(
            bat,
            CornerRadius::same(3),
            Stroke::new(1.0_f32, dim),
            StrokeKind::Inside,
        );
        ui.painter().rect_filled(
            Rect::from_min_max(
                Pos2::new(bat.left() + 2.0, bat.top() + 2.0),
                Pos2::new(bat.left() + 16.0, bat.bottom() - 2.0),
            ),
            CornerRadius::same(1),
            theme::c_text(),
        );
        ui.painter().rect_filled(
            Rect::from_min_size(
                Pos2::new(bat.right() + 1.0, bat.center().y - 2.5),
                Vec2::new(1.6, 5.0),
            ),
            CornerRadius::same(1),
            dim,
        );
    }

    fn mobile_home_indicator(&self, ui: &egui::Ui, rect: Rect) {
        let y = rect.bottom() - HOME_H / 2.0;
        let bar = Rect::from_center_size(Pos2::new(rect.center().x, y), Vec2::new(134.0, 5.0));
        ui.painter()
            .rect_filled(bar, CornerRadius::same(3), theme::c_faint());
    }

    // ------------------------------------------------------------------
    // Home
    // ------------------------------------------------------------------

    fn mobile_home(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let screen = ctx.content_rect();
        let tab_top = screen.bottom() - TAB_H;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::c_bg()))
            .show(ctx, |ui| {
                self.mobile_status_bar(ui, screen);
                let body = Rect::from_min_max(
                    Pos2::new(screen.left(), screen.top() + STATUS_H),
                    Pos2::new(screen.right(), tab_top),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                    self.mobile_home_body(ui, actions);
                });
                let bar = Rect::from_min_max(
                    Pos2::new(screen.left(), tab_top),
                    screen.right_bottom(),
                );
                self.mobile_tab_bar(ui, bar, actions);
                self.mobile_home_indicator(ui, screen);
            });
    }

    fn mobile_home_body(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let width = ui.available_width();
        egui::ScrollArea::vertical()
            .id_salt("mobile-home-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(width);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    ui.vertical(|ui| {
                        let title = match self.view {
                            View::All => "Vault".to_string(),
                            View::Favorites => "Favorites".to_string(),
                            View::OneTimeCodes => "One-time codes".to_string(),
                            View::PasswordAudit => "Password Audit".to_string(),
                            View::Trash => "Trash".to_string(),
                            View::Tag(ref t) => t.clone(),
                        };
                        ui.label(
                            RichText::new(title)
                                .font(theme::semibold(30.0))
                                .color(theme::c_text()),
                        );
                        let count = if self.view == View::Trash {
                            self.visible_trash_rows().len()
                        } else {
                            self.visible_entries().len()
                        };
                        ui.label(
                            RichText::new(format!(
                                "{} {} · encrypted",
                                count,
                                if count == 1 { "item" } else { "items" }
                            ))
                            .size(12.5)
                            .color(theme::c_faint()),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(SIDE);
                        self.draw_vault_picker(ui, actions);
                        if self.view != View::Trash && m_round_plus(ui).clicked() {
                            self.mobile_state.detail_open = true;
                            actions.push(Action::NewEntry);
                        }
                    });
                });
                ui.add_space(14.0);

                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    let w = (ui.available_width() - SIDE).max(100.0);
                    self.mobile_search(ui, w);
                });
                ui.add_space(10.0);

                if self.view == View::PasswordAudit {
                    self.draw_password_audit(ui, actions);
                    return;
                }
                if self.view == View::Trash {
                    self.draw_trash_detail(ui);
                    self.draw_trash_rows(ui);
                    return;
                }
                // Tags live on the Vault tab, as chips.
                let tags = self.scoped_tags();
                if !tags.is_empty() && matches!(self.view, View::All | View::Tag(_)) {
                    egui::ScrollArea::horizontal()
                        .id_salt("mobile-tags")
                        .scroll_bar_visibility(
                            egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                        )
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_space(SIDE);
                                let all_selected = matches!(self.view, View::All);
                                if m_chip(ui, "All", all_selected).clicked() {
                                    self.view = View::All;
                                }
                                for (tag, count) in &tags {
                                    let selected = matches!(&self.view, View::Tag(t) if t == tag);
                                    if m_chip(ui, &format!("{tag}  {count}"), selected).clicked() {
                                        self.view = View::Tag(tag.clone());
                                    }
                                }
                                ui.add_space(SIDE);
                            });
                        });
                    ui.add_space(8.0);
                }

                let entries = self.visible_entries();
                if self.view == View::OneTimeCodes {
                    ui.horizontal(|ui| {
                        ui.add_space(SIDE);
                        self.draw_code_rows(ui, actions);
                    });
                } else if entries.is_empty() {
                    self.mobile_empty(ui, actions);
                } else {
                    ui.horizontal(|ui| {
                        ui.add_space(SIDE);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - SIDE).max(160.0));
                            mobile_group(ui, |ui| {
                                for (idx, (path, entry)) in entries.iter().enumerate() {
                                    if idx > 0 {
                                        ui.painter().line_segment(
                                            [
                                                Pos2::new(ui.max_rect().left() + 70.0, ui.cursor().top()),
                                                Pos2::new(ui.max_rect().right() - 14.0, ui.cursor().top()),
                                            ],
                                            Stroke::new(1.0_f32, theme::c_border_soft()),
                                        );
                                    }
                                    let opened = self.mobile_entry_row(ui, path, entry, actions);
                                    if opened {
                                        self.mobile_state.detail_open = true;
                                    }
                                }
                            });
                        });
                    });
                }

                // Vault footer.
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    let cloud = self.cloud_config();
                    let label = cloud
                        .as_ref()
                        .map(|c| c.provider.label().to_string())
                        .unwrap_or_else(|| "Local vault".into());
                    let when = if cloud.is_some() {
                        if self.cloud_offline.is_some() {
                            "Offline · edits kept here".to_string()
                        } else if self.config.vault.last_sync > 0 {
                            format!("Synced {}", relative_time(self.config.vault.last_sync))
                        } else {
                            "Not synced yet".into()
                        }
                    } else {
                        self.last_saved
                            .map(|t| format!("Saved {}", relative_instant(t)))
                            .unwrap_or_else(|| "Not saved yet".into())
                    };
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - SIDE - 46.0).max(140.0));
                        ui.label(
                            RichText::new(label)
                                .font(theme::medium(11.5))
                                .color(theme::c_dim()),
                        );
                        ui.label(RichText::new(when).size(11.5).color(theme::c_faint()));
                    });
                    if theme::icon_button(ui, Icon::Lock, "Lock vault", 36.0, theme::c_dim())
                        .clicked()
                    {
                        actions.push(Action::Lock);
                    }
                });
                ui.add_space(20.0 + HOME_H);
            });
    }

    fn mobile_search(&mut self, ui: &mut egui::Ui, width: f32) {
        egui::Frame::new()
            .fill(theme::c_input())
            .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(12, 0))
            .show(ui, |ui| {
                ui.set_width(width - 24.0);
                ui.horizontal_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(17.0), Sense::hover());
                    icons::paint(ui.painter(), rect, Icon::Search, theme::c_faint(), 1.4);
                    let trailing = if self.search.is_empty() { 34.0 } else { 68.0 };
                    let placeholder = self.search_placeholder();
                    let mut edit = egui::TextEdit::singleline(&mut self.search)
                        .id(Id::new("mobile-search"))
                        .hint_text(theme::placeholder(placeholder))
                        .frame(egui::Frame::NONE)
                        .font(FontId::proportional(14.0));
                    if self.focus_search {
                        edit = edit.cursor_at_end(true);
                        self.focus_search = false;
                    }
                    ui.add_sized(
                        Vec2::new((ui.available_width() - trailing).max(0.0), 40.0),
                        edit,
                    );
                    if !self.search.is_empty()
                        && theme::icon_button(ui, Icon::X, "Clear", 26.0, theme::c_faint())
                            .clicked()
                    {
                        self.search.clear();
                    }
                    self.search_scope_button(ui, 26.0);
                });
            });
    }

    fn mobile_empty(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(28.0);
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(76.0), Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(22), theme::c_card());
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(22),
                Stroke::new(1.0_f32, theme::c_border()),
                StrokeKind::Inside,
            );
            icons::paint(
                ui.painter(),
                rect.shrink(22.0),
                Icon::Key,
                theme::c_accent(),
                1.6,
            );
            ui.add_space(16.0);
            let empty = self.vault.as_ref().map(|v| v.entries.is_empty()).unwrap_or(true);
            ui.label(theme::heading(
                if empty { "Your vault is ready" } else { "Nothing here" },
                20.0,
            ));
            ui.add_space(5.0);
            ui.label(
                RichText::new(if empty {
                    "Add your first login, note or Wi-Fi password.\nShape every entry with your own fields."
                } else if self.search.trim().is_empty() {
                    "No items in this view yet."
                } else {
                    "No item matches that search."
                })
                .size(13.0)
                .color(theme::c_dim())
                .line_height(Some(18.0)),
            );
            if empty {
                ui.add_space(18.0);
                if wide_button(
                    ui,
                    "Add your first item",
                    Some(Icon::Plus),
                    ButtonTone::Primary,
                ) {
                    self.mobile_state.detail_open = true;
                    actions.push(Action::NewEntry);
                }
            }
        });
    }

    fn mobile_entry_row(
        &mut self,
        ui: &mut egui::Ui,
        path: &Path,
        entry: &Entry,
        actions: &mut Vec<Action>,
    ) -> bool {
        let width = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 68.0), Sense::click());
        if resp.hovered() || resp.is_pointer_button_down_on() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(10), theme::c_card_hover());
        }
        let avatar = Rect::from_center_size(
            Pos2::new(rect.left() + 36.0, rect.center().y),
            Vec2::splat(44.0),
        );
        let texture = self.website_icon(ui.ctx(), entry);
        icon_cache::paint(ui, avatar, texture.as_ref(), entry);

        let right_pad = if entry.favorite { 38.0 } else { 30.0 };
        let text_w = (rect.width() - 72.0 - right_pad).max(50.0);
        let title = if entry.title.trim().is_empty() {
            "Untitled"
        } else {
            entry.title.trim()
        };
        ui.painter().text(
            Pos2::new(rect.left() + 68.0, rect.center().y - 9.0),
            Align2::LEFT_CENTER,
            elide(ui, title, theme::medium(15.0), text_w),
            theme::medium(15.0),
            theme::c_text(),
        );
        ui.painter().text(
            Pos2::new(rect.left() + 68.0, rect.center().y + 10.0),
            Align2::LEFT_CENTER,
            elide(
                ui,
                &entry.subtitle(),
                FontId::proportional(12.0),
                text_w,
            ),
            FontId::proportional(12.0),
            theme::c_faint(),
        );

        if entry.favorite {
            icons::paint(
                ui.painter(),
                Rect::from_center_size(
                    Pos2::new(rect.right() - 24.0, rect.center().y),
                    Vec2::splat(15.0),
                ),
                Icon::StarFilled,
                theme::c_amber(),
                1.3,
            );
        }
        icons::paint(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(rect.right() - 9.0, rect.center().y),
                Vec2::splat(11.0),
            ),
            Icon::ChevronRight,
            theme::c_faint(),
            1.3,
        );

        if resp.clicked() {
            actions.push(Action::SelectFrom(path.to_owned(), entry.id.clone(), Vec::new()));
            return true;
        }
        false
    }

    fn mobile_tab_bar(&mut self, ui: &mut egui::Ui, rect: Rect, actions: &mut Vec<Action>) {
        ui.painter().rect_filled(rect, 0, theme::c_sidebar());
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.top()),
                Pos2::new(rect.right(), rect.top()),
            ],
            Stroke::new(1.0_f32, theme::c_border_soft()),
        );
        let tab = match self.view {
            View::Favorites => MobileTab::Favorites,
            View::OneTimeCodes => MobileTab::OneTimeCodes,
            View::PasswordAudit => MobileTab::PasswordAudit,
            _ => MobileTab::Vault,
        };
        let item_w = rect.width() / 5.0;
        let icons = [Icon::Star, Icon::Key, Icon::Totp, Icon::Shield, Icon::Gear];
        let labels = ["Favorites", "All items", "One-time codes", "Password Audit", "Settings"];
        for i in 0..5 {
            let cell = Rect::from_min_size(
                Pos2::new(rect.left() + i as f32 * item_w, rect.top()),
                Vec2::new(item_w, 56.0),
            );
            let resp = ui.interact(
                cell,
                Id::new(("mobile-tab", i)),
                Sense::click(),
            );
            let selected = match i {
                0 => tab == MobileTab::Favorites && !self.settings.open,
                1 => tab == MobileTab::Vault && !self.settings.open,
                2 => tab == MobileTab::OneTimeCodes && !self.settings.open,
                3 => tab == MobileTab::PasswordAudit && !self.settings.open,
                _ => self.settings.open,
            };
            let color = if selected {
                theme::c_accent()
            } else {
                theme::c_faint()
            };
            icons::paint(
                ui.painter(),
                Rect::from_center_size(
                    Pos2::new(cell.center().x, cell.top() + 20.0),
                    Vec2::splat(21.0),
                ),
                icons[i],
                color,
                1.5,
            );
            ui.painter().text(
                Pos2::new(cell.center().x, cell.top() + 40.0),
                Align2::CENTER_CENTER,
                labels[i],
                theme::medium(10.0),
                color,
            );
            if resp.clicked() {
                match i {
                    0 => {
                        self.view = View::Favorites;
                        self.mobile_state.detail_open = false;
                    }
                    1 => {
                        self.view = View::All;
                        self.mobile_state.detail_open = false;
                    }
                    2 => {
                        self.view = View::OneTimeCodes;
                        self.mobile_state.detail_open = false;
                    }
                    _ => actions.push(Action::OpenSettings),
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Detail
    // ------------------------------------------------------------------

    fn mobile_detail(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let screen = ctx.content_rect();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::c_bg()))
            .show(ctx, |ui| {
                self.mobile_status_bar(ui, screen);
                let body = Rect::from_min_max(
                    Pos2::new(screen.left(), screen.top() + STATUS_H),
                    Pos2::new(screen.right(), screen.bottom() - HOME_H),
                );
                let nav = Rect::from_min_size(body.min, Vec2::new(body.width(), NAV_H));
                self.mobile_detail_nav(ui, nav, actions);
                let content = Rect::from_min_max(
                    Pos2::new(body.left(), nav.bottom()),
                    body.max,
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(content), |ui| {
                    match self.mode {
                        Mode::View => self.mobile_detail_view(ui, actions),
                        Mode::Edit => self.mobile_detail_edit(ui, actions),
                        Mode::Nerd => self.mobile_detail_nerd(ui, actions),
                    }
                });
                self.mobile_home_indicator(ui, screen);
            });
    }

    fn mobile_detail_nav(&mut self, ui: &mut egui::Ui, nav: Rect, actions: &mut Vec<Action>) {
        ui.painter().rect_filled(nav, 0, theme::c_bg());
        ui.painter().line_segment(
            [
                Pos2::new(nav.left(), nav.bottom()),
                Pos2::new(nav.right(), nav.bottom()),
            ],
            Stroke::new(1.0_f32, theme::c_border_soft()),
        );
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(nav.shrink2(Vec2::new(8.0, 0.0))),
            |ui| {
                ui.horizontal_centered(|ui| {
                    match self.mode {
                        Mode::View => {
                            let mut back = theme::icon_button(
                                ui,
                                Icon::ChevronLeft,
                                "Back to vault",
                                40.0,
                                theme::c_text(),
                            )
                            .clicked();
                            if ui
                                .add(
                                    egui::Label::new(
                                        RichText::new("Vault")
                                            .size(15.0)
                                            .color(theme::c_dim()),
                                    )
                                    .sense(Sense::click()),
                                )
                                .clicked()
                            {
                                back = true;
                            }
                            if back {
                                self.mobile_state.detail_open = false;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::icon_button(
                                    ui,
                                    Icon::Edit,
                                    "Edit",
                                    40.0,
                                    theme::c_accent(),
                                )
                                .clicked()
                                {
                                    if let Some(id) = self.selected.clone() {
                                        actions.push(Action::StartEdit(id));
                                    }
                                }
                                let favorite = self
                                    .selected_entry()
                                    .map(|e| e.favorite)
                                    .unwrap_or(false);
                                if theme::icon_button(
                                    ui,
                                    if favorite { Icon::StarFilled } else { Icon::Star },
                                    if favorite { "Remove favorite" } else { "Favorite" },
                                    40.0,
                                    if favorite { theme::c_amber() } else { theme::c_dim() },
                                )
                                .clicked()
                                {
                                    if let Some(id) = self.selected.clone() {
                                        actions.push(Action::ToggleFavorite(id));
                                    }
                                }
                                if let Some(id) = self.selected.clone() {
                                    if theme::icon_button(ui, Icon::Copy, "Duplicate entry", 36.0, theme::c_dim()).clicked() {
                                        actions.push(Action::RequestDuplicate(id.clone()));
                                    }
                                    if ui.add_enabled_ui(self.can_move_entry(), |ui| {
                                        theme::icon_button(ui, Icon::Folder, "Move to vault", 36.0, theme::c_dim())
                                    }).inner.clicked() {
                                        actions.push(Action::RequestMove(id.clone()));
                                    }
                                    if theme::icon_button(ui, Icon::Trash, "Delete entry", 36.0, theme::c_dim()).clicked() {
                                        actions.push(Action::RequestDelete(id));
                                    }
                                }
                            });
                        }
                        Mode::Edit => {
                            if theme::icon_button(ui, Icon::X, "Cancel", 40.0, theme::c_dim())
                                .clicked()
                            {
                                actions.push(Action::CancelEdit);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::filled_icon_button(
                                    ui,
                                    Icon::Check,
                                    "Save",
                                    40.0,
                                    theme::c_accent(),
                                    theme::on_accent(),
                                )
                                .clicked()
                                {
                                    actions.push(Action::SaveEdit);
                                }
                                if theme::icon_button(
                                    ui,
                                    Icon::Nerd,
                                    "Nerd mode",
                                    40.0,
                                    theme::c_accent(),
                                )
                                .clicked()
                                {
                                    self.open_nerd_from_edit();
                                }
                            });
                        }
                        Mode::Nerd => {
                            if theme::icon_button(ui, Icon::X, "Cancel", 40.0, theme::c_dim())
                                .clicked()
                            {
                                actions.push(Action::CancelEdit);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::filled_icon_button(
                                    ui,
                                    Icon::Check,
                                    "Save",
                                    40.0,
                                    theme::c_accent(),
                                    theme::on_accent(),
                                )
                                .clicked()
                                {
                                    actions.push(Action::ApplyNerd);
                                }
                                if theme::filled_icon_button(
                                    ui,
                                    Icon::Nerd,
                                    "Back to normal editing",
                                    40.0,
                                    theme::c_accent_soft(),
                                    theme::c_accent(),
                                )
                                .clicked()
                                {
                                    actions.push(Action::NerdToEdit);
                                }
                            });
                        }
                    }
                });
            },
        );
    }

    fn mobile_detail_view(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(entry) = self.selected_entry().cloned() else {
            ui.vertical_centered(|ui| {
                ui.add_space(80.0);
                ui.label(theme::dim("This item is no longer here."));
            });
            return;
        };
        let id = entry.id.clone();
        let audited = self.audited_fields(&entry).to_vec();
        let width = ui.available_width();
        egui::ScrollArea::vertical()
            .id_salt("mobile-detail-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(width);
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    let (avatar, _) = ui.allocate_exact_size(Vec2::splat(58.0), Sense::hover());
                    let texture = self.website_icon(ui.ctx(), &entry);
                    icon_cache::paint(ui, avatar, texture.as_ref(), &entry);
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - SIDE).max(140.0));
                        ui.label(
                            RichText::new(if entry.title.trim().is_empty() {
                                "Untitled"
                            } else {
                                entry.title.trim()
                            })
                            .font(theme::semibold(22.0))
                            .color(theme::c_text()),
                        );
                        ui.label(RichText::new(self.vault_name(&self.vault_path)).size(13.0).color(theme::c_dim()));
                        entry_tags(ui, &entry.tags, actions);
                    });
                });

                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - SIDE).max(160.0));
                        for (index, section) in entry.sections.iter().enumerate() {
                            let mut fields = section.fields.iter().filter(|field| audited.contains(&field.id) || !field.value.trim().is_empty()).peekable();
                            if fields.peek().is_none() {
                                continue;
                            }
                            ui.add_space(12.0);
                            mobile_group(ui, |ui| {
                                if index > 0 {
                                    m_group_header(ui, &section.title, None);
                                }
                                for (idx, field) in fields.enumerate() {
                                    if idx > 0 {
                                        m_separator(ui);
                                    }
                                    let key = format!("field-{}", field.id);
                                    if matches!(field.kind, FieldKind::Multiline | FieldKind::OneTimeCode) {
                                        detail_custom_field(ui, field, &key, false, actions);
                                    } else {
                                        let row = ui.vertical(|ui| {
                                            self.mobile_field_row(ui, &field.label, &field.value, field.kind.is_secret(), field.kind == FieldKind::Url, &key, actions);
                                        });
                                        if field.kind == FieldKind::Password && audited.contains(&field.id) {
                                            outline_audited_field(ui, row.response.rect);
                                        }
                                    }
                                }
                            });
                        }
                        ui.add_space(12.0);
                        if m_add_row(ui, "Add a section") {
                            actions.push(Action::AddSectionTo(id.clone()));
                        }
                        ui.add_space(14.0);
                        ui.label(
                            RichText::new(format!(
                                "Updated {}",
                                relative_time(entry.updated_at)
                            ))
                            .size(11.5)
                            .color(theme::c_faint()),
                        );
                        ui.add_space(24.0 + HOME_H);
                    });
                });
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn mobile_field_row(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        value: &str,
        secret: bool,
        is_url: bool,
        reveal_key: &str,
        actions: &mut Vec<Action>,
    ) {
        let width = ui.available_width();
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(width, 50.0), Sense::click());
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(8), theme::c_card_hover());
        }
        ui.painter().text(
            Pos2::new(rect.left() + 2.0, rect.top() + 13.0),
            Align2::LEFT_CENTER,
            label,
            theme::medium(10.5),
            theme::c_faint(),
        );
        let shown = self.revealed.contains(reveal_key);
        let value_text = if value.is_empty() {
            "—".to_string()
        } else if secret && !shown {
            "••••••••••••".to_string()
        } else if is_url {
            clean_url_for_display(value)
        } else {
            value.to_string()
        };
        ui.painter().text(
            Pos2::new(rect.left() + 2.0, rect.top() + 32.0),
            Align2::LEFT_CENTER,
            elide(
                ui,
                &value_text,
                if secret {
                    theme::mono(13.0)
                } else {
                    FontId::proportional(14.0)
                },
                (rect.width() - 92.0).max(60.0),
            ),
            if secret {
                theme::mono(13.0)
            } else {
                FontId::proportional(14.0)
            },
            theme::c_text(),
        );

        if value.is_empty() {
            return;
        }
        let copy_rect = Rect::from_center_size(
            Pos2::new(rect.right() - 20.0, rect.center().y),
            Vec2::splat(38.0),
        );
        let copy_resp = ui.interact(copy_rect, Id::new(("mobile-copy", reveal_key)), Sense::click());
        icons::paint(ui.painter(), copy_rect.shrink(11.0), Icon::Copy, theme::c_accent(), 1.5);
        if copy_resp.on_hover_text("Copy").clicked() {
            actions.push(Action::Copy(value.to_string(), label.to_string()));
        }
        if is_url {
            let link_rect = copy_rect.translate(Vec2::new(-38.0, 0.0));
            let link = ui.interact(link_rect, Id::new(("mobile-link", reveal_key)), Sense::click());
            icons::paint(ui.painter(), link_rect.shrink(11.0), Icon::External, theme::c_dim(), 1.5);
            if link.on_hover_text("Open link").clicked() {
                actions.push(Action::OpenUrl(value.to_string()));
            }
        }
        if secret {
            let eye_rect = Rect::from_center_size(
                Pos2::new(rect.right() - 58.0, rect.center().y),
                Vec2::splat(38.0),
            );
            let eye_resp = ui.interact(
                eye_rect,
                Id::new(("mobile-eye", reveal_key)),
                Sense::click(),
            );
            icons::paint(
                ui.painter(),
                eye_rect.shrink(11.0),
                if shown { Icon::EyeOff } else { Icon::Eye },
                if eye_resp.hovered() {
                    theme::c_text()
                } else {
                    theme::c_dim()
                },
                1.5,
            );
            if eye_resp.clicked() {
                actions.push(Action::ToggleReveal(reveal_key.to_string()));
            }
        }
    }

    // ------------------------------------------------------------------
    // Edit
    // ------------------------------------------------------------------

    fn mobile_detail_edit(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let pane_w = ui.available_width();
        let revealed = self.revealed.clone();
        let drag = self.drag.clone();
        let known_tags = self.vault.as_ref().map(Vault::tags).unwrap_or_default();
        let Some(edit) = self.edit.as_mut() else {
            return;
        };
        let draft = &mut edit.draft;
        let is_new = edit.is_new;
        egui::ScrollArea::vertical()
            .id_salt("mobile-edit-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                scroll_during_drag(ui, &drag);
                ui.set_width(pane_w);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - SIDE).max(160.0));
                        ui.label(
                            RichText::new(if is_new { "NEW ITEM" } else { "EDIT ITEM" })
                                .size(10.5)
                                .font(theme::medium(9.5))
                                .color(theme::c_faint()),
                        );
                        ui.add_space(5.0);
                        editor_title_input(ui, &mut draft.title, &draft.id, 20.0);
                        edit_tags(ui, &draft.id, &mut draft.tags, &known_tags);
                        ui.add_space(10.0);

                        let mut remove_section: Option<String> = None;
                        let mut section_rows: Vec<(usize, Rect)> = Vec::new();
                        for (section_idx, section) in draft.sections.iter_mut().enumerate() {
                            let section_id = section.id.clone();
                            let group = DragGroup::Fields(section_id.clone());
                            let dragging_section = drag
                                .as_ref()
                                .map(|d| {
                                    d.group == DragGroup::Section && d.id == section_id
                                })
                                .unwrap_or(false);
                            let section_top = ui.cursor().top();
                            mobile_group(ui, |ui| {
                                let field_area = ui.available_rect_before_wrap();
                                if section_idx > 0 {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if theme::danger_icon_button(ui, Icon::Trash, "Remove section", 28.0).clicked() {
                                            remove_section = Some(section_id.clone());
                                        }
                                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                            if drag_handle(ui, dragging_section).drag_started() {
                                                actions.push(Action::BeginDrag(
                                                    DragGroup::Section,
                                                    section_id.clone(),
                                                    section_idx,
                                                ));
                                            }
                                            ui.add_sized(
                                                Vec2::new(ui.available_width(), 30.0),
                                                egui::TextEdit::singleline(&mut section.title)
                                                    .hint_text(theme::placeholder("Section name"))
                                                    .font(theme::semibold(14.0))
                                                    .frame(egui::Frame::NONE),
                                            );
                                        });
                                    });
                                    m_separator(ui);
                                    ui.add_space(2.0);
                                }

                                let mut remove_field: Option<String> = None;
                                let mut field_rows: Vec<(usize, Rect)> = Vec::new();
                                let field_count = section.fields.len();
                                let has_totp = section.fields.iter().any(|field| field.kind == FieldKind::OneTimeCode);
                                for (field_idx, field) in
                                    section.fields.iter_mut().enumerate()
                                {
                                    let field_id = field.id.clone();
                                    let dragging_field = drag
                                        .as_ref()
                                        .map(|d| d.group == group && d.id == field_id)
                                        .unwrap_or(false);
                                    let row = ui.vertical(|ui| {
                                        let reveal_key = format!("edit-field-{field_id}");
                                        let shown = revealed.contains(&reveal_key);
                                        let header = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if theme::danger_icon_button(ui, Icon::Trash, "Remove field", 28.0).clicked() {
                                                remove_field = Some(field_id.clone());
                                            }
                                            field_kind_menu(ui, field, 28.0, has_totp);
                                            if matches!(field.kind, FieldKind::Password | FieldKind::Secret) {
                                                if field.kind == FieldKind::Password && theme::icon_button(ui, Icon::Sparkle, "Generate a password", 26.0, theme::c_accent()).clicked() {
                                                    actions.push(Action::OpenGenerator(field_id.clone()));
                                                }
                                                if theme::icon_button(
                                                    ui,
                                                    if shown { Icon::EyeOff } else { Icon::Eye },
                                                    if shown { "Hide value" } else { "Show value" },
                                                    26.0,
                                                    theme::c_dim(),
                                                ).clicked() {
                                                    actions.push(Action::ToggleReveal(reveal_key));
                                                }
                                            }
                                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                                let handle = drag_handle(ui, dragging_field);
                                                if handle.drag_started() {
                                                    actions.push(Action::BeginDrag(group.clone(), field_id.clone(), field_idx));
                                                }
                                                m_label_input(ui, &mut field.label, "Label", ui.available_width());
                                                handle.rect.width() + ui.spacing().item_spacing.x
                                            }).inner
                                        });
                                        ui.horizontal(|ui| {
                                            ui.add_space(header.inner);
                                            edit_field_value(ui, field, (ui.available_width() - 2.0).max(1.0), shown, actions);
                                        });
                                    });
                                    field_rows.push((field_idx, row.response.rect));
                                    if field_idx + 1 < field_count {
                                        m_separator(ui);
                                    }
                                }
                                if let Some(field_id) = remove_field {
                                    actions.push(Action::RemoveField(
                                        section_id.clone(),
                                        field_id,
                                    ));
                                }
                                ui.add_space(2.0);
                                if ghost_link(ui, "Add field", Icon::Plus) {
                                    actions.push(Action::AddField(section_id.clone()));
                                }
                                field_drop(ui, &drag, &section_id, &field_rows, field_area, actions);
                            });
                            let section_rect = Rect::from_min_max(
                                Pos2::new(ui.max_rect().left(), section_top),
                                Pos2::new(ui.max_rect().right(), ui.cursor().top()),
                            );
                            section_rows.push((section_idx, section_rect));
                            ui.add_space(10.0);
                        }
                        if let Some(section_id) = remove_section {
                            actions.push(Action::RemoveSection(section_id));
                        }
                        if let Some(target) =
                            drop_target(&drag, &DragGroup::Section, ui, &section_rows)
                        {
                            paint_drop_line(ui, &section_rows, target);
                            if ui.ctx().input(|i| i.pointer.any_released()) {
                                if let Some(from) =
                                    dragged_from(&drag, &DragGroup::Section)
                                {
                                    actions.push(Action::ReorderSection(from, target));
                                }
                            }
                        }

                        if wide_button(
                            ui,
                            "Add section",
                            Some(Icon::Plus),
                            ButtonTone::Secondary,
                        ) {
                            actions.push(Action::AddSection);
                        }
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(
                                "Drag the dots to reorder. Tap a type chip to change how a value is shown.",
                            )
                            .size(11.5)
                            .color(theme::c_faint()),
                        );
                        ui.add_space(16.0);
                        if wide_button(ui, "Save", Some(Icon::Check), ButtonTone::Primary) {
                            actions.push(Action::SaveEdit);
                        }
                        if !is_new {
                            ui.add_space(10.0);
                            if wide_button(ui, "Delete entry", Some(Icon::Trash), ButtonTone::Danger)
                            {
                                actions.push(Action::RequestDelete(draft.id.clone()));
                            }
                        }
                        ui.add_space(24.0 + HOME_H);
                    });
                });
            });
    }

    // ------------------------------------------------------------------
    // Nerd mode
    // ------------------------------------------------------------------

    fn mobile_detail_nerd(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let pane_w = ui.available_width();
        let Some(nerd) = self.nerd.as_mut() else {
            return;
        };
        let error = nerd.error.clone();
        egui::ScrollArea::vertical()
            .id_salt("mobile-nerd-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(pane_w);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(SIDE);
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - SIDE).max(160.0));
                        egui::Frame::new()
                            .fill(theme::c_accent_soft())
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(
                                        Vec2::splat(15.0),
                                        Sense::hover(),
                                    );
                                    icons::paint(
                                        ui.painter(),
                                        r,
                                        Icon::Nerd,
                                        theme::c_accent(),
                                        1.3,
                                    );
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(
                                            "Plain-text editing · secrets are visible here",
                                        )
                                        .size(12.0)
                                        .color(theme::c_text()),
                                    );
                                });
                            });
                        if let Some(err) = &error {
                            ui.add_space(8.0);
                            egui::Frame::new()
                                .fill(theme::danger_bg())
                                .stroke(Stroke::new(1.0_f32, theme::danger_border()))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(12, 9))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Line {}: {}",
                                            err.line, err.message
                                        ))
                                        .size(12.5)
                                        .color(theme::c_red()),
                                    );
                                });
                        }
                        ui.add_space(10.0);
                        let height = (ui.available_height() - 230.0).clamp(260.0, 560.0);
                        egui::Frame::new()
                            .fill(theme::c_input())
                            .stroke(Stroke::new(1.0_f32, theme::c_border()))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::same(14))
                            .show(ui, |ui| {
                                ui.add_sized(
                                    Vec2::new(ui.available_width(), height),
                                    egui::TextEdit::multiline(&mut nerd.text)
                                        .font(theme::mono(12.5))
                                        .code_editor()
                                        .frame(egui::Frame::NONE)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                        ui.add_space(10.0);
                        nerd_guide(ui);
                        ui.add_space(12.0);
                        if wide_button(ui, "Save", Some(Icon::Check), ButtonTone::Primary) {
                            actions.push(Action::ApplyNerd);
                        }
                        ui.add_space(24.0 + HOME_H);
                    });
                });
            });
    }

    // ------------------------------------------------------------------
    // Locked
    // ------------------------------------------------------------------

    fn mobile_lock(&mut self, ctx: &egui::Context) {
        let screen = ctx.content_rect();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::c_bg()))
            .show(ctx, |ui| {
                self.mobile_status_bar(ui, screen);
                let body = Rect::from_min_max(
                    Pos2::new(screen.left(), screen.top() + STATUS_H),
                    Pos2::new(screen.right(), screen.bottom() - HOME_H),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("mobile-lock-scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(body.width());
                            let top = ((body.height() - 520.0) * 0.42).max(30.0);
                            ui.add_space(top);
                            ui.vertical_centered(|ui| {
                                self.draw_lock_dial(ui);
                            });
                            ui.add_space(22.0);
                            ui.horizontal(|ui| {
                                ui.add_space(26.0);
                                ui.vertical(|ui| {
                                    ui.set_width((ui.available_width() - 26.0).max(160.0));
                                    let keychain = self.keychain_choice(ui);
                                    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let mut submitted = false;
                                    if !keychain {
                                        ui.label(
                                            RichText::new("MASTER PASSWORD")
                                                .size(10.5)
                                                .color(theme::c_faint()),
                                        );
                                        ui.add_space(5.0);
                                        let show = self.unlock_show;
                                        let out = password_box(
                                            ui,
                                            "unlock-password",
                                            &mut self.unlock_password,
                                            "Your master password",
                                            show,
                                        );
                                            if out.toggle { self.unlock_show = !show; }
                                            if out.changed { ui.ctx().request_repaint(); }
                                            submitted = out.submitted;
                                        }
                                        if ui.button("Pair via QR").clicked() {
                                            if let Err(error) = self.begin_pairing(true) { self.unlock_error = Some(error); }
                                        }
                                        ui.collapsing("Recover with Recovery Words", |ui| {
                                            recovery_words_input(ui, "Recovery Words", &mut self.unlock_recovery, "unlock-recovery");
                                        });
                                        if submitted || enter_pressed {
                                            self.unlock();
                                        }
                                        if let Some(err) = &self.unlock_error {
                                            ui.add_space(9.0);
                                            error_line(ui, err);
                                        }
                                        if let Some(note) = &self.lock_notice {
                                            ui.add_space(9.0);
                                            ui.label(
                                                RichText::new(note)
                                                    .size(12.0)
                                                    .color(theme::c_faint()),
                                            );
                                        }
                                        ui.add_space(14.0);
                                        if wide_button(
                                            ui,
                                            if keychain { "Unlock with device authentication" } else { "Unlock vault" },
                                            Some(Icon::Lock),
                                            ButtonTone::Primary,
                                        ) {
                                            self.unlock();
                                        }
                                        ui.add_space(12.0);
                                    });
                                });
                            });
                    });
                    self.mobile_home_indicator(ui, screen);
                });
        }

        // ------------------------------------------------------------------
        // Onboarding
        // ------------------------------------------------------------------

        fn mobile_onboarding(&mut self, ctx: &egui::Context, _actions: &mut Vec<Action>) {
            let screen = ctx.content_rect();
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(theme::c_bg()))
                .show(ctx, |ui| {
                    self.mobile_status_bar(ui, screen);
                    let body = Rect::from_min_max(
                        Pos2::new(screen.left(), screen.top() + STATUS_H),
                        Pos2::new(screen.right(), screen.bottom() - HOME_H),
                    );
                    ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("mobile-onboarding-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_width(body.width());
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.add_space(SIDE);
                                    let (logo, _) = ui.allocate_exact_size(
                                        Vec2::splat(104.0),
                                        Sense::hover(),
                                    );
                                    theme::logo(ui.painter(), logo, 24.0);
                                });
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.add_space(SIDE);
                                    ui.vertical(|ui| {
                                        ui.set_width(
                                            (ui.available_width() - SIDE).max(160.0),
                                        );
                                        ui.label(
                                            RichText::new("A quiet home for\nyour passwords.")
                                                .font(theme::semibold(28.0))
                                                .color(theme::c_text())
                                                .line_height(Some(33.0)),
                                        );
                                        ui.add_space(8.0);
                                        ui.label(
                                            RichText::new(
                                                "One encrypted file, on this iPhone or on your own cloud server. No subscription, no account.",
                                            )
                                            .size(13.5)
                                            .color(theme::c_dim())
                                            .line_height(Some(18.0)),
                                        );
                                    });
                                });
                                ui.add_space(12.0);

                                ui.horizontal(|ui| {
                                    ui.add_space(SIDE);
                                    ui.vertical(|ui| {
                                        ui.set_width(
                                            (ui.available_width() - SIDE).max(160.0),
                                        );
                                        self.mobile_onboarding_card(ui);
                                    });
                                });

                                ui.add_space(16.0);
                                ui.horizontal(|ui| {
                                    ui.add_space(SIDE);
                                    ui.vertical(|ui| {
                                        ui.set_width(
                                            (ui.available_width() - SIDE).max(160.0),
                                        );
                                        m_feature(
                                            ui,
                                            Icon::Cloud,
                                            "Cloud when you want it",
                                            "Dropbox or S3-compatible storage.",
                                        );
                                        ui.add_space(12.0);
                                        m_feature(
                                            ui,
                                            Icon::Fields,
                                            "Fields your way",
                                            "Your own sections, fields and order.",
                                        );
                                        ui.add_space(12.0);
                                        m_feature(
                                            ui,
                                            Icon::Nerd,
                                            "Nerd mode",
                                            "Edit any entry as clean, readable text.",
                                        );
                                        ui.add_space(16.0);
                                        ui.label(
                                            RichText::new(
                                                "Private by design  ·  Argon2id + AES-256",
                                            )
                                            .size(11.5)
                                            .color(theme::c_faint()),
                                        );
                                    });
                                });
                                ui.add_space(26.0);
                            });
                    });
                    self.mobile_home_indicator(ui, screen);
                });
        }

        fn mobile_onboarding_card(&mut self, ui: &mut egui::Ui) {
            egui::Frame::new()
                .fill(theme::c_card())
                .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width((ui.available_width() - 32.0).max(140.0));
                    if self.onboarding.existing_mode {
                        ui.label(theme::heading("Open your vault", 19.0));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Open a vault file on this device, or connect a provider and find your existing vault.",
                            )
                            .size(12.5)
                            .color(theme::c_dim())
                            .line_height(Some(16.0)),
                        );
                        ui.add_space(12.0);
                        ui.add_enabled_ui(!self.cloud_busy, |ui| ui.horizontal(|ui| {
                            if appearance_chip(ui, "This device", !self.onboarding.restore_cloud)
                                .clicked()
                            {
                                self.onboarding.restore_cloud = false;
                                self.settings.cloud_import_form = None;
                                self.onboarding.error = None;
                            }
                            if appearance_chip(ui, "Cloud", self.onboarding.restore_cloud)
                                .clicked()
                            {
                                self.onboarding.restore_cloud = true;
                                self.onboarding.error = None;
                            }
                        }));
                        ui.add_space(12.0);
                        if !self.onboarding.restore_cloud {
                            field_label(ui, "VAULT FILE");
                            text_input(
                                ui,
                                "mobile-existing-path",
                                &mut self.onboarding.existing_path,
                                "~/Documents/Sifra/sifra.vault",
                                false,
                            );
                            if let Some(err) = &self.onboarding.error {
                                ui.add_space(10.0);
                                error_line(ui, err);
                            }
                            ui.add_space(12.0);
                            if wide_button(
                                ui,
                                "Open vault",
                                Some(Icon::ArrowRight),
                                ButtonTone::Primary,
                            ) {
                                self.open_existing();
                            }
                        } else {
                            if self.settings.cloud_import_form.is_none() {
                                self.settings.vault_error = None;
                                self.settings.vault_notice = None;
                                self.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Dropbox));
                            }
                            self.draw_cloud_open_form(ui, true);
                        }
                        ui.add_space(12.0);
                        if ui
                            .add_enabled(
                                !self.cloud_busy,
                                egui::Label::new(
                                    RichText::new("← Create a new vault instead")
                                        .size(13.0)
                                        .color(theme::c_dim()),
                                )
                                .sense(Sense::click()),
                            )
                            .clicked()
                        {
                            self.onboarding.existing_mode = false;
                            self.onboarding.restore_cloud = false;
                            self.settings.cloud_import_form = None;
                            self.onboarding.error = None;
                        }
                        return;
                    }

                    ui.label(theme::heading("Create your vault", 19.0));
                    ui.add_space(3.0);
                    let keychain = self.keychain_choice(ui);
                    ui.add_space(10.0);
                    if !keychain {
                    field_label(ui, "MASTER PASSWORD");
                    revealable_password_box(
                        ui, "mobile-new-master", &mut self.onboarding.password, "At least 8 characters",
                    );
                    ui.add_space(6.0);
                    strength_line(ui, &self.onboarding.password);
                    ui.add_space(8.0);
                    field_label(ui, "CONFIRM PASSWORD");
                    revealable_password_box(
                        ui, "mobile-confirm-master", &mut self.onboarding.confirm, "Repeat your password",
                    );
                }
                ui.add_space(10.0);
                field_label(ui, "VAULT FILE");
                ui.add_space(3.0);
                ui.label(
                    RichText::new(
                        "Kept on this device by default. Connect Dropbox or S3-compatible storage later in Settings.",
                    )
                    .size(11.2)
                    .color(theme::c_faint())
                    .line_height(Some(15.0)),
                );
                ui.add_space(6.0);
                text_input(
                    ui,
                    "mobile-vault-file",
                    &mut self.onboarding.file_text,
                    "~/Documents/Sifra/sifra.vault",
                    false,
                );
                let resolved = storage::resolve_vault_path(&self.onboarding.file_text);
                let typed = self.onboarding.file_text.trim();
                let resolved_pretty = storage::pretty_path(&resolved);
                if !typed.is_empty() && typed != resolved_pretty {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(elide(
                            ui,
                            &format!("Will create {resolved_pretty}"),
                            FontId::proportional(10.0),
                            ui.available_width(),
                        ))
                        .size(11.0)
                        .color(theme::c_faint()),
                    );
                }
                ui.add_space(10.0);
                if let Some(err) = &self.onboarding.error {
                    ui.add_space(10.0);
                    error_line(ui, err);
                }
                ui.add_space(10.0);
                if wide_button(
                    ui,
                    "Create vault",
                    Some(Icon::ArrowRight),
                    ButtonTone::Primary,
                ) {
                    self.create_vault();
                }
                ui.add_space(12.0);
                if ui
                    .add(
                        egui::Label::new(
                            RichText::new("Already have one?  Open an existing vault")
                                .size(13.0)
                                .color(theme::c_accent()),
                        )
                        .sense(Sense::click()),
                    )
                    .clicked()
                {
                    self.onboarding.existing_mode = true;
                    self.onboarding.error = None;
                }
                ui.add_space(6.0);
                if ui
                    .add(
                        egui::Label::new(
                            RichText::new("Already in the cloud?  Restore from a provider")
                                .size(13.0)
                                .color(theme::c_accent()),
                        )
                        .sense(Sense::click()),
                    )
                    .clicked()
                {
                    self.onboarding.existing_mode = true;
                    self.onboarding.restore_cloud = true;
                    self.onboarding.error = None;
                }
            });
    }

    // ------------------------------------------------------------------
    // Settings
    // ------------------------------------------------------------------

    pub(super) fn draw_settings_mobile(&mut self, ctx: &egui::Context) {
        let mut flags = SettingsFlags::default();
        let screen = ctx.content_rect();
        let mut close = false;
        egui::Area::new(Id::new("mobile-settings-sheet"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .interactable(true)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::hover());
                ui.painter().rect_filled(rect, 0, theme::c_bg());
                self.mobile_status_bar(ui, rect);
                let nav = Rect::from_min_size(
                    Pos2::new(rect.left(), rect.top() + STATUS_H),
                    Vec2::new(rect.width(), NAV_H),
                );
                ui.painter().line_segment(
                    [
                        Pos2::new(nav.left(), nav.bottom()),
                        Pos2::new(nav.right(), nav.bottom()),
                    ],
                    Stroke::new(1.0_f32, theme::c_border_soft()),
                );
                ui.scope_builder(
                    egui::UiBuilder::new().max_rect(nav.shrink2(Vec2::new(18.0, 0.0))),
                    |ui| {
                        ui.horizontal_centered(|ui| {
                            Self::settings_version_header(ui);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if m_text_button(ui, "Done", theme::c_accent()).clicked() {
                                    close = true;
                                }
                            });
                        });
                    },
                );
                let body = Rect::from_min_max(
                    Pos2::new(rect.left() + SIDE, nav.bottom() + 10.0),
                    Pos2::new(rect.right() - SIDE, rect.bottom() - HOME_H),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("mobile-settings-scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(body.width());
                            ui.spacing_mut().item_spacing.y = 10.0;
                            self.settings_sections(ui, &mut flags);
                            ui.add_space(20.0 + HOME_H);
                        });
                });
                self.mobile_home_indicator(ui, rect);
            });

        if close {
            self.settings.open = false;
        }
        if flags.connect_clicked {
            self.connect_cloud();
        }
        if flags.password_clicked {
            self.change_master_password();
        }
        if flags.config_changed {
            self.save_config_quiet();
            ctx.request_repaint();
        }
    }
}

// ----------------------------------------------------------------------
// Mobile widgets
// ----------------------------------------------------------------------

#[allow(dead_code)]
fn mock_ui(ctx: &egui::Context) -> egui::Ui {
    egui::Ui::new(
        ctx.clone(),
        Id::new("mobile-glow"),
        egui::UiBuilder::new().max_rect(ctx.content_rect()),
    )
}

fn m_label_input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> bool {
    ui.add(
        egui::TextEdit::singleline(value)
            .font(theme::medium(11.5))
            .text_color(theme::c_faint())
            .hint_text(theme::placeholder(hint))
            .desired_width(width)
            .frame(egui::Frame::NONE),
    )
    .changed()
}

fn m_round_plus(ui: &mut egui::Ui) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::click());
    let bg = if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        theme::c_accent_hover()
    } else {
        theme::c_accent()
    };
    ui.painter().circle_filled(rect.center(), 21.0, bg);
    icons::paint(
        ui.painter(),
        Rect::from_center_size(rect.center(), Vec2::splat(18.0)),
        Icon::Plus,
        theme::on_accent(),
        2.0,
    );
    resp.on_hover_text("New item")
}

fn m_text_button(ui: &mut egui::Ui, label: &str, color: Color32) -> egui::Response {    let font = theme::medium(15.0);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, color);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(galley.size().x + 14.0, 40.0),
        Sense::click(),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        color,
    );
    resp
}

fn m_chip(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let font = theme::medium(11.5);
    let color = if selected {
        theme::on_accent()
    } else {
        theme::c_dim()
    };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, color);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(galley.size().x + 24.0, 32.0),
        Sense::click(),
    );
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(16),
        if selected {
            theme::c_accent()
        } else {
            theme::c_card()
        },
    );
    if !selected {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, theme::c_border_soft()),
            StrokeKind::Inside,
        );
    }
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        color,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn mobile_group<T>(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui) -> T) -> T {
    let width = ui.available_width();
    egui::Frame::new()
        .fill(theme::c_card())
        .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width((width - 28.0).max(120.0));
            content(ui)
        })
        .inner
}

fn m_group_header(ui: &mut egui::Ui, title: &str, meta: Option<&str>) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(title.to_uppercase())
                .size(11.0)
                .font(theme::medium(10.0))
                .color(theme::c_faint()),
        );
        if let Some(meta) = meta {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(meta).size(11.0).color(theme::c_faint()));
            });
        }
    });
    ui.add_space(4.0);
}

fn m_separator(ui: &mut egui::Ui) {
    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 1.0),
        Sense::hover(),
    );
    ui.painter()
        .rect_filled(rect, 0, theme::c_border_soft());
    ui.add_space(2.0);
}

fn m_add_row(ui: &mut egui::Ui, label: &str) -> bool {
    let width = ui.available_width();
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::click());
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(14),
        if resp.hovered() {
            theme::c_card_hover()
        } else {
            theme::c_card()
        },
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(14),
        Stroke::new(1.0_f32, theme::c_border_soft()),
        StrokeKind::Inside,
    );
    icons::paint(
        ui.painter(),
        Rect::from_center_size(
            Pos2::new(rect.left() + 24.0, rect.center().y),
            Vec2::splat(14.0),
        ),
        Icon::Plus,
        theme::c_accent(),
        1.5,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 40.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        theme::medium(13.0),
        theme::c_accent(),
    );
    resp.clicked()
}

fn m_feature(ui: &mut egui::Ui, icon: Icon, title: &str, detail: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), theme::c_card());
        icons::paint(
            ui.painter(),
            rect.shrink(9.0),
            icon,
            theme::c_accent(),
            1.4,
        );
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - 2.0).max(140.0));
            ui.label(
                RichText::new(title)
                    .font(theme::medium(12.5))
                    .color(theme::c_text()),
            );
            ui.label(
                RichText::new(detail)
                    .size(12.0)
                    .color(theme::c_faint())
                    .line_height(Some(15.0)),
            );
        });
    });
}
