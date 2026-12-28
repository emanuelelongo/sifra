use zeroize::Zeroize;
use crate::cloud;
use crate::crypto;
use crate::icons::{self, Icon};
use crate::icon_cache::{self, IconCache};
use crate::markdown::{self, NerdError};
use crate::model::{
    date_label, date_time_label, generate_custom_password, now_secs, password_strength_level, relative_time, reorder_item, strength, valid_tag, Entry, Field,
    totp_code, FieldKind, Section, TotpAlgorithm, TotpConfig, Vault, DEFAULT_PASSWORD_SYMBOLS,
};
use crate::secrets;
use crate::storage::{self, Config, VaultBrowserSelection};
use crate::theme::{self};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Id, Layout, Margin, Pos2, Rect, RichText,
    Sense, Stroke, StrokeKind, Vec2, ViewportCommand,
};
use egui_winit::clipboard::Clipboard;
use raw_window_handle::HasDisplayHandle;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

mod mobile;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod browser_session;
#[cfg(target_os = "macos")]
mod browser_passkey;
use mobile::MobileState;

const SIDEBAR_W: f32 = 232.0;
const LIST_W: f32 = 338.0;
const SIDEBAR_ACTION_SIZE: f32 = 32.0;

struct TimeoutStart {
    monotonic: Instant,
    wall: SystemTime,
}

impl TimeoutStart {
    fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn elapsed(&self) -> Duration {
        // Some platforms pause the monotonic clock during system sleep.
        self.monotonic
            .elapsed()
            .max(self.wall.elapsed().unwrap_or_default())
    }
}

/// A self-contained page that mirrors the phone layout. It is written next to
/// the vault so the person can open it in Safari on an iPhone.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Onboarding,
    Locked,
    Unlocked,
}

#[derive(Clone, PartialEq, Eq)]
enum View {
    All,
    Favorites,
    OneTimeCodes,
    PasswordAudit,
    Trash,
    Tag(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    View,
    Edit,
    Nerd,
}

/// Which list a mouse drag belongs to. Fields belong to one section.
#[derive(Clone, PartialEq, Eq)]
enum DragGroup {
    Section,
    Fields(String),
}

#[derive(Clone)]
struct DragState {
    group: DragGroup,
    id: String,
    from: usize,
}

struct EditState {
    original: Entry,
    draft: Entry,
    is_new: bool,
}

impl EditState {
    fn needs_discard_confirmation(&self) -> bool {
        !self.draft.same_editable_content(&self.original)
    }

    fn add_field(&mut self, section_id: &str) {
        let Some((index, section)) = self.draft.sections.iter_mut().enumerate()
            .find(|(_, section)| section.id == section_id)
        else {
            return;
        };
        let (label, kind) = if index == 0 {
            [
                ("Username", FieldKind::Text),
                ("Password", FieldKind::Password),
            ]
            .into_iter()
            .find(|&(label, _)| {
                !section.fields.iter().any(|field| field.label.trim().eq_ignore_ascii_case(label))
            })
            .unwrap_or((Field::DEFAULT_LABEL, FieldKind::Text))
        } else {
            (Field::DEFAULT_LABEL, FieldKind::Text)
        };
        section.fields.push(Field::new(label, "", kind));
    }
}

struct TotpEditor {
    field_id: String,
    config: TotpConfig,
    show_secret: bool,
    focus_key: bool,
}

#[cfg(test)]
mod editor_tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn native_generator_returns_a_password_or_validation_error() {
        let mut output = [0u8; 128];
        let mut generate = |symbols: &[u8]| {
            let level = unsafe {
                sifra_generate_native_password(
                    18, true, true, true, symbols.as_ptr(), symbols.len(), true,
                    output.as_mut_ptr(), output.len(),
                )
            };
            let value = std::ffi::CStr::from_bytes_until_nul(&output).unwrap();
            (level, value.to_str().unwrap().to_owned())
        };
        let (level, password) = generate(b"~");
        assert!(level > 0);
        assert!(password.split('-').all(|word| word.ends_with('~')));
        let (level, error) = generate(b"");
        assert_eq!(level, 0);
        assert_eq!(error, "Enter at least one symbol or turn off Symbols.");
    }

    #[test]
    fn generator_refreshes_custom_symbols_and_keeps_them_when_disabled() {
        let mut generator = Generator { upper: false, lower: false, digits: false, ..Generator::default() };
        generator.allowed_symbols = "~".into();
        generator.regenerate(false);
        assert!(generator.preview.chars().all(|symbol| DEFAULT_PASSWORD_SYMBOLS.contains(symbol)));

        generator.regenerate(true);
        assert_eq!(generator.preview, "~".repeat(generator.length));
        generator.symbols = false;
        generator.regenerate(false);
        assert!(generator.preview.is_empty());
        assert!(generator.error.is_some());
        assert_eq!(generator.allowed_symbols, "~");

        generator.symbols = true;
        generator.regenerate(false);
        assert_eq!(generator.preview, "~".repeat(generator.length));
    }

    #[test]
    fn generator_draws_a_visible_accent_track_for_the_length_slider() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.generator.length = 29;
        app.generator.regenerate(false);
        let mut output = egui::FullOutput::default();
        for frame in 0..3 {
            output = ctx.run(egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 640.0))),
                time: Some(f64::from(frame) * 0.1),
                ..Default::default()
            }, |ctx| app.draw_generator(ctx));
        }
        assert!(output.shapes.iter().any(|clipped| {
            matches!(&clipped.shape, egui::Shape::Rect(track)
                if track.fill == theme::c_accent()
                    && (track.rect.height() - 6.0).abs() < 1.0
                    && track.rect.width() > 80.0
                    && clipped.clip_rect.contains_rect(track.rect))
        }));
    }

    #[test]
    fn dropbox_picker_preserves_root_siblings_when_entering_and_returning_from_a_folder() {
        let catalog = |path: &str, children: &[(&str, &str)]| cloud::VaultCatalog {
            connection: cloud::CloudConfig { dropbox_folder: Some(path.into()), ..Default::default() },
            files: Vec::new(),
            folders: children.iter().map(|(id, name)| cloud::VaultFile { id: (*id).into(), name: (*name).into() }).collect(),
        };
        let mut picker = DropboxFolderPicker::default();
        picker.insert(catalog("", &[("/2021", "2021"), ("/Shared folder", "Shared folder"), ("/Sifra", "Sifra")]));
        assert_eq!(picker.enter("/2021".into()).as_deref(), Some("/2021"));
        assert_eq!(picker.current, "");
        picker.insert(catalog("/2021", &[]));
        assert!(picker.selected_catalog().unwrap().folders.is_empty());
        assert_eq!(picker.enter(String::new()), None);
        let root = picker.selected_catalog().unwrap();
        assert_eq!(root.folders.iter().map(|folder| folder.name.as_str()).collect::<Vec<_>>(),
            ["2021", "Shared folder", "Sifra"]);
        assert_eq!(picker.enter("/2021".into()), None);
        let chosen = picker.take_selected().unwrap();
        picker.insert(chosen);
        assert!(picker.catalogs.contains_key(""));
    }

    #[test]
    fn dropbox_picker_renders_a_full_root_list() {
        let mut picker = DropboxFolderPicker::default();
        picker.insert(cloud::VaultCatalog {
            connection: cloud::CloudConfig { dropbox_folder: Some(String::new()), ..Default::default() },
            files: Vec::new(),
            folders: (1..=11).map(|index| cloud::VaultFile {
                id: format!("/Folder {index}"),
                name: format!("Folder {index}"),
            }).collect(),
        });
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0))),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                assert_eq!(picker.show(ui, true, None), None);
            });
        });
        let visible_folders = output.shapes.iter().filter(|clipped| {
            if let egui::Shape::Text(text) = &clipped.shape {
                text.galley.text().starts_with("Folder ") && clipped.clip_rect.contains(text.pos)
            } else {
                false
            }
        }).count();
        assert_eq!(visible_folders, 11);
    }

    #[test]
    fn inline_dropbox_picker_fits_the_window_and_shrinks_when_empty() {
        let bounds = |count| {
            let mut picker = DropboxFolderPicker::default();
            picker.insert(cloud::VaultCatalog {
                connection: cloud::CloudConfig { dropbox_folder: Some("/Sifra".into()), ..Default::default() },
                files: Vec::new(),
                folders: (0..count).map(|index| cloud::VaultFile {
                    id: format!("/Sifra/Folder {index}"),
                    name: format!("Folder {index}"),
                }).collect(),
            });
            let ctx = egui::Context::default();
            theme::install(&ctx);
            let viewport = Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 640.0));
            let mut panel = Rect::NOTHING;
            let _ = ctx.run(egui::RawInput { screen_rect: Some(viewport), ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.add_space(145.0);
                    ui.allocate_ui_with_layout(Vec2::new(688.0, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        panel = egui::Frame::new().inner_margin(24).show(ui, |ui| {
                            ui.set_width(640.0);
                            ui.spacing_mut().item_spacing.y = 9.0;
                            form_header(ui, "Choose Dropbox folder", "Back", true);
                            picker.show(ui, true, None);
                            form_actions(ui, |ui| {
                                button_with_icon(ui, "Use this folder", Some(Icon::Check), ButtonTone::Primary);
                            });
                        }).response.rect;
                    });
                });
            });
            assert!(panel.bottom() <= viewport.bottom(), "panel extends past the window: {panel:?}");
            panel.height()
        };
        let empty = bounds(0);
        let full = bounds(60);
        assert!(empty < full, "empty={empty}, full={full}");
    }

    #[test]
    fn desktop_dropbox_source_keeps_the_header_and_primary_action_visible() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        let mut form = CloudImportForm::new(cloud::Provider::Dropbox);
        form.config.dropbox_folder = Some(String::new());
        app.settings.cloud_import_form = Some(form);
        let mut output = egui::FullOutput::default();
        for frame in 0..3 {
            output = ctx.run(egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 640.0))),
                time: Some(f64::from(frame) * 0.1),
                ..Default::default()
            }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.draw_cloud_open_form(ui, false));
            });
        }
        for label in ["Open vault", "Location", "Dropbox access*", "Choose Dropbox folder"] {
            assert!(output.shapes.iter().any(|clipped| {
                if let egui::Shape::Text(text) = &clipped.shape {
                    text.galley.text() == label && clipped.clip_rect.contains_rect(
                        Rect::from_min_size(text.pos, text.galley.size()),
                    )
                } else {
                    false
                }
            }), "{label} was clipped or missing");
        }
        let form = app.settings.cloud_import_form.as_mut().unwrap();
        form.dropbox_picker.insert(cloud::VaultCatalog {
            connection: cloud::CloudConfig {
                provider: cloud::Provider::Dropbox,
                dropbox_folder: Some("/Sifra Family".into()),
                ..Default::default()
            },
            files: vec![cloud::VaultFile { id: "family".into(), name: "family.vault".into() }],
            folders: Vec::new(),
        });
        let output = ctx.run(egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 640.0))),
            time: Some(0.3),
            ..Default::default()
        }, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.draw_cloud_open_form(ui, false));
        });
        let labels: Vec<_> = output.shapes.iter().filter_map(|clipped| match &clipped.shape {
            egui::Shape::Text(text) => Some(text.galley.text()),
            _ => None,
        }).collect();
        assert!(labels.contains(&"family.vault") && labels.contains(&"Download"), "{labels:?}");
        assert!(!labels.contains(&"Use this folder"));
    }

    #[test]
    fn desktop_icloud_source_keeps_the_header_and_actions_visible() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.settings_tab = SettingsTab::Vault;
        app.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Local));
        let viewport = Rect::from_min_size(Pos2::ZERO, Vec2::new(1131.0, 780.0));
        let draw = |app: &mut SifraApp| {
            let mut output = egui::FullOutput::default();
            for _ in 0..3 {
                output = ctx.run(egui::RawInput { screen_rect: Some(viewport), ..Default::default() }, |ctx| app.draw_settings(ctx));
            }
            output
        };
        let assert_visible = |output: &egui::FullOutput, labels: &[&str]| {
            for &label in labels {
                assert!(output.shapes.iter().any(|clipped| {
                    matches!(&clipped.shape, egui::Shape::Text(text) if text.galley.text() == label
                        && clipped.clip_rect.intersect(viewport).contains_rect(Rect::from_min_size(text.pos, text.galley.size())))
                }), "{label} was clipped or missing");
            }
        };
        draw(&mut app);
        app.settings.cloud_import_form.as_mut().unwrap().config.provider = cloud::Provider::ICloud;
        assert_visible(&draw(&mut app), &["Open vault", "Location", "List vaults", "Join shared vault", "Delete vault"]);
        let form = app.settings.cloud_import_form.as_mut().unwrap();
        form.catalog = Some(cloud::VaultCatalog {
            connection: cloud::CloudConfig { provider: cloud::Provider::ICloud, account_id: "owner".into(), ..Default::default() },
            files: vec![cloud::VaultFile { id: "vault-example:".into(), name: "example.vault".into() }],
            folders: Vec::new(),
        });
        form.selection.insert(0);
        assert_visible(&draw(&mut app), &["Open vault", "example.vault", "Download", "Join shared vault", "Delete vault"]);
    }

    #[test]
    fn recovery_pdf_keeps_the_word_order_and_preserves_existing_files() {
        let destination = std::env::temp_dir()
            .join(format!("{}.pdf", crate::model::new_id("recovery-pdf-test")));
        let words = bip39::Mnemonic::from_entropy(&[0x7f; 32]).unwrap().to_string();
        let cloud = "S3-compatible / example-bucket/backups (eu-west-1)";
        save_recovery_words_pdf(destination.clone(), &words, "Café", cloud).unwrap();
        let second_export = save_recovery_words_pdf(destination.clone(), &words, "Café", cloud);
        #[cfg(target_os = "macos")]
        {
            use crate::vault_file::{recovery_words_from_qr, RECOVERY_QR_PREFIX};
            let code = read_qr_image(&destination, RECOVERY_QR_PREFIX).unwrap();
            assert_eq!(recovery_words_from_qr(&code).unwrap(), words);
        }
        let pdf = std::fs::read(&destination).unwrap();
        std::fs::remove_file(destination).unwrap();

        assert!(second_export.is_err());
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf.windows(cloud.len()).any(|segment| segment == cloud.as_bytes()));
        let pdf = String::from_utf8_lossy(&pdf);
        let mut tail = pdf.as_ref();
        for (index, word) in words.split_ascii_whitespace().enumerate() {
            let line = format!("({}. {word})", index + 1);
            tail = tail.split_once(&line).expect("PDF includes each numbered word in order").1;
        }
    }

    #[test]
    fn pairing_image_matches_the_expected_direction() {
        let request = "sifra:pair:1:example";
        let code = qrcode::QrCode::new(request).unwrap();
        let width = code.width() as u32;
        let image = image::GrayImage::from_fn((width + 8) * 8, (width + 8) * 8, |x, y| {
            let (x, y) = (x / 8, y / 8);
            let dark = (4..width + 4).contains(&x) && (4..width + 4).contains(&y)
                && code[((x - 4) as usize, (y - 4) as usize)] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        assert_eq!(decode_qr_image(image.clone().into(), pairing_qr_prefix(false)).unwrap(), request);
        assert!(decode_qr_image(image.into(), pairing_qr_prefix(true)).is_err());
    }

    #[cfg(feature = "xwing")]
    #[test]
    fn xwing_request_and_reply_fit_the_qr_reader() {
        let (vault, key) = crate::vault_file::create(&Vault::empty()).unwrap();
        let pair = crate::pairing::Pairing::start_with_profile(&vault, 0, true).unwrap();
        let request = pair.request();
        let reply = crate::pairing::reply(&request, &vault, &key).unwrap();
        for (text, receiving) in [(request, false), (reply, true)] {
            let image = pairing_code_image(&text).unwrap();
            assert_eq!(decode_qr_image(image.into(), pairing_qr_prefix(receiving)).unwrap(), text);
        }
    }

    #[test]
    fn pairing_ignores_the_backdrop_and_closes_on_escape() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        let (bytes, _) = crate::vault_file::create(&Vault::empty()).unwrap();
        let pairing = crate::pairing::Pairing::start(&bytes, 0).unwrap();
        let request = pairing.request();
        app.show_pairing(Some(pairing), None, None, None);

        let draw = |app: &mut SifraApp, events| {
            let _ = ctx.run(egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 800.0))),
                events,
                ..Default::default()
            }, |ctx| app.draw_pairing(ctx));
        };
        let outside = Pos2::new(10.0, 10.0);
        draw(&mut app, vec![]);
        draw(&mut app, vec![egui::Event::PointerMoved(outside)]);
        for pressed in [true, false] {
            draw(&mut app, vec![egui::Event::PointerButton {
                pos: outside,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            }]);
        }
        assert_eq!(app.pairing_panel.as_ref().map(|panel| panel.code.as_str()), Some(request.as_str()));
        draw(&mut app, vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(app.pairing_panel.is_none());
    }

    #[test]
    fn restore_with_a_vault_shows_the_error_before_asking_for_a_file() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.demo = false;
        app.config.vault.vault_path = "existing.vault".into();
        app.backup_form = Some(BackupForm { restore: true, ..Default::default() });

        let frame = |time| egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        let _ = ctx.run(frame(0.0), |ctx| app.draw_backup(ctx));
        let output = ctx.run(frame(0.25), |ctx| app.draw_backup(ctx));
        let text: Vec<_> = output.shapes.iter().filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) => Some(text.galley.text()),
            _ => None,
        }).collect();
        assert!(text.contains(&BACKUP_RESTORE_BLOCKED), "Dialog text: {text:?}");
        assert!(!text.contains(&"Choose backup"));
        assert!(app.backup_form.as_ref().is_some_and(|form| form.path.is_empty()));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn creating_with_a_keychain_archive_can_require_a_new_password() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-keychain-create-test"));
        std::fs::create_dir_all(&dir).unwrap();
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        crypto::install_device_archive("00112233445566778899aabbccddeeff", &[7; 32], None).unwrap();
        let mut app = SifraApp::new(&cc, None, false);

        assert!(app.creation_can_define_password());
        assert!(!app.creation_requires_password());
        app.onboarding.require_master_password = true;
        assert!(app.creation_requires_password());
        app.onboarding.password = "a local password".into();
        app.onboarding.confirm = "a different password".into();
        app.create_vault();
        assert_eq!(app.onboarding.error.as_deref(), Some("Enter the same master password twice using at least 8 characters."));
        assert!(app.uses_keychain());

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unavailable_selected_vault_does_not_block_unlocking_other_vaults() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-recovery-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = storage::normalize_path(&dir.join("missing.vault"));
        let available = storage::normalize_path(&dir.join("available.vault"));
        let password = "local test password";
        let (bytes, _, _) = crypto::create(&Vault::empty(), password).unwrap();
        storage::create_vault_file(&available, &bytes).unwrap();
        let mut config = Config::default();
        config.select_vault(&available);
        config.vault.vault_id = crypto::vault_id(&bytes).unwrap().to_owned();
        config.vault.managed_id = crate::model::new_uuid();
        config.select_vault(&missing);
        storage::save_config(&config).unwrap();

        let mut app = SifraApp::new(&cc, None, false);
        assert!(app.screen == Screen::Locked);
        app.unlock_password = "wrong password".into();
        app.unlock();
        assert!(app.screen == Screen::Locked);
        app.unlock_password = password.into();
        app.unlock();
        assert!(app.screen == Screen::Unlocked);
        assert_eq!(app.vault_path, available);
        assert!(app.config.remembers(&missing));
        app.lock();

        let profile = app.locked_vault_profiles().into_iter()
            .find(|profile| Path::new(&profile.vault_path) == available).unwrap();
        app.finish_locked_vault_removal(LockedVaultRemoval { profile, delete_file: false }).unwrap();
        assert!(app.unlinked_vault_paths().contains(&available));
        app.select_vault_file(available.clone()).unwrap();
        assert!(!app.config.remembers(&available));
        app.unlock_password = password.into();
        app.unlock();
        assert!(app.config.remembers(&available));
        assert!(app.screen == Screen::Unlocked);
        app.lock();
        let profile = app.locked_vault_profiles().into_iter()
            .find(|profile| Path::new(&profile.vault_path) == available).unwrap();
        app.finish_locked_vault_removal(LockedVaultRemoval { profile, delete_file: false }).unwrap();
        storage::write_bytes_atomic(&available, b"Incompatible vault format").unwrap();
        assert!(app.select_vault_file(available.clone()).is_err());
        let detached = storage::VaultProfile { vault_path: available.to_string_lossy().into_owned(), ..Default::default() };
        app.finish_locked_vault_removal(LockedVaultRemoval { profile: detached, delete_file: true }).unwrap();
        assert!(!available.exists());
        assert!(!app.config.remembers(&available));
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn import_from_other_apps_opens_from_app_settings_and_about() {
        for tab in [SettingsTab::App, SettingsTab::About] {
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx.clone());
            let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
            app.settings_tab = tab;
            let draw = |app: &mut SifraApp, events| ctx.run(egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 800.0))),
                events,
                ..Default::default()
            }, |ctx| app.draw_settings(ctx));
            let output = draw(&mut app, vec![]);
            let pos = output.shapes.iter().find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text() == "Import from other apps" =>
                    Some(text.visual_bounding_rect().center()),
                _ => None,
            }).expect("Import from other apps button");
            let click = |pressed| egui::Event::PointerButton {
                pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE,
            };
            draw(&mut app, vec![egui::Event::PointerMoved(pos), click(true)]);
            draw(&mut app, vec![click(false)]);
            let output = draw(&mut app, vec![]);
            assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
                egui::Shape::Text(text) if text.galley.text() == "Import passwords")));
        }
    }

    #[test]
    fn deleting_an_icloud_vault_removes_only_the_matching_cloud_link() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        let target = cloud::CloudConfig {
            provider: cloud::Provider::ICloud,
            account_id: "owner".into(),
            remote_file_id: "vault-example:".into(),
            ..Default::default()
        };
        app.config.vault.cloud = cloud::CloudConfig { account_id: "other".into(), ..target.clone() };
        let dir = crypto::key_file().unwrap().parent().unwrap().to_owned();
        std::fs::create_dir_all(&dir).unwrap();
        storage::TEST_CONFIG_DIR.set(Some(dir.clone()));
        let path = dir.join("local-copy.vault");
        std::fs::write(&path, b"local vault").unwrap();
        app.config.recent_vaults.push(storage::VaultProfile {
            vault_path: path.to_string_lossy().into_owned(),
            cloud: target.clone(),
            ..Default::default()
        });
        app.handle_cloud_event(CloudEvent::ICloudVaultDeleted(target, Ok(())));
        assert_eq!(app.config.vault.cloud.provider, cloud::Provider::ICloud);
        assert_eq!(app.config.recent_vaults[0].cloud.provider, cloud::Provider::Local);
        assert_eq!(std::fs::read(&path).unwrap(), b"local vault");
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn import_vault_form_is_modal_after_choosing_an_export() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.settings_tab = SettingsTab::Vault;
        app.settings.vault_form = Some(ManagedVaultForm {
            create: true,
            import_source: Some("example-export.json".into()),
            name: "Imported vault".into(),
            ..Default::default()
        });
        let draw = |app: &mut SifraApp, events| ctx.run(egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 800.0))),
            events,
            ..Default::default()
        }, |ctx| app.draw_settings(ctx));
        draw(&mut app, vec![]);
        let output = draw(&mut app, vec![]);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "Import vault")));
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text().eq_ignore_ascii_case("Vault file path (optional)"))));
        assert!(ctx.memory(|memory| memory.top_modal_layer().is_some()));
        draw(&mut app, vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(app.settings.vault_form.is_none());
    }

    #[test]
    fn create_vault_dialog_shows_the_recovery_words_step() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.settings_tab = SettingsTab::Vault;
        app.settings.vault_form = Some(ManagedVaultForm {
            create: true,
            name: "test".into(),
            ..Default::default()
        });
        let draw = |app: &mut SifraApp, events| ctx.run(egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 800.0))),
            events,
            ..Default::default()
        }, |ctx| app.draw_settings(ctx));
        draw(&mut app, vec![]);
        let output = draw(&mut app, vec![]);
        let pos = output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "Continue" => Some(text.visual_bounding_rect().center()),
            _ => None,
        }).expect("Continue button");
        let click = |pressed| egui::Event::PointerButton {
            pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE,
        };
        draw(&mut app, vec![egui::Event::PointerMoved(pos), click(true)]);
        draw(&mut app, vec![click(false)]);
        let form = app.settings.vault_form.as_ref().unwrap();
        assert_eq!(form.recovery.words.split_whitespace().count(), 24);
        assert!(!form.recovery.saved);
        let output = draw(&mut app, vec![]);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "I saved the Recovery Words")));
    }

    #[test]
    fn last_unlinked_vault_offers_deletion_without_an_active_vault() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = crypto::key_file().unwrap().parent().unwrap().to_owned();
        storage::TEST_CONFIG_DIR.set(Some(dir.clone()));
        let path = dir.join("family.vault");
        let mut app = SifraApp::new(&cc, None, false);
        app.onboarding.file_text = path.to_string_lossy().into_owned();
        app.onboarding.password = "local password".into();
        app.onboarding.confirm = "local password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        let profile = std::mem::take(&mut app.config.vault);
        let id = profile.vault_id.clone();
        app.config.recent_vaults.push(profile);
        std::fs::write(&path, b"unrelated file").unwrap();
        app.settings_tab = SettingsTab::Vault;
        app.settings.selected_unlinked = Some(id.clone());
        let output = cc.egui_ctx.run(egui::RawInput::default(), |ctx| app.draw_settings(ctx));
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "Delete vault")));
        let target = || VaultDeletionTarget::Unlinked { path: path.clone(), identity: id.clone() };
        assert!(app.delete_settings_vault(target(), Some("local password")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"unrelated file");
        std::fs::write(&path, b"SIFR1BOX legacy fixture").unwrap();
        app.delete_settings_vault(target(), Some("local password")).unwrap();
        assert!(storage::load_config().recent_vaults.is_empty());
        assert!(!path.exists());
        storage::TEST_CONFIG_DIR.set(None);
    }

    #[test]
    fn vault_removal_requires_confirmation_and_cleans_up_the_selected_profile() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-delete-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let primary = dir.join("primary.vault");
        let secondary = dir.join("secondary.vault");
        let mut app = SifraApp::new(&cc, None, false);
        app.onboarding.file_text = primary.to_string_lossy().into_owned();
        app.onboarding.password = "primary password".into();
        app.onboarding.confirm = "primary password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        app.register_managed_vault(&ManagedVaultForm {
            path: secondary.to_string_lossy().into_owned(),
            password: "secondary password".into(),
            confirm: "secondary password".into(),
            create: true,
            ..Default::default()
        }).unwrap();
        let primary = storage::normalize_path(&primary);
        let secondary = storage::normalize_path(&secondary);
        let primary_id = app.config.vault.vault_id.clone();
        app.lock();
        let locked_primary = app.locked_vault_profiles().into_iter().next().unwrap();
        let locked_removal = LockedVaultRemoval { profile: locked_primary, delete_file: true };
        assert!(app.check_locked_vault_removal(&locked_removal).is_ok());
        assert!(primary.exists() && secondary.exists());
        app.unlock_password = "primary password".into();
        app.unlock();
        app.select_settings_vault(secondary.clone()).unwrap();
        let secondary_id = app.config.recent_vaults[0].vault_id.clone();
        let secondary_target = || VaultDeletionTarget::Linked { path: secondary.clone(), identity: secondary_id.clone() };
        assert!(app.delete_settings_vault(secondary_target(), Some("wrong password")).is_err());
        assert!(secondary.exists());
        app.delete_settings_vault(secondary_target(), Some("primary password")).unwrap();
        assert!(!secondary.exists() && !app.config.remembers(&secondary));
        app.delete_settings_vault(
            VaultDeletionTarget::Linked { path: primary.clone(), identity: primary_id },
            Some("primary password"),
        ).unwrap();
        assert!(app.screen == Screen::Onboarding && !primary.exists());
        assert!(storage::load_config().vault.vault_path.is_empty());
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cloud_restore_keeps_the_selected_filename_in_the_vault_folder() {
        let path = cloud_vault_local_path("Personal work.VAULT").unwrap();
        let folder = storage::default_vault_path();
        assert_eq!(path, storage::normalize_path(&folder.with_file_name("Personal work.VAULT")));
        for invalid in ["../other.vault", "folder\\other.vault", "folder/other.vault", "other.json"] {
            assert!(cloud_vault_local_path(invalid).is_err());
        }
    }

    #[test]
    fn cloud_import_checks_the_password_and_leaves_existing_files_in_place() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-cloud-import-test"));
        let path = dir.join("restored.vault");
        let password = "fixture password";
        let (bytes, _, _) = crypto::create(&Vault::empty(), password).unwrap();
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        let primary = app.vault_path.clone();
        app.local_archive_key = Some(crypto::archive_key(password).unwrap());
        let remote = cloud::RemoteFile {
            bytes: bytes.clone(),
            revision: "revision".into(),
            file_id: "file".into(),
            read_only: false,
        };
        app.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Dropbox));
        app.stage_cloud_import(false, path.clone(), cloud::CloudConfig::default(), Some(remote), None);
        let mut download = app.settings.cloud_import_form.as_mut().unwrap().download.take().unwrap();
        assert!(!path.exists());
        assert!(app.open_linked_bytes(&download.remote.bytes, "incorrect recovery words").is_err());
        assert!(!path.exists());

        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&path, b"existing vault file").unwrap();
        let (vault, _, salt) = app.open_linked_bytes(&download.remote.bytes, "").unwrap();
        assert!(app.save_cloud_import(&mut download, vault, salt).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing vault file");
        assert_eq!(app.vault_path, primary);
        assert!(!app.config.remembers(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_cloud_upload_checks_and_merges_before_retrying() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-sync-retry-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        std::fs::create_dir_all(&dir).unwrap();
        for provider in [cloud::Provider::Dropbox, cloud::Provider::S3, cloud::Provider::ICloud] {
            let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
            let (baseline, key) = crate::vault_file::create(&Vault::empty()).unwrap();
            let base = crypto::open_with_key(&baseline, &key).unwrap();
            let identity = crypto::vault_identity_token(&baseline).unwrap();
            app.demo = false;
            app.screen = Screen::Unlocked;
            app.config = Config::default();
            app.vault_path = dir.join(format!("{}.vault", provider.id()));
            app.key = Some(*key);
            app.salt = Some(identity);
            app.config.vault.sync_identity = Some(identity);
            app.config.vault.vault_id = base.vault_id.clone();
            app.config.vault.cloud.provider = provider;
            app.config.vault.cloud.remote_revision = "stale".into();

            let mut local = base.clone();
            local.entries.push(Entry { title: "Local edit".into(), ..Entry::blank() });
            let local_bytes = crypto::seal_with_key(&local, &key, &identity).unwrap();
            storage::write_bytes_atomic(&app.vault_path, &local_bytes).unwrap();
            storage::save_sync_baseline(&app.vault_path, &baseline).unwrap();
            app.vault = Some(local);
            app.cloud_dirty = true;

            let conflict = || cloud::CloudError::conflict("Concurrent upload");
            app.handle_cloud_event(CloudEvent::Pushed(Err(conflict()), String::new(), local_bytes.clone(), 0));
            let check = app.cloud_rx.take().unwrap().recv_timeout(Duration::from_secs(2)).unwrap();
            app.cloud_busy = false;
            let CloudEvent::Checked(_, retries) = check else { panic!("Expected an immediate remote check"); };
            assert_eq!(retries, 1);

            let mut remote = base;
            let mut remote_entry = Entry { title: "Remote edit".into(), ..Entry::blank() };
            remote_entry.passkeys.push(crate::model::Passkey {
                credential_id: "fixture-credential-id".into(),
                relying_party: "example.test".into(),
                user_name: "test-user".into(),
                user_handle: "fixture-user-handle".into(),
                private_key: "fixture-private-key".into(),
            });
            app.selected = Some(remote_entry.id.clone());
            remote.entries.push(remote_entry);
            let remote_bytes = crypto::seal_with_key(&remote, &key, &identity).unwrap();
            app.handle_cloud_event(CloudEvent::Checked(Ok(Some(cloud::RemoteFile {
                bytes: remote_bytes.clone(), revision: "latest".into(), file_id: "vault".into(), read_only: false,
            })), retries));
            let retry = app.cloud_rx.take().unwrap().recv_timeout(Duration::from_secs(2)).unwrap();
            app.cloud_busy = false;
            let CloudEvent::Pushed(_, _, merged, 1) = retry else { panic!("Expected a retry with the merged vault"); };
            let merged = crypto::open_with_key(&merged, &key).unwrap();
            assert_eq!(merged.entries.len(), 2);
            assert!(merged.entries.iter().any(|entry| entry.title == "Local edit"));
            if provider == cloud::Provider::ICloud {
                let local_after_merge = storage::read_bytes(&app.vault_path).unwrap();
                app.handle_checked(Ok(Some(cloud::RemoteFile {
                    bytes: remote_bytes.clone(), revision: "latest".into(), file_id: "vault".into(), read_only: true,
                })), 0);
                assert!(app.config.vault.cloud.read_only);
                assert!(app.pending_remote.is_some());
                assert_eq!(storage::read_bytes(&app.vault_path).unwrap(), local_after_merge);
                assert!(app.cloud_rx.is_none());
            }
            assert!(merged.entries.iter().any(|entry| entry.title == "Remote edit"));
            let output = cc.egui_ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.detail_view(ui, &mut Vec::new()));
            });
            let text: Vec<_> = output.shapes.iter().filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            }).collect();
            assert!(text.contains(&"Passkey"));
            assert!(text.contains(&"example.test · test-user"));
            assert!(!text.iter().any(|label| label.contains("fixture-")));
            assert_eq!(app.config.vault.cloud.remote_revision, "latest");
            assert_eq!(storage::read_sync_baseline(&app.vault_path), Some(remote_bytes));

            app.handle_cloud_event(CloudEvent::Pushed(Err(conflict()), String::new(), local_bytes, MAX_CLOUD_CONFLICT_RETRIES));
            assert!(app.cloud_rx.is_none());
            assert!(app.cloud_dirty);
            assert_eq!(app.settings.cloud_error.as_deref(), Some("Concurrent upload"));
        }
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cloud_icon_prompt_combines_sites_across_restored_vaults() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.offer_cloud_vault_icons(Arc::default());
        assert!(app.confirm.is_none());

        let shared = url::Url::parse("https://shared.example/").unwrap();
        let extra = url::Url::parse("https://other.example/").unwrap();
        app.offer_cloud_vault_icons(vec![shared.clone()].into());
        app.offer_cloud_vault_icons(vec![shared.clone(), extra.clone()].into());
        let Some(ConfirmDialog { action: ConfirmAction::DownloadImportedIcons { origins, report }, .. }) = app.confirm else {
            panic!("Expected an icon download prompt");
        };
        assert_eq!(&*origins, &[extra, shared]);
        assert!(report.is_empty());
    }

    #[test]
    fn cloud_batch_rejects_mismatched_words_before_restoring_any_vault() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-cloud-batch-test"));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        let words = crate::vault_file::RecoverySecret::generate().unwrap();
        let other_words = crate::vault_file::RecoverySecret::generate().unwrap();
        let download = |filename: &str, secret: &crate::vault_file::RecoverySecret| {
            let (bytes, key) = crate::vault_file::create(&Vault::empty()).unwrap();
            DownloadedCloudVault {
                primary: true,
                path: dir.join(filename),
                config: cloud::CloudConfig::default(),
                remote: cloud::RemoteFile {
                    bytes: secret.protect(&bytes, &key).unwrap(),
                    revision: String::new(),
                    file_id: filename.into(),
                    read_only: false,
                },
                warning: None,
            }
        };
        let mut first = download("first.vault", &words);
        let mut rest = [download("second.vault", &other_words)];
        assert_eq!(
            app.restore_cloud_batch(&mut first, &mut rest, &words.words()),
            Err((0, "The Recovery Words do not open second.vault.".into()))
        );
        assert!(!first.path.exists());
        assert!(!rest[0].path.exists());
    }

    #[test]
    fn totp_configuration_stays_within_the_window() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        let config = TotpConfig { secret: "JBSWY3DPEHPK3PXP".into(), ..TotpConfig::default() };
        app.totp_editor = Some(TotpEditor { field_id: "code-field".into(), config, show_secret: false, focus_key: true });
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 780.0));
        for _ in 0..4 {
            let _ = ctx.run(
                egui::RawInput { screen_rect: Some(screen), ..Default::default() },
                |ctx| app.draw_totp_editor(ctx),
            );
        }
        let dialog = ctx.memory(|memory| memory.area_rect(Id::new("totp-configure"))).unwrap();
        assert!(screen.contains_rect(dialog) && dialog.height() < screen.height() / 2.0, "{dialog:?}");
        let key_field = ctx.read_response(Id::new("totp-key")).unwrap();
        assert!(dialog.contains_rect(key_field.rect), "dialog {dialog:?}, key {:?}", key_field.rect);
    }

    #[test]
    fn opening_the_totp_editor_focuses_the_masked_key_for_paste() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.new_entry();
        let field = Field::new("One-time code", "", FieldKind::OneTimeCode);
        let id = field.id.clone();
        app.edit.as_mut().unwrap().draft.sections[0].fields.push(field);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            app.apply_action(Action::ConfigureTotp(id.clone()), ctx);
            app.draw_totp_editor(ctx);
        });
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.draw_totp_editor(ctx));
        let key = "JBSWY3DPEHPK3PXP";
        let _ = ctx.run(egui::RawInput {
            events: vec![egui::Event::Paste(key.into())], ..Default::default()
        }, |ctx| app.draw_totp_editor(ctx));
        let editor = app.totp_editor.unwrap();
        assert!(!editor.show_secret);
        assert_eq!(editor.config.secret, key);
        assert!(editor.config.is_valid());
    }

    #[test]
    fn totp_key_context_menu_requests_normal_paste() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.totp_editor = Some(TotpEditor {
            field_id: "code-field".into(), config: TotpConfig::default(), show_secret: false, focus_key: true,
        });
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 780.0));
        let mut draw = |events| ctx.run(egui::RawInput {
            screen_rect: Some(screen), events, ..Default::default()
        }, |ctx| app.draw_totp_editor(ctx));
        for _ in 0..4 { draw(vec![]); }
        let input = ctx.read_response(Id::new("totp-key")).unwrap();
        let click = |button, pos, pressed| egui::Event::PointerButton {
            pos, button, pressed, modifiers: egui::Modifiers::NONE,
        };
        let pos = input.rect.center();
        draw(vec![egui::Event::PointerMoved(pos)]);
        draw(vec![click(egui::PointerButton::Secondary, pos, true)]);
        draw(vec![click(egui::PointerButton::Secondary, pos, false)]);
        assert!(ctx.read_response(input.id).unwrap().context_menu_opened());
        let menu = egui::Popup::context_menu(&input).get_id();
        draw(vec![]);
        let pos = ctx.memory(|memory| memory.area_rect(menu)).unwrap().center();
        draw(vec![egui::Event::PointerMoved(pos)]);
        draw(vec![click(egui::PointerButton::Primary, pos, true)]);
        let output = draw(vec![click(egui::PointerButton::Primary, pos, false)]);
        assert!(output.viewport_output[&egui::ViewportId::ROOT].commands.contains(&ViewportCommand::RequestPaste));
        let key = "JBSWY3DPEHPK3PXP";
        draw(vec![egui::Event::Paste(key.into())]);
        assert_eq!(app.totp_editor.unwrap().config.secret, key);
    }

    #[test]
    fn missing_secondary_vaults_reappear_when_the_file_returns() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-missing-vault-test"));
        let primary = dir.join("primary.vault");
        let secondary = dir.join("secondary.vault");
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.vault_path = primary.clone();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&primary, b"fixture file").unwrap();
        app.config.vault.vault_path = primary.to_string_lossy().into_owned();
        app.config.recent_vaults.push(storage::VaultProfile {
            vault_path: secondary.to_string_lossy().into_owned(),
            managed_id: "secondary-id".into(),
            ..Default::default()
        });

        assert_eq!(app.vault_profiles(), vec![(primary.clone(), String::new())]);
        assert_eq!(app.config.recent_vaults.len(), 1);
        app.config.vault_browser_selection = VaultBrowserSelection::Managed("secondary-id".into());
        app.restore_vault_selection().unwrap();
        assert_eq!(app.vault_path, primary);
        app.all_vaults = true;
        app.other_entries.insert(secondary.clone(), vec![Entry::blank()]);
        assert!(!app.scoped_entries().any(|(path, _)| path == secondary));

        std::fs::write(&secondary, []).unwrap();
        assert!(app.scoped_entries().any(|(path, _)| path == secondary));
        assert_eq!(
            app.vault_profiles(),
            vec![(primary, String::new()), (secondary, "secondary-id".into())]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn copied_pairing_request_image_round_trips() {
        let request = format!("sifra:pair:1:{}", "aZ9-sK2_".repeat(10));
        let image = pairing_code_image(&request).unwrap();
        let mut png = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(image).write_to(&mut png, image::ImageFormat::Png).unwrap();
        png.set_position(0);
        assert_eq!(decode_qr_image_reader(png, pairing_qr_prefix(false)).unwrap(), request);
    }

    #[test]
    fn hidden_pairing_preview_does_not_decode_as_a_reply() {
        let reply = format!("sifra:reply:1:{}", "aZ9-sK2_".repeat(18));
        let preview = blurred_pairing_code(&reply).unwrap();
        let size = preview.size[0] as u32;
        let pixels = preview.pixels.iter().map(|pixel| pixel.r()).collect();
        let gray = image::GrayImage::from_raw(size, size, pixels).unwrap();
        let displayed = image::imageops::resize(&gray, size * 5, size * 5, image::imageops::FilterType::Triangle);
        assert!(decode_qr_image(displayed.into(), pairing_qr_prefix(true)).is_err());
    }

    #[test]
    fn new_entry_starts_with_username_and_password() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.apply_action(Action::NewEntry, &ctx);
        let fields: Vec<_> = app.edit.as_ref().unwrap().draft.all_fields()
            .map(|field| (field.label.as_str(), field.kind, field.value.as_str()))
            .collect();
        assert_eq!(fields, [("Username", FieldKind::Text, ""), ("Password", FieldKind::Password, "")]);
    }

    #[test]
    fn new_entry_from_codes_starts_with_one_blank_totp_field() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.view = View::OneTimeCodes;
        app.apply_action(Action::NewEntry, &ctx);
        let draft = &app.edit.as_ref().unwrap().draft;
        let fields: Vec<_> = draft.all_fields().collect();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind, FieldKind::OneTimeCode);
        assert!(fields[0].value.is_empty());
    }

    #[test]
    fn code_list_row_opens_from_the_row_and_copies_from_its_button() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let entry = Entry::blank();
        let config = TotpConfig { secret: "JBSWY3DPEHPK3PXP".into(), ..TotpConfig::default() };
        let draw = |events| {
            let mut rect = Rect::NOTHING;
            let mut open = false;
            let mut actions = Vec::new();
            let _ = ctx.run(egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(338.0, 200.0))),
                events,
                ..Default::default()
            }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let response = code_list_row(ui, "Entry", &entry, None, &config, true, &mut actions);
                    rect = response.rect;
                    open = response.clicked();
                });
            });
            (rect, open, actions)
        };
        let (rect, _, _) = draw(Vec::new());
        for (pos, copies) in [
            (rect.left_center() + Vec2::new(25.0, 0.0), false),
            (rect.left_center() + Vec2::new(60.0, 10.0), false),
            (rect.right_center() - Vec2::new(5.0, 0.0), false),
            (rect.right_center() + Vec2::new(20.0, 0.0), true),
        ] {
            draw(vec![egui::Event::PointerMoved(pos)]);
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            draw(vec![button(true)]);
            let (_, open, actions) = draw(vec![button(false)]);
            assert_eq!(open, !copies);
            if copies {
                assert!(matches!(&actions[..], [Action::Copy(code, label)] if code.len() == 6 && label == "One-time code"));
            } else {
                assert!(actions.is_empty());
            }
        }
    }

    #[test]
    fn search_uses_entry_names_until_all_fields_are_enabled() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        let mut entry = Entry { title: "Work Account".into(), ..Entry::blank() };
        let code = TotpConfig { secret: "JBSWY3DPEHPK3PXP".into(), ..TotpConfig::default() };
        entry.sections[0].fields.push(Field::new("Login", "someone@example.test", FieldKind::Email));
        entry.sections[0].fields.push(Field::new("Code", &code.encode(), FieldKind::OneTimeCode));
        let mut vault = Vault::empty();
        vault.entries.push(entry);
        app.vault = Some(vault);
        app.view = View::All;

        app.search = "ACCOUNT work".into();
        assert_eq!(app.visible_entries().len(), 1);
        app.search = "example.test".into();
        assert!(app.visible_entries().is_empty());
        assert!(app.code_rows(true).is_empty());

        app.search_all_fields = true;
        assert_eq!(app.visible_entries().len(), 1);
        assert_eq!(app.code_rows(true).len(), 1);
        app.search = code.secret;
        assert!(app.visible_entries().is_empty());
        app.search_all_fields = false;
        app.search = "example.test".into();
        assert!(app.visible_entries().is_empty());
    }

    #[test]
    fn refresh_shortcut_requires_the_command_modifier() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SifraApp::new(&cc, Some(PathBuf::new()), false);
        app.demo = false;
        app.vault_path = std::env::temp_dir().join(crate::model::new_id("sifra-shortcut-test"));
        app.key = Some([0; 32]);
        app.salt = Some([0; 16]);
        app.config = Config::default();
        app.config.vault.sync_identity = app.salt;
        app.config.vault.cloud.provider = cloud::Provider::Dropbox;
        let mut press_r = |modifiers| {
            let _ = ctx.run(egui::RawInput {
                modifiers,
                events: [true, false].map(|pressed| egui::Event::Key {
                    key: egui::Key::R,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers,
                }).into(),
                ..Default::default()
            }, |ctx| app.handle_shortcuts(ctx));
            app.cloud_rx.is_some()
        };

        assert!(!press_r(egui::Modifiers::NONE));
        assert!(press_r(egui::Modifiers::COMMAND));
    }

    #[test]
    fn background_sync_survives_navigation_between_vaults() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-sync-navigation-test"));
        let primary = dir.join("primary.vault");
        let secondary = dir.join("secondary.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = Config::default();
        app.onboarding.file_text = primary.to_string_lossy().into_owned();
        app.onboarding.password = "primary-password".into();
        app.onboarding.confirm = "primary-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        app.register_managed_vault(&ManagedVaultForm {
            path: secondary.to_string_lossy().into_owned(),
            password: "secondary-password".into(),
            confirm: "secondary-password".into(),
            create: true,
            ..Default::default()
        }).unwrap();

        let primary = storage::normalize_path(&primary);
        let secondary = storage::normalize_path(&secondary);
        app.select_settings_vault(secondary.clone()).unwrap();
        let (settings_tx, settings_rx) = std::sync::mpsc::channel();
        let worker = app.settings_vault.as_mut().unwrap();
        worker.cloud_busy = true;
        worker.cloud_rx = Some(settings_rx);

        app.select_settings_vault(primary.clone()).unwrap();
        assert_eq!(app.settings_selection.as_deref(), Some(primary.as_path()));
        assert!(app.syncing_settings_vaults.contains_key(&secondary));

        let (primary_tx, primary_rx) = std::sync::mpsc::channel();
        app.cloud_busy = true;
        app.cloud_rx = Some(primary_rx);
        app.open_browsing_vault(secondary.clone()).unwrap();
        assert_eq!(app.vault_path, secondary);
        assert!(app.cloud_busy);

        drop(settings_tx);
        app.poll_cloud(&ctx);
        assert!(app.settings.cloud_error.is_some());
        assert!(app.syncing_settings_vaults.contains_key(&primary));
        drop(primary_tx);
        let mut input = egui::RawInput::default();
        input.viewports.get_mut(&egui::ViewportId::ROOT).unwrap().minimized = Some(true);
        let mut frame = eframe::Frame::_new_kittest();
        let _ = ctx.run(input, |ctx| eframe::App::logic(&mut app, ctx, &mut frame));
        assert!(!app.syncing_settings_vaults.contains_key(&primary));
        assert_eq!(app.vault_path, secondary);

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn move_entry_persists_both_desktop_vaults() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-move-entry-test"));
        let source = dir.join("source.vault");
        let target = dir.join("target.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = Config::default();
        app.onboarding.file_text = source.to_string_lossy().into_owned();
        app.onboarding.password = "local-password".into();
        app.onboarding.confirm = "local-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        app.register_managed_vault(&ManagedVaultForm {
            path: target.to_string_lossy().into_owned(),
            password: "local-password".into(),
            confirm: "local-password".into(),
            create: true,
            ..Default::default()
        }).unwrap();
        let source = storage::normalize_path(&source);
        let target = storage::normalize_path(&target);
        let mut entry = Entry::blank();
        entry.title = "Original".into();
        entry.favorite = true;
        app.vault.as_mut().unwrap().upsert(entry.clone());
        app.save_vault().unwrap();
        app.show_vault_selection(None).unwrap();

        app.move_entry_to(&entry.id, &source, &target).unwrap();
        let source_disk = crypto::open_with_key(&storage::read_bytes(&source).unwrap(), &app.key.unwrap()).unwrap();
        assert!(source_disk.entries.is_empty());
        let target_disk = app.open_managed_vault(&target, &app.config.recent_vaults[0].managed_id).unwrap().0;
        assert_eq!(target_disk.entries, vec![entry.clone()]);
        assert_eq!(app.other_entries.get(&target), Some(&vec![entry]));

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_scope_shows_reused_entries_from_other_vaults_and_keeps_the_origin() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-audit-scope-test"));
        let primary = dir.join("primary.vault");
        let secondary = dir.join("secondary.vault");
        let unrelated = dir.join("unrelated.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = Config::default();
        app.onboarding.file_text = primary.to_string_lossy().into_owned();
        app.onboarding.password = "local-password".into();
        app.onboarding.confirm = "local-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        for path in [&secondary, &unrelated] {
            app.register_managed_vault(&ManagedVaultForm {
                path: path.to_string_lossy().into_owned(),
                create: true,
                ..Default::default()
            }).unwrap();
        }
        let primary = storage::normalize_path(&primary);
        let secondary = storage::normalize_path(&secondary);
        let unrelated = storage::normalize_path(&unrelated);
        let mut rows = Vec::new();
        for (path, title, passwords) in [
            (&primary, "Original login", &["first shared"][..]),
            (&secondary, "Related login", &["first shared", "second shared"][..]),
            (&unrelated, "Unrelated login", &["second shared"][..]),
        ] {
            app.open_browsing_vault(path.clone()).unwrap();
            let mut entry = Entry::blank();
            entry.title = title.into();
            for password in passwords { entry.sections[0].fields.push(Field::new("Secret", password, FieldKind::Password)); }
            app.vault.as_mut().unwrap().upsert(entry.clone());
            app.save_vault().unwrap();
            rows.push(entry);
        }
        app.choose_vault(Some(primary.clone())).unwrap();
        app.view = View::PasswordAudit;
        app.update_password_audit(&cc.egui_ctx, false);
        let output = cc.egui_ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.draw_password_audit(ui, &mut Vec::new()));
        });
        let text: Vec<_> = output.shapes.iter().filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) => Some(text.galley.text()),
            _ => None,
        }).collect();
        assert!(text.contains(&"Original login"));
        assert!(text.contains(&"Related login"));
        assert!(!text.contains(&"Unrelated login"));

        let field = rows[1].sections[0].fields.iter().find(|field| field.value == "first shared").unwrap();
        app.apply_action(Action::SelectFrom(secondary.clone(), rows[1].id.clone(), vec![field.id.clone()]), &cc.egui_ctx);
        assert!(app.view == View::PasswordAudit);
        assert_eq!(app.audit_scope.as_ref(), Some(&primary));
        assert_eq!(app.vault_path, secondary);
        assert_eq!(app.audited_fields(&rows[1]), &[field.id.clone()]);

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn trash_restores_an_entry_to_its_original_vault_from_all_vaults() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-trash-test"));
        let primary = dir.join("primary.vault");
        let secondary = dir.join("secondary.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = Config::default();
        app.onboarding.file_text = primary.to_string_lossy().into_owned();
        app.onboarding.password = "local-password".into();
        app.onboarding.confirm = "local-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        app.register_managed_vault(&ManagedVaultForm {
            path: secondary.to_string_lossy().into_owned(),
            create: true,
            ..Default::default()
        }).unwrap();
        let primary = storage::normalize_path(&primary);
        let secondary = storage::normalize_path(&secondary);
        app.open_browsing_vault(secondary.clone()).unwrap();

        let mut entry = Entry::blank();
        entry.title = "An original title".into();
        app.vault.as_mut().unwrap().upsert(entry.clone());
        app.save_vault().unwrap();
        app.delete_entry(&entry.id);
        assert!(app.vault.as_ref().unwrap().find(&entry.id).is_none());
        app.open_browsing_vault(primary.clone()).unwrap();
        app.show_vault_selection(None).unwrap();
        app.open_trash();
        assert!(app.view == View::Trash);
        app.search = "ORIGINAL".into();
        assert_eq!(app.visible_trash_rows().len(), 1);
        app.search = "absent".into();
        assert!(app.visible_trash_rows().is_empty());
        app.search.clear();
        let row = app.trash_panel.as_ref().unwrap().rows[0].clone();
        assert_eq!(row.path, secondary);
        assert_eq!(row.id, entry.id);

        let (_, profile_id) = app.vault_profiles().into_iter()
            .find(|(path, _)| path == &secondary).unwrap();
        let mut worker = app.make_settings_vault(&secondary, &profile_id).unwrap();
        worker.cloud_busy = true;
        app.syncing_settings_vaults.insert(secondary.clone(), worker);
        assert!(matches!(app.update_trash(&row, true), Ok(TrashUpdate::WaitingForSync)));
        app.trash_panel.as_mut().unwrap().selected = vec![row.clone()];
        app.trash_panel.as_mut().unwrap().retry = Some((row, Instant::now()));
        let _ = cc.egui_ctx.run(egui::RawInput::default(), |ctx| app.draw_trash(ctx));
        assert!(app.trash_panel.as_ref().unwrap().retry.is_some());
        assert!(app.trash_panel.as_ref().unwrap().error.is_none());
        app.syncing_settings_vaults.remove(&secondary);
        let _ = cc.egui_ctx.run(egui::RawInput::default(), |ctx| app.draw_trash(ctx));
        assert!(app.trash_panel.as_ref().unwrap().retry.is_none());
        assert!(app.trash_panel.as_ref().unwrap().rows.is_empty());
        assert!(app.trash_panel.as_ref().unwrap().selected.is_empty());
        assert_eq!(app.vault_path, primary);
        assert!(app.vault.as_ref().unwrap().find(&entry.id).is_none());
        assert_eq!(app.other_entries.get(&secondary), Some(&vec![entry]));
        app.open_trash();
        assert!(app.trash_panel.as_ref().unwrap().rows.is_empty());

        let (vault, key, _) = app.open_managed_vault(&secondary, &profile_id).unwrap();
        let unrelated_key = crate::vault_file::random::<32>().unwrap();
        crate::trash::stage(&vault.vault_id, &key, &Entry::blank()).unwrap();
        crate::trash::stage(&vault.vault_id, &unrelated_key, &Entry::blank()).unwrap();
        app.open_trash();
        let panel = app.trash_panel.as_ref().unwrap();
        assert_eq!(panel.rows.len(), 1);
        assert_eq!(panel.unreadable.get(&secondary), Some(&1));
        let before = std::fs::read(&secondary).unwrap();
        app.empty_trash(panel).unwrap();
        let contents = crate::trash::list(&vault, &key).unwrap();
        assert!(contents.items.is_empty());
        assert_eq!(contents.unreadable, 0);
        assert_eq!(std::fs::read(&secondary).unwrap(), before);

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn switching_selected_vaults_preserves_their_profiles() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-switch-test"));
        let personal = dir.join("personal.vault");
        let work = dir.join("work.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&cc, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = Config::default();
        app.onboarding.file_text = personal.to_string_lossy().into_owned();
        app.onboarding.password = "personal-password".into();
        app.onboarding.confirm = "personal-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        assert!(app.screen == Screen::Unlocked);
        assert!(crate::model::is_uuid(&app.config.vault.vault_id));
        app.config.vault.cloud.remote_name = "personal-cloud.vault".into();
        let original_registration = app.config.vault.managed_id.clone();
        app.register_managed_vault(&ManagedVaultForm {
            path: work.to_string_lossy().into_owned(),
            password: "work-password".into(),
            confirm: "work-password".into(),
            create: true,
            ..Default::default()
        }).unwrap();
        let work = storage::normalize_path(&work);
        let personal = storage::normalize_path(&personal);
        app.select_settings_vault(work.clone()).unwrap();
        let work_registration = app.config.recent_vaults.iter()
            .find(|profile| Path::new(&profile.vault_path) == work).unwrap().managed_id.clone();
        assert_ne!(work_registration, original_registration);
        assert_eq!(app.vault_path, personal);
        assert_eq!(app.local_archive_key.as_deref(), Some(&*crypto::archive_key("personal-password").unwrap()));
        app.open_browsing_vault(work.clone()).unwrap();
        assert_eq!(app.config.vault.managed_id, work_registration);
        assert_ne!(app.config.vault.cloud.remote_name, "personal-cloud.vault");
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let work_vault_id = {
            let vault = app.vault.as_mut().unwrap();
            crate::browser_login::save(vault, "https://example.com", None, "work-user", "test-password").unwrap();
            let id = vault.vault_id.clone();
            app.save_vault().unwrap();
            id
        };
        app.lock();
        assert!(app.screen == Screen::Locked);
        assert_eq!(app.vault_path, work);
        app.unlock_password = "wrong local password".into();
        app.unlock();
        assert!(app.screen == Screen::Locked);
        app.unlock_password = "personal-password".into();
        app.unlock();
        assert!(app.screen == Screen::Unlocked);
        assert_eq!(app.config.vault.vault_path, work.to_string_lossy());
        app.open_browsing_vault(personal.clone()).unwrap();
        assert_eq!(app.config.vault.managed_id, original_registration);
        assert_eq!(app.config.vault.cloud.remote_name, "personal-cloud.vault");
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let site = "https://example.com";
            assert!(app.browser_other_logins(site, 100).is_empty());
            assert!(app.browser_vault(&work_vault_id, false).is_err());
            app.show_vault_selection(None).unwrap();
            let logins = app.browser_other_logins(site, 100);
            assert_eq!(logins.len(), 1);
            assert_eq!(logins[0]["vault"], work_vault_id);
            assert_eq!(logins[0]["vaultName"], "work");
            let section = logins[0]["id"].as_str().unwrap();
            let vault = app.browser_vault(&work_vault_id, false).unwrap();
            assert!(crate::browser_login::fill(&vault, site, section).is_ok());
            assert!(crate::browser_login::fill(&vault, "https://other.example.com", section).is_err());
            app.show_vault_selection(Some(personal.clone())).unwrap();
            assert!(app.browser_vault(&work_vault_id, false).is_err());
            assert!(app.browser_vault(&work_vault_id, true).is_ok());
            let search = app.browser_search_entries("WORK work-user");
            assert_eq!(search["entries"].as_array().unwrap().len(), 1);
            assert_eq!(search["entries"][0]["vaultName"], "work");
            assert_eq!(search["entries"][0]["website"], site);
            let review = app.browser_review_login(site, "work-user", "replacement");
            assert_eq!(review["updates"][0]["vault"], work_vault_id);
            assert_eq!(review["newLogins"].as_array().unwrap().len(), 2);
            assert_eq!(review["newLogins"][1]["vault"], work_vault_id);
            app.browser_save_to_vault(&work_vault_id, site, None, None, "new-work-user", "new password").unwrap();
            assert_eq!(app.vault_path, personal);
            assert!(app.browser_review_login(site, "new-work-user", "new password")["newLogins"].is_null());
            let revision = review["updates"][0]["revision"].as_i64();
            app.open_browsing_vault(work.clone()).unwrap();
            assert!(app.browser_save_reviewed(site, Some(section), Some(i64::MAX), "work-user", "replacement").is_err());
            app.browser_save_reviewed(site, Some(section), revision, "work-user", "replacement").unwrap();
            let duplicate = app.browser_review_login(site, "work-user", "replacement");
            assert!(duplicate["newLogins"].is_null());
            assert!(duplicate["updates"].as_array().unwrap().is_empty());
            app.open_browsing_vault(personal.clone()).unwrap();
            let (entry_id, revision) = {
                let vault = app.browser_vault(&work_vault_id, true).unwrap();
                let entry = vault.entries.iter().find(|entry| entry.sections.iter().any(|candidate| candidate.id == section)).unwrap();
                (entry.id.clone(), entry.updated_at)
            };
            let new_site = "https://login.example.com";
            app.browser_set_entry_website(&work_vault_id, &entry_id, section, new_site, revision).unwrap();
            assert_eq!(app.vault_path, personal);
            let vault = app.browser_vault(&work_vault_id, true).unwrap();
            assert!(crate::browser_login::fill(&vault, new_site, section).is_ok());
            assert!(crate::browser_login::fill(&vault, site, section).is_err());
        }
        app.lock();
        let (replacement, _) = crate::vault_file::create(&Vault::empty()).unwrap();
        storage::write_bytes_atomic(&work, &replacement).unwrap();
        app.unlock_password = "personal-password".into();
        app.unlock();
        assert!(app.screen == Screen::Unlocked);
        assert_eq!(app.vault_path, personal);
        assert_eq!(app.config.vault.managed_id, original_registration);
        let work_profile = app.config.recent_vaults.iter().find(|profile| profile.managed_id == work_registration).unwrap();
        assert!(app.open_managed_vault(&work, &work_profile.managed_id).is_err());
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn json_import_and_rename_move_the_vault_file_with_its_name() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-import-name-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let primary = dir.join("primary.vault");
        let source = dir.join("export.json");
        let file = dir.join("imported.vault");
        let mut app = SifraApp::new(&cc, None, false);
        app.onboarding.file_text = primary.to_string_lossy().into_owned();
        app.onboarding.password = "primary password".into();
        app.onboarding.confirm = "primary password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();

        let mut backup = Vault::empty();
        let mut entry = Entry::blank();
        entry.title = "Imported entry".into();
        entry.sections[0].fields[2].value = "https://example.test/sign-in".into();
        backup.entries.push(entry);
        let mut second_entry = Entry::blank();
        second_entry.sections[0].fields[2].value = "https://example.test/account".into();
        backup.entries.push(second_entry);
        std::fs::write(&source, crate::entry_import::export_json(&backup).unwrap()).unwrap();
        app.settings.vault_form = Some(ManagedVaultForm {
            recovery: NewVaultRecovery::default(),
            create: true,
            import_source: Some(source.to_string_lossy().into_owned()),
            name: "Imported Work".into(),
            path: file.to_string_lossy().into_owned(),
            password: "import password".into(),
            confirm: "import password".into(),
        });
        app.submit_managed_vault();
        let Some(ConfirmDialog { action: ConfirmAction::DownloadImportedIcons { origins, report }, body, .. }) = app.confirm.take() else {
            panic!("Expected an icon download confirmation after importing");
        };
        assert_eq!(origins.as_ref(), &[url::Url::parse("https://example.test/").unwrap()]);
        assert_eq!(report.as_ref(), &["Imported 2 items."]);
        assert!(body.starts_with("Download website icons"));
        assert!(!app.config.website_icons);

        let mut local_entry = Entry::blank();
        local_entry.sections[0].fields[2].value = "https://local.example.test/home".into();
        app.vault.as_mut().unwrap().entries.push(local_entry);
        assert_eq!(
            app.all_website_icon_origins(),
            [
                url::Url::parse("https://example.test/").unwrap(),
                url::Url::parse("https://local.example.test/").unwrap(),
            ]
        );
        assert!(!app.all_vaults);

        let file = storage::normalize_path(&file);
        assert_eq!(app.vault_name(&file), "Imported Work");
        app.open_browsing_vault(file.clone()).unwrap();
        assert_eq!(app.vault.as_ref().unwrap().entries[0].title, "Imported entry");
        app.config.vault.cloud.remote_name = "keep-this-remote.vault".into();
        let registration = app.config.vault.managed_id.clone();
        let original = std::fs::read(&file).unwrap();
        assert!(app.rename_current_vault(" ").is_err());
        assert!(app.rename_current_vault("primary").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), original);
        app.rename_current_vault(" Work archive ").unwrap();

        let renamed = storage::normalize_path(&dir.join("Work archive.vault"));
        assert!(!file.exists());
        let (renamed_vault, _, _) = crypto::open(&std::fs::read(&renamed).unwrap(), "primary password").unwrap();
        assert_eq!(renamed_vault.entries[0].title, "Imported entry");
        assert_eq!(app.vault_path, renamed);
        let profile = storage::load_config().vault;
        assert_eq!(profile.display_name.as_deref(), Some("Work archive"));
        assert_eq!(profile.vault_path, renamed.to_string_lossy());
        assert_eq!(profile.managed_id, registration);
        assert_eq!(profile.cloud.remote_name, "keep-this-remote.vault");
        assert_eq!(app.vault_name(&renamed), "Work archive");
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn renaming_the_selected_vault_updates_its_path() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-rename-primary-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let original = dir.join("personal.vault");
        let mut app = SifraApp::new(&cc, None, false);
        app.onboarding.file_text = original.to_string_lossy().into_owned();
        app.onboarding.password = "primary password".into();
        app.onboarding.confirm = "primary password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        let original = storage::normalize_path(&original);

        app.rename_current_vault("Work account.vault").unwrap();

        let renamed = storage::normalize_path(&dir.join("Work account.vault"));
        assert!(!original.exists());
        assert!(renamed.exists());
        assert_eq!(app.vault_path, renamed);
        assert_eq!(app.config.vault.vault_path, renamed.to_string_lossy());
        assert_eq!(app.config.vault.display_name.as_deref(), Some("Work account"));
        assert_eq!(storage::load_config().vault.vault_path, renamed.to_string_lossy());
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn native_export_creates_an_openable_copy_without_changing_the_active_vault() {
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-native-export-test"));
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let source = dir.join("original.vault");
        let backup = dir.join("backup.vault");
        let password = "vault password";
        let mut app = SifraApp::new(&cc, None, false);
        app.onboarding.file_text = source.to_string_lossy().into_owned();
        app.onboarding.password = password.into();
        app.onboarding.confirm = password.into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        let original = storage::read_bytes(&source).unwrap();

        assert!(app.export_vault(ExportFormat::Vault, &source).is_err());
        assert!(app.export_vault(ExportFormat::Vault, &dir.join("wrong.json")).is_err());
        app.export_vault(ExportFormat::Vault, &backup).unwrap();
        let exported = storage::read_bytes(&backup).unwrap();
        assert_eq!(exported, original);
        let (vault, _, _) = crypto::open(&exported, password).unwrap();
        assert_eq!(vault.vault_id, app.config.vault.vault_id);
        assert!(!app.config.remembers(&storage::normalize_path(&backup)));
        assert_eq!(app.vault_path, storage::normalize_path(&source));
        assert_eq!(storage::read_bytes(&source).unwrap(), original);

        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tag_picker_stays_open_when_clicking_and_typing_in_its_field() {
        let ctx = egui::Context::default();
        let popup_id = Id::new(("entry-tag-picker", "entry"));
        let mut tags = Vec::new();
        let mut draw = |events| {
            let _ = ctx.run(egui::RawInput { events, ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| edit_tags(ui, "entry", &mut tags, &[]));
            });
        };

        egui::Popup::open_id(&ctx, popup_id);
        draw(vec![]);
        draw(vec![]);
        let input_pos = ctx.read_response(popup_id.with("name")).unwrap().rect.center();
        for pressed in [true, false] {
            draw(vec![
                egui::Event::PointerMoved(input_pos),
                egui::Event::PointerButton {
                    pos: input_pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert!(egui::Popup::is_id_open(&ctx, popup_id));

        draw(vec![egui::Event::Text("#personal".into())]);
        draw(vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert_eq!(tags, ["personal"]);
        assert!(!egui::Popup::is_id_open(&ctx, popup_id));
    }

    #[test]
    fn discarding_asks_only_if_the_draft_changed() {
        let mut original = Entry::blank();
        original.tags.push("preselected".into());
        let mut edit = EditState { original: original.clone(), draft: original, is_new: true };
        assert!(!edit.needs_discard_confirmation());
        edit.draft.updated_at += 1;
        assert!(!edit.needs_discard_confirmation());
        edit.draft.sections[0].fields[0].value = "changed".into();
        assert!(edit.needs_discard_confirmation());
        edit.draft.sections[0].fields[0].value.clear();
        assert!(!edit.needs_discard_confirmation());
    }

    #[test]
    fn changing_field_type_only_renames_the_default_label() {
        let mut field = Field::new(Field::DEFAULT_LABEL, "value", FieldKind::Text);
        field.change_kind(FieldKind::Text);
        assert_eq!(field.label, Field::DEFAULT_LABEL);
        field.change_kind(FieldKind::Url);
        assert_eq!(field.label, "Link");
        assert_eq!(field.value, "value");

        field.change_kind(FieldKind::Email);
        assert_eq!(field.label, "Link");
        field.label = "My verification code".into();
        field.change_kind(FieldKind::OneTimeCode);
        assert_eq!(field.label, "My verification code");
        assert!(field.value.is_empty());
    }

    #[test]
    fn adding_fields_suggests_missing_main_labels_in_order() {
        let mut draft = Entry::blank();
        draft.sections[0].fields.clear();
        let main = draft.sections[0].id.clone();
        let mut extra = Section::new("Other login");
        extra.fields.push(Field::new("Username", "", FieldKind::Text));
        let extra_id = extra.id.clone();
        draft.sections.push(extra);
        let mut edit = EditState { original: draft.clone(), draft, is_new: false };

        for (label, kind) in [
            ("Username", FieldKind::Text),
            ("Password", FieldKind::Password),
            ("New field", FieldKind::Text),
            ("New field", FieldKind::Text),
        ] {
            edit.add_field(&main);
            let added = edit.draft.sections[0].fields.last().unwrap();
            assert_eq!(added.label, label);
            assert_eq!(added.kind, kind);
            assert!(added.value.is_empty());
        }
        edit.draft.sections[0].fields[0].label = " username ".into();
        edit.add_field(&main);
        assert_eq!(edit.draft.sections[0].fields.last().unwrap().label, "New field");

        edit.add_field(&extra_id);
        assert_eq!(edit.draft.sections[1].fields.last().unwrap().label, "New field");
    }

    #[test]
    fn tab_and_shift_tab_follow_values_across_sections() {
        let mut draft = Entry::blank();
        let mut next_section = Section::new("Second section");
        next_section.fields.push(Field::new("Extra", "", FieldKind::Text));
        let extra = editor_value_id(&next_section.fields[0].id);
        draft.sections.push(next_section);
        let title = editor_title_id(&draft.id);
        let first = editor_value_id(&draft.sections[0].fields[0].id);
        let notes = editor_value_id(&draft.sections[0].fields[3].id);
        let ctx = egui::Context::default();

        for (from, target, modifiers) in [
            (title, first, egui::Modifiers::NONE),
            (notes, extra, egui::Modifiers::NONE),
            (extra, notes, egui::Modifiers::SHIFT),
            (first, title, egui::Modifiers::SHIFT),
        ] {
            let input = egui::RawInput {
                modifiers,
                events: vec![egui::Event::Key {
                    key: egui::Key::Tab,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers,
                }],
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                ctx.memory_mut(|memory| memory.request_focus(from));
                focus_editor_input(ctx, &draft);
                assert_eq!(ctx.memory(|memory| memory.focused()), Some(target));
                assert!(!ctx.input(|input| input.key_pressed(egui::Key::Tab)));
            });
        }
    }

}

struct NerdState {
    text: String,
    initial_text: String,
    error: Option<NerdError>,
    from_edit: bool,
}

#[derive(Default)]
struct NewVaultRecovery {
    words: zeroize::Zeroizing<String>,
    revealed: bool,
    saved: bool,
    pdf_path: Option<String>,
}

impl NewVaultRecovery {
    fn show(&mut self, ui: &mut egui::Ui, name: &str, actions: &mut Vec<Action>) -> Result<(), String> {
        if self.words.is_empty() { return Ok(()); }
        ui.label("Save these 24 Recovery Words to recover this vault.");
        recovery_words_box(ui, &self.words, &mut self.revealed);
        if let Some(path) = self.pdf_path.as_mut() {
            settings_text(ui, "Save .pdf as", path, "new-vault-pdf", false);
        }
        let save_pdf = ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                actions.push(Action::Copy(self.words.to_string(), "Recovery Words".into()));
            }
            let ready = self.pdf_path.as_ref().is_none_or(|path| !path.trim().is_empty());
            ui.add_enabled(ready, egui::Button::new("Save PDF")).clicked()
        }).inner;
        if save_pdf {
            if let Some(path) = self.pdf_path.as_ref() {
                let pdf = recovery_words_pdf(&self.words, &[("Vault", name)])?;
                write_recovery_words_pdf(storage::expand_tilde(path.trim()), &pdf)?;
            } else if let Some(path) = pick_export_file("Save Recovery Words PDF", "Sifra Recovery Words.pdf", "pdf") {
                write_recovery_words_pdf(path, &recovery_words_pdf(&self.words, &[("Vault", name)])?)?;
            } else if !HAS_NATIVE_PICKER {
                self.pdf_path = Some(String::new());
            }
        }
        theme::checkbox(ui, &mut self.saved, "I saved the Recovery Words");
        Ok(())
    }

    fn secret(&self) -> Result<crate::vault_file::RecoverySecret, String> {
        #[cfg(test)]
        if self.words.is_empty() { return crate::vault_file::RecoverySecret::generate(); }
        if !self.saved { return Err("Save the Recovery Words first.".into()); }
        crate::vault_file::RecoverySecret::parse(&self.words)
    }
}

fn recovery_words_box(ui: &mut egui::Ui, words: &str, revealed: &mut bool) {
    egui::Frame::new().fill(theme::c_input()).stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(8).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
            ui.horizontal(|ui| {
                let width = (ui.available_width() - 28.0).max(0.0);
                ui.add_sized([width, 24.0], egui::Label::new(if *revealed { words } else { "••••••••" }).wrap().selectable(false));
                let (icon, label) = if *revealed { (Icon::EyeOff, "Hide Recovery Words") }
                    else { (Icon::Eye, "Show Recovery Words") };
                if theme::icon_button(ui, icon, label, 24.0, theme::c_dim()).clicked() {
                    *revealed = !*revealed;
                }
            });
        });
}

#[derive(Default)]
struct OnboardingState {
    recovery: NewVaultRecovery,
    define_recovery_password: bool,
    require_master_password: bool,
    create_mode: bool,
    vault_name: String,
    password: String,
    #[allow(dead_code)]
    confirm: String,
    file_text: String,
    error: Option<String>,
    existing_mode: bool,
    restore_cloud: bool,
    existing_path: String,
}

#[derive(Default)]
struct ManagedVaultForm {
    recovery: NewVaultRecovery,
    create: bool,
    import_source: Option<String>,
    name: String,
    path: String,
    password: String,
    #[allow(dead_code)]
    confirm: String,
}

struct DownloadedCloudVault {
    primary: bool,
    path: PathBuf,
    config: cloud::CloudConfig,
    remote: cloud::RemoteFile,
    warning: Option<String>,
}

impl Drop for DownloadedCloudVault {
    fn drop(&mut self) { cloud::disconnect(&self.config); }
}

struct CloudImportForm {
    password: zeroize::Zeroizing<String>,
    download: Option<DownloadedCloudVault>,
    additional_downloads: Vec<DownloadedCloudVault>,
    recovering: bool,
    config: cloud::CloudConfig,
    s3_custom: bool,
    dropbox_picker: DropboxFolderPicker,
    keys: cloud::S3Keys,
    catalog: Option<cloud::VaultCatalog>,
    selection: std::collections::BTreeSet<usize>,
    pending_backup: Option<crate::backup::CloudVault>,
    icloud_invite: Option<String>,
    icloud_delete: Option<cloud::CloudConfig>,
}

impl CloudImportForm {
    fn new(provider: cloud::Provider) -> Self {
        Self {
            password: zeroize::Zeroizing::default(),
            download: None,
            additional_downloads: Vec::new(),
            recovering: false,
            s3_custom: false,
            dropbox_picker: DropboxFolderPicker::default(),
            config: cloud::CloudConfig {
                provider,
                s3: cloud::S3Config { region: "us-east-1".into(), ..Default::default() },
                ..Default::default()
            },
            keys: cloud::S3Keys::default(),
            catalog: None,
            selection: Default::default(),
            pending_backup: None,
            icloud_invite: None,
            icloud_delete: None,
        }
    }

    fn choosing_dropbox_folder(&self) -> bool {
        self.catalog.is_none() && !self.dropbox_picker.catalogs.is_empty()
    }

    fn clear_catalog(&mut self) {
        if let Some(catalog) = self.catalog.take() {
            cloud::disconnect(&catalog.connection);
        }
        self.selection.clear();
        self.icloud_delete = None;
        self.dropbox_picker = DropboxFolderPicker::default();
        self.additional_downloads.clear();
        self.download = None;
        self.recovering = false;
    }
}

impl Drop for CloudImportForm {
    fn drop(&mut self) { self.clear_catalog(); }
}

const NAV_ROW_HEIGHT: f32 = 36.0;

#[derive(Default)]
struct DropboxFolderPicker {
    current: String,
    catalogs: std::collections::BTreeMap<String, cloud::VaultCatalog>,
}

impl DropboxFolderPicker {
    fn insert(&mut self, catalog: cloud::VaultCatalog) {
        let path = catalog.connection.dropbox_folder.clone().unwrap_or_default();
        self.current.clone_from(&path);
        self.catalogs.insert(path, catalog);
    }

    fn selected_catalog(&self) -> Option<&cloud::VaultCatalog> { self.catalogs.get(&self.current) }

    fn take_selected(&mut self) -> Option<cloud::VaultCatalog> { self.catalogs.remove(&self.current) }

    fn enter(&mut self, path: String) -> Option<String> {
        if self.catalogs.contains_key(&path) {
            self.current = path;
            None
        } else {
            Some(path)
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, inline: bool, mut selection: Option<&mut std::collections::BTreeSet<usize>>) -> Option<String> {
        let catalog = self.selected_catalog()?;
        let mut destination = None;
        ui.horizontal_wrapped(|ui| {
            let at_root = self.current.is_empty();
            if at_root {
                ui.label(theme::heading("Dropbox", 14.0));
            } else if button_with_icon(ui, "Dropbox", Some(Icon::Folder), ButtonTone::Ghost) {
                destination = Some(String::new());
            }
            let mut path = String::new();
            for part in self.current.split('/').filter(|part| !part.is_empty()) {
                path.push('/');
                path.push_str(part);
                ui.label("/");
                if path == self.current {
                    ui.label(theme::heading(part, 14.0));
                } else if button_with_icon(ui, part, None, ButtonTone::Ghost) {
                    destination = Some(path.clone());
                }
            }
        });
        ui.separator();

        let viewport = ui.ctx().content_rect();
        let top = if inline { viewport.top() } else { ui.max_rect().top() };
        let used_height = ui.cursor().min.y - top;
        let footer_and_margins = 96.0 + 3.0 * ui.spacing().item_spacing.y;
        let height = (viewport.height() - used_height - footer_and_margins).clamp(0.0, 480.0);
        let frame = egui::Frame::new()
            .fill(theme::c_input())
            .stroke(Stroke::new(1.0_f32, theme::c_border()))
            .corner_radius(8)
            .inner_margin(8);
        let file_count = selection.as_ref().map_or(0, |_| catalog.files.len());
        let row_count = catalog.folders.len() + file_count;
        frame.show(ui, |ui| {
            if row_count == 0 {
                ui.set_min_width(ui.available_width());
                let message = if selection.is_some() { "No vault files or subfolders" } else { "No subfolders" };
                ui.label(RichText::new(message).color(theme::c_dim()));
                return;
            }
            let row_gap = 2.0;
            let rows_height = row_count as f32 * (NAV_ROW_HEIGHT + row_gap) - row_gap;
            let list_height = height.min(rows_height);
            ui.set_height(list_height);
            egui::ScrollArea::vertical()
                .id_salt(("dropbox-folders", &self.current))
                .max_height(list_height)
                .min_scrolled_height(0.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = row_gap;
                    if let Some(selection) = selection.as_deref_mut() {
                        for (index, file) in catalog.files.iter().enumerate() {
                            let selected = selection.contains(&index);
                            if SifraApp::settings_nav_row(ui, &file.name, None, Icon::Safe, selected).clicked() {
                                if selected { selection.remove(&index); } else { selection.insert(index); }
                            }
                        }
                    }
                    for folder in &catalog.folders {
                        let row = SifraApp::settings_nav_row(ui, &folder.name, None, Icon::Folder, false);
                        icons::paint(ui.painter(), Rect::from_center_size(
                            row.rect.right_center() - Vec2::new(13.0, 0.0), Vec2::splat(14.0),
                        ), Icon::ChevronRight, theme::c_dim(), 1.5);
                        if row.clicked() { destination = Some(folder.id.clone()); }
                    }
                });
        });
        if let Some(path) = destination.filter(|path| path != &self.current) {
            if let Some(selection) = selection { selection.clear(); }
            return self.enter(path);
        }
        None
    }
}

enum VaultDeletionTarget {
    Linked { path: PathBuf, identity: String },
    Unlinked { path: PathBuf, identity: String },
}

const VAULT_DELETION_WARNING: &str =
    "This permanently deletes the local vault file. Any separate cloud sync copies are kept.";

struct UnlinkedVault {
    id: String,
    name: String,
    path: PathBuf,
}

struct LockedVaultRemoval {
    profile: storage::VaultProfile,
    delete_file: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SettingsTab {
    App,
    Vault,
    About,
}

#[derive(Default)]
struct LockedVaultSettings {
    open: bool,
    about: bool,
    selected: Option<PathBuf>,
    confirmation: Option<LockedVaultRemoval>,
    authentication: Option<(LockedVaultRemoval, std::sync::mpsc::Receiver<Option<bool>>)>,
    error: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct TrashRow {
    path: PathBuf,
    id: String,
    title: String,
}

struct TrashPanel {
    rows: Vec<TrashRow>,
    show_vault: bool,
    selected: Vec<TrashRow>,
    confirming: Option<TrashConfirmation>,
    error: Option<String>,
    load_error: Option<String>,
    unreadable: std::collections::BTreeMap<PathBuf, usize>,
    retry: Option<(TrashRow, Instant)>,
}

#[derive(Clone)]
enum TrashConfirmation {
    Delete(Vec<TrashRow>),
    Empty,
}

enum TrashUpdate {
    WaitingForSync,
    Done(Option<String>),
}

#[derive(Default)]
struct BackupForm {
    restore: bool,
    restore_path: Option<PathBuf>,
    path: String,
    password: zeroize::Zeroizing<String>,
    confirmation: zeroize::Zeroizing<String>,
    error: Option<String>,
    sync: Option<BackupSync>,
}

const BACKUP_RESTORE_BLOCKED: &str = "You can restore a backup only when this device has no vaults in Sifra.";

struct BackupSync {
    queue: std::collections::VecDeque<PathBuf>,
    current: Option<PathBuf>,
}

#[derive(Default)]
struct VerifyRecoveryWords {
    words: zeroize::Zeroizing<String>,
    result: Option<Result<(), String>>,
    pdf_path: Option<String>,
}

#[derive(Default)]
struct VaultProtectionForm {
    vault_id: String,
    reuse: bool,
    words: zeroize::Zeroizing<String>,
    previous_words: zeroize::Zeroizing<String>,
    revealed: bool,
    confirmed: bool,
    checking_cloud: bool,
    error: Option<String>,
    pdf_path: Option<String>,
}

struct SettingsState {
    remote_words: zeroize::Zeroizing<String>,
    open: bool,
    vault_form: Option<ManagedVaultForm>,
    showing_import_formats: bool,
    cloud_import_form: Option<CloudImportForm>,
    export_path: Option<(ExportFormat, String)>,
    rename_vault: Option<String>,
    rename_error: Option<String>,
    vault_error: Option<String>,
    vault_notice: Option<String>,
    selected_unlinked: Option<String>,
    delete_password: Option<String>,
    delete_error: Option<String>,
    changing_master_password: bool,
    dropbox_connect_picker: DropboxFolderPicker,
    browser_cancel: Option<Arc<AtomicBool>>,
    dropbox_full: bool,
    verify_recovery_words: Option<VerifyRecoveryWords>,
    vault_protection: Option<VaultProtectionForm>,
    master_old: String,
    master_new: String,
    master_confirm: String,
    master_error: Option<String>,
    master_save_pending: bool,
    master_ok: Option<String>,
    cloud_provider: cloud::Provider,
    cloud_error: Option<String>,
    cloud_ok: Option<String>,
    cloud_warning: Option<String>,
    disconnect_confirm: bool,
    remote_name: String,
    s3_endpoint: String,
    s3_custom: bool,
    s3_region: String,
    s3_bucket: String,
    s3_key: String,
    s3_access: String,
    s3_secret: String,
    s3_session: String,
    s3_path_style: bool,
}

#[derive(Clone, Copy)]
enum ExportFormat {
    Vault,
    Json,
}

impl ExportFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Json => "json",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Vault => "Export encrypted vault",
            Self::Json => "Export vault to unencrypted JSON",
        }
    }
}

#[derive(Default)]
struct SettingsFlags {
    password_clicked: bool,
    config_changed: bool,
    connect_clicked: bool,
}

impl SettingsState {
    fn clear_vault_forms(&mut self) {
        self.vault_form = None;
        self.showing_import_formats = false;
        self.cloud_import_form = None;
        self.dropbox_connect_picker = DropboxFolderPicker::default();
        self.verify_recovery_words = None;
        self.export_path = None;
        self.rename_vault = None;
        self.rename_error = None;
        self.delete_password = None;
        self.delete_error = None;
        self.disconnect_confirm = false;
        self.clear_master_password_form();
    }

    fn new() -> Self {
        Self {
            open: false,
            remote_words: zeroize::Zeroizing::default(),
            vault_form: None,
            showing_import_formats: false,
            cloud_import_form: None,
            export_path: None,
            rename_vault: None,
            rename_error: None,
            vault_error: None,
            vault_notice: None,
            selected_unlinked: None,
            delete_password: None,
            delete_error: None,
            changing_master_password: false,
            dropbox_connect_picker: DropboxFolderPicker::default(),
            browser_cancel: None,
            dropbox_full: false,
            verify_recovery_words: None,
            vault_protection: None,
            master_old: String::new(),
            master_new: String::new(),
            master_confirm: String::new(),
            master_error: None,
            master_save_pending: false,
            master_ok: None,
            cloud_provider: cloud::Provider::Local,
            cloud_error: None,
            cloud_ok: None,
            cloud_warning: None,
                    disconnect_confirm: false,
            remote_name: String::new(),
            s3_endpoint: String::new(),
            s3_custom: false,
            s3_region: String::new(),
            s3_bucket: String::new(),
            s3_key: String::new(),
            s3_access: String::new(),
            s3_secret: String::new(),
            s3_session: String::new(),
            s3_path_style: false,
        }
    }

    fn clear_master_password_form(&mut self) {
        use zeroize::Zeroize;
        self.changing_master_password = false;
        self.master_old.zeroize();
        self.master_new.zeroize();
        self.master_confirm.zeroize();
        self.master_error = None;
        self.master_save_pending = false;
    }
}

struct Generator {
    open: bool,
    #[cfg(target_os = "macos")]
    native: bool,
    field_id: String,
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    pronounceable: bool,
    allowed_symbols: String,
    applied_symbols: String,
    preview: String,
    preview_level: u8,
    error: Option<&'static str>,
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            open: false,
            #[cfg(target_os = "macos")]
            native: false,
            field_id: String::new(),
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            pronounceable: false,
            allowed_symbols: DEFAULT_PASSWORD_SYMBOLS.into(),
            applied_symbols: DEFAULT_PASSWORD_SYMBOLS.into(),
            preview: String::new(),
            preview_level: 0,
            error: None,
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sifra_password_panel_open(default_symbols: *const std::ffi::c_char, view: *mut std::ffi::c_void, mono: bool) -> bool;
    fn sifra_password_panel_poll(output: *mut u8, capacity: usize, activity: *mut bool) -> i32;
    fn sifra_password_panel_close();
}

#[cfg(target_os = "macos")]
#[no_mangle]
unsafe extern "C" fn sifra_generate_native_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: *const u8,
    symbol_length: usize,
    pronounceable: bool,
    output: *mut u8,
    capacity: usize,
) -> u8 {
    let password = if symbols.is_null() {
        generate_custom_password(length, upper, lower, digits, None, pronounceable)
    } else {
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(symbols, symbol_length) })
            .map_err(|_| "Symbols must be ASCII punctuation.")
            .and_then(|symbols| generate_custom_password(length, upper, lower, digits, Some(symbols), pronounceable))
    };
    let (level, error, secret) = match password {
        Ok(password) => (password.strength_level(), "", zeroize::Zeroizing::new(password.value)),
        Err(error) => (0, error, zeroize::Zeroizing::default()),
    };
    let value = if level == 0 { error } else { secret.as_str() };
    if output.is_null() || capacity <= value.len() {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len());
        *output.add(value.len()) = 0;
    }
    level
}

impl Generator {
    #[cfg(target_os = "macos")]
    fn open_native(&mut self, frame: &eframe::Frame, typography: storage::Typography) {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = frame.window_handle() else { return };
        let RawWindowHandle::AppKit(handle) = handle.as_raw() else { return };
        let symbols = std::ffi::CString::new(DEFAULT_PASSWORD_SYMBOLS)
            .expect("default password symbols contain no NUL");
        self.native = unsafe { sifra_password_panel_open(symbols.as_ptr(), handle.ns_view.as_ptr(), typography == storage::Typography::Mono) };
    }

    fn uses_native_panel(&self) -> bool {
        #[cfg(target_os = "macos")]
        { self.native }
        #[cfg(not(target_os = "macos"))]
        { false }
    }

    fn close(&mut self) {
        #[cfg(target_os = "macos")]
        if std::mem::take(&mut self.native) {
            unsafe { sifra_password_panel_close() };
        }
        self.open = false;
        self.preview.zeroize();
    }

    fn regenerate(&mut self, apply_symbols: bool) {
        let symbols = self.symbols.then(|| {
            if apply_symbols { self.allowed_symbols.as_str() } else { self.applied_symbols.as_str() }
        });
        match generate_custom_password(self.length, self.upper, self.lower, self.digits, symbols, self.pronounceable) {
            Ok(password) => {
                self.preview_level = password.strength_level();
                self.preview = password.value;
                self.error = None;
                if self.symbols && apply_symbols {
                    self.applied_symbols.clone_from(&self.allowed_symbols);
                }
            }
            Err(error) => {
                self.preview.clear();
                self.preview_level = 0;
                self.error = Some(error);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ToastKind {
    Info,
    Good,
    Bad,
}

struct Toast {
    text: String,
    kind: ToastKind,
    at: Instant,
}

struct EntryImportResult {
    report: Vec<String>,
    origins: Arc<[url::Url]>,
}

#[derive(Clone)]
enum ConfirmAction {
    DeleteEntry,
    DuplicateEntry,
    MoveEntry { source: PathBuf, destination: Option<PathBuf> },
    DiscardEditor(EditorClose),
    DownloadImportedIcons { origins: Arc<[url::Url]>, report: Arc<[String]> },
    DownloadAllWebsiteIcons,
}

#[derive(Clone, Copy)]
enum EditorClose {
    Entry,
    Window,
    Quit,
}

#[derive(Clone)]
struct ConfirmDialog {
    title: String,
    body: String,
    action: ConfirmAction,
    target: String,
}

const MAX_CLOUD_CONFLICT_RETRIES: u8 = 2;

enum CloudEvent {
    /// Answer to a new connection: validates, discovers, and may already
    /// contain the existing remote vault.
    Connected(Result<cloud::Connected, cloud::CloudError>, ConnectPurpose),
    Catalog(Result<cloud::VaultCatalog, cloud::CloudError>),
    ICloudVaultDeleted(cloud::CloudConfig, Result<(), cloud::CloudError>),
    #[cfg(target_os = "macos")]
    ICloudSharing(Result<(), cloud::CloudError>),
    DropboxConnectCatalog(Result<cloud::VaultCatalog, cloud::CloudError>),
    BatchOpened(Result<Vec<DownloadedCloudVault>, String>),
    RecoveryCatalog(cloud::CloudConfig, Result<cloud::VaultCatalog, cloud::CloudError>),
    /// Answer to an upload.
    Pushed(Result<cloud::UploadResult, cloud::CloudError>, String, Vec<u8>, u8),
    /// Answer to a background freshness check.
    Checked(Result<Option<cloud::RemoteFile>, cloud::CloudError>, u8),
}

enum ConnectPurpose {
    Settings,
    /// Onboarding on a fresh device: find the remote vault, save it locally,
    /// then let the person unlock it with the master password.
    Restore(PathBuf),
    Import(PathBuf),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloudChoice {
    /// The person pressed Connect and the account already holds a vault.
    Connect,
    /// Both the local and cloud copies changed since the last sync.
    Conflict,
    NewKey,
}

struct PendingRemote {
    bytes: Vec<u8>,
    revision: String,
    file_id: String,
    choice: CloudChoice,
}

/// Work handed to a background thread: the window never waits for the network.
enum CloudJob {
    PrepareRecovery(cloud::CloudConfig, cloud::S3Keys),
    ConnectVault(cloud::CloudConfig, cloud::CloudConfig),
    ListVaults(cloud::CloudConfig, cloud::S3Keys),
    JoinICloud(cloud::CloudConfig, String),
    DeleteICloudVault(cloud::CloudConfig),
    #[cfg(target_os = "macos")]
    ManageICloudSharing(cloud::CloudConfig, String),
    BrowseDropbox(cloud::CloudConfig, Option<String>, bool),
    OpenVault(cloud::CloudConfig, cloud::VaultFile, ConnectPurpose),
    OpenBatch(cloud::CloudConfig, Vec<(cloud::VaultFile, PathBuf)>, bool),
    Check(cloud::CloudConfig, u8),
    Push(cloud::CloudConfig, Vec<u8>, String, cloud::Precondition, u8),
}

impl CloudJob {
    fn may_open_browser(&self) -> bool {
        match self {
            Self::PrepareRecovery(config, _) | Self::ListVaults(config, _) => config.provider == cloud::Provider::Dropbox,
            Self::BrowseDropbox(..) => true,
            _ => false,
        }
    }
}

fn spawn_cloud_job(job: CloudJob, cancelled: Option<Arc<AtomicBool>>) -> std::sync::mpsc::Receiver<CloudEvent> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let event = match job {
            CloudJob::PrepareRecovery(cfg, keys) => {
                let catalog = cloud::list_sync_location(&cfg, &keys, cancelled.as_deref());
                CloudEvent::RecoveryCatalog(cfg, catalog)
            }
            CloudJob::ConnectVault(cfg, catalog) => {
                let result = cloud::connect_from_catalog(cfg, &catalog);
                cloud::disconnect(&catalog);
                CloudEvent::Connected(result, ConnectPurpose::Settings)
            }
            CloudJob::ListVaults(cfg, keys) => CloudEvent::Catalog(cloud::list_vaults_cancellable(cfg, &keys, cancelled.as_deref())),
            CloudJob::JoinICloud(cfg, url) => CloudEvent::Catalog(
                cloud::icloud::join(&url, &cfg).and_then(|()| cloud::list_vaults(cfg, &Default::default()))
            ),
            CloudJob::DeleteICloudVault(cfg) => {
                let result = cloud::icloud::delete_vault(&cfg);
                CloudEvent::ICloudVaultDeleted(cfg, result)
            }
            #[cfg(target_os = "macos")]
            CloudJob::ManageICloudSharing(cfg, title) => CloudEvent::ICloudSharing(cloud::icloud::show_sharing(&cfg, &title)),
            CloudJob::BrowseDropbox(cfg, folder, connecting) => {
                let result = if let Some(folder) = folder { cloud::browse_dropbox(&cfg, folder, cancelled.as_deref()) }
                    else { cloud::list_vaults_cancellable(cfg, &cloud::S3Keys::default(), cancelled.as_deref()) };
                if connecting { CloudEvent::DropboxConnectCatalog(result) }
                else { CloudEvent::Catalog(result) }
            }
            CloudJob::OpenVault(cfg, file, purpose) => {
                CloudEvent::Connected(cloud::open_listed_vault(&cfg, &file, true), purpose)
            }
            CloudJob::OpenBatch(cfg, files, primary) => CloudEvent::BatchOpened(
                files.into_iter().enumerate().map(|(index, (file, path))| {
                    let connected = cloud::open_listed_vault(&cfg, &file, true)
                        .map_err(|error| format!("{}: {}", file.name, error.message))?;
                    let Some(remote) = connected.remote else {
                        cloud::disconnect(&connected.config);
                        return Err(format!("{} is unavailable.", file.name));
                    };
                    Ok(DownloadedCloudVault {
                        primary: primary && index == 0, path, config: connected.config, remote, warning: connected.warning,
                    })
                }).collect()
            ),
            CloudJob::Check(cfg, retries) => CloudEvent::Checked(cloud::download(&cfg), retries),
            CloudJob::Push(cfg, bytes, fingerprint, precondition, retries) => {
                CloudEvent::Pushed(cloud::upload(&cfg, &bytes, &precondition), fingerprint, bytes, retries)
            }
        };
        if let Err(std::sync::mpsc::SendError(CloudEvent::Connected(Ok(connection), _))) = tx.send(event) {
            cloud::disconnect(&connection.config);
        }
    });
    rx
}

fn bytes_fingerprint(bytes: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn vault_fingerprint(vault: &Vault) -> String {
    let mut bytes = serde_json::to_vec(&vault.entries).unwrap_or_default();
    if let Some(recovery) = &vault.recovery { bytes.extend_from_slice(recovery); }
    bytes.extend_from_slice(b"Sifra V2");
    bytes.push(u8::from(vault.recovery.is_some()));
    bytes_fingerprint(&bytes)
}

#[allow(dead_code)]
enum Action {
    SelectFrom(PathBuf, String, Vec<String>),
    ChooseVault(Option<PathBuf>),
    FilterTag(String),
    RequestDuplicate(String),
    RequestMove(String),
    NewEntry,
    StartEdit(String),
    AddSectionTo(String),
    SaveEdit,
    CancelEdit,
    RequestDelete(String),
    DeleteEntry(String),
    ToggleFavorite(String),
    Copy(String, String),
    ToggleReveal(String),
    OpenUrl(String),
    OpenNerd(String),
    ApplyNerd,
    NerdToEdit,
    Lock,
    OpenSettings,
    OpenTrash,
    CheckSync,
    BeginDrag(DragGroup, String, usize),
    ReorderSection(usize, usize),
    MoveField(String, String, usize),
    EndDrag,
    AddField(String),
    RemoveField(String, String),
    RemoveSection(String),
    AddSection,
    OpenGenerator(String),
    ConfigureTotp(String),
    UseGenerated,
    CloudUseRemote,
    CloudKeepMine,
    DismissToast,
}

struct Shot {
    path: PathBuf,
    frame: u64,
    requested: bool,
}

#[cfg(target_os = "macos")]
struct PairingCameraCapture {
    cancelled: std::sync::atomic::AtomicBool,
    preview: std::sync::Mutex<Option<egui::ColorImage>>,
    ctx: egui::Context,
}

#[cfg(target_os = "macos")]
struct PairingCamera {
    capture: std::sync::Arc<PairingCameraCapture>,
    device: String,
    texture: Option<egui::TextureHandle>,
    result: std::sync::mpsc::Receiver<Result<String, String>>,
}

#[cfg(target_os = "macos")]
impl Drop for PairingCamera {
    fn drop(&mut self) {
        self.capture.cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(target_os = "macos")]
impl PairingCamera {
    fn devices() -> Vec<(String, String)> {
        unsafe extern "C" { fn sifra_pairing_cameras() -> *mut std::ffi::c_char; }
        let raw = unsafe { sifra_pairing_cameras() };
        if raw.is_null() { return Vec::new(); }
        let devices = serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(raw) }.to_bytes())
            .unwrap_or_default();
        unsafe { libc::free(raw.cast()); }
        devices
    }

    fn start(receiving: bool, device: String, ctx: egui::Context) -> Self {
        use std::{ffi::{c_char, c_int, c_void, CStr}, sync::{Arc, atomic::{AtomicBool, Ordering}}};
        unsafe extern "C" {
            fn sifra_scan_pairing_camera(
                prefix: *const c_char, device: *const c_char, response: *mut c_char, capacity: usize,
                cancelled: extern "C" fn(*const c_void) -> bool,
                preview: extern "C" fn(*const c_void, *const u8, usize, usize, usize), token: *const c_void,
            ) -> c_int;
        }
        extern "C" fn cancelled(token: *const c_void) -> bool {
            unsafe { &*token.cast::<PairingCameraCapture>() }.cancelled.load(Ordering::Relaxed)
        }
        extern "C" fn preview(token: *const c_void, data: *const u8, width: usize, height: usize, stride: usize) {
            if data.is_null() || width == 0 || width > stride || height == 0 { return; }
            let capture = unsafe { &*token.cast::<PairingCameraCapture>() };
            if capture.cancelled.load(Ordering::Relaxed) { return; }
            let step = (width.max(height)).div_ceil(480).max(1);
            let mut pixels = Vec::with_capacity(width.div_ceil(step) * height.div_ceil(step));
            for y in (0..height).step_by(step) {
                for x in (0..width).step_by(step) {
                    let light = unsafe { *data.add(y * stride + x) };
                    pixels.push(Color32::from_gray(light));
                }
            }
            if let Ok(mut frame) = capture.preview.lock() {
                *frame = Some(egui::ColorImage::new([width.div_ceil(step), height.div_ceil(step)], pixels));
            }
            capture.ctx.request_repaint();
        }
        let capture = Arc::new(PairingCameraCapture {
            cancelled: AtomicBool::new(false), preview: std::sync::Mutex::new(None), ctx,
        });
        let token = Arc::clone(&capture);
        let id = std::ffi::CString::new(device.as_str()).unwrap_or_default();
        let (sender, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let prefix = if receiving { c"sifra:reply:1:" } else { c"sifra:pair:1:" };
            let mut response = [0; 257];
            let status = unsafe { sifra_scan_pairing_camera(
                prefix.as_ptr(), id.as_ptr(), response.as_mut_ptr(), response.len(), cancelled, preview, Arc::as_ptr(&token).cast(),
            ) };
            let value = match status {
                1 => unsafe { CStr::from_ptr(response.as_ptr()) }.to_str().map(str::to_owned)
                    .map_err(|_| "Invalid QR data.".into()),
                -1 => Err("Allow camera access to scan the other device’s QR.".into()),
                -2 => Err("A camera is unavailable. You can open a QR image instead.".into()),
                _ => Err("No matching QR code found. Try scanning again.".into()),
            };
            let _ = sender.send(value);
            token.ctx.request_repaint();
        });
        Self { capture, device, texture: None, result }
    }
}

struct PairingPanel {
    recover_remote: bool,
    receiver: Option<crate::pairing::Pairing>,
    receiving_path: Option<PathBuf>,
    cloud_import: Option<DownloadedCloudVault>,
    show_reply: bool,
    loading_access: bool,
    blurred_reply: Option<egui::TextureHandle>,
    sender: Option<(PathBuf, crate::vault_file::VaultKey)>,
    started: Instant,
    code: String,
    scanned: Option<String>,
    #[cfg(target_os = "linux")]
    qr_image_path: Option<String>,
    #[cfg(target_os = "linux")]
    keyring_unlock: Option<std::sync::mpsc::Receiver<Result<crate::vault_file::VaultKey, String>>>,
    #[cfg(target_os = "macos")]
    camera: Option<PairingCamera>,
    #[cfg(target_os = "macos")]
    cameras: Vec<(String, String)>,
    password: zeroize::Zeroizing<String>,
    confirmation: zeroize::Zeroizing<String>,
    error: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn read_qr_image(path: &Path, prefix: &str) -> Result<String, String> {
    let metadata = std::fs::metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("Choose an image file containing a matching Sifra QR code.".into());
    }
    if metadata.len() > 20 * 1024 * 1024 {
        return Err("The QR image is too large.".into());
    }
    let source = std::fs::File::open(path).map_err(|error| error.to_string())?;
    #[cfg(target_os = "macos")]
    if prefix == crate::vault_file::RECOVERY_QR_PREFIX
        && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
    {
        use std::{ffi::{c_char, CStr, CString}, io::Read};
        unsafe extern "C" {
            fn sifra_recovery_qr_from_pdf(bytes: *const u8, len: usize, prefix: *const c_char) -> *mut c_char;
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        source.take(20 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|error| error.to_string())?;
        if bytes.len() > 20 * 1024 * 1024 { return Err("The PDF is too large.".into()); }
        let prefix = CString::new(prefix).expect("static QR prefix");
        let raw = unsafe { sifra_recovery_qr_from_pdf(bytes.as_ptr(), bytes.len(), prefix.as_ptr()) };
        if raw.is_null() { return Err("No Sifra Recovery Words QR code was found in the PDF.".into()); }
        let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
        unsafe { libc::free(raw.cast()); }
        return Ok(text);
    }
    decode_qr_image_reader(std::io::BufReader::new(source), prefix)
}

fn decode_qr_image_reader(
    input: impl std::io::BufRead + std::io::Seek, prefix: &str,
) -> Result<String, String> {
    let mut reader = image::ImageReader::new(input)
        .with_guessed_format().map_err(|error| error.to_string())?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    decode_qr_image(reader.decode().map_err(|error| error.to_string())?, prefix)
}

#[cfg(target_os = "macos")]
fn pairing_clipboard_png() -> Option<Vec<u8>> {
    unsafe extern "C" { fn sifra_pairing_clipboard_png(length: *mut usize) -> *mut u8; }
    let mut length = 0;
    let data = unsafe { sifra_pairing_clipboard_png(&mut length) };
    if data.is_null() { return None; }
    let bytes = unsafe { std::slice::from_raw_parts(data, length) }.to_vec();
    unsafe { libc::free(data.cast()); }
    Some(bytes)
}

fn read_qr_clipboard(prefix: &str) -> Result<String, String> {
    let mut image_error = None;
    #[cfg(target_os = "macos")]
    if let Some(png) = pairing_clipboard_png() {
        match decode_qr_image_reader(std::io::Cursor::new(png), prefix) {
            Ok(code) => return Ok(code),
            Err(error) => image_error = Some(error),
        }
    }

    let mut clipboard = arboard::Clipboard::new().map_err(|error| error.to_string())?;
    if let Ok(frame) = clipboard.get_image() {
        let (width, height) = (frame.width, frame.height);
        let decoded = if width > 8192 || height > 8192 || frame.bytes.len() > 64 * 1024 * 1024 {
            Err("The QR image is too large.".into())
        } else {
            image::RgbaImage::from_raw(width as u32, height as u32, frame.bytes.into_owned())
                .ok_or_else(|| "Invalid clipboard image.".to_string())
                .and_then(|image| decode_qr_image(image.into(), prefix))
        };
        match decoded {
            Ok(code) => return Ok(code),
            Err(error) => image_error = Some(error),
        }
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    if let Ok(files) = clipboard.get().file_list() {
        for file in files {
            match read_qr_image(&file, prefix) {
                Ok(code) => return Ok(code),
                Err(error) => { image_error.get_or_insert(error); }
            }
        }
    }
    let text = clipboard.get_text().unwrap_or_default();
    if matches_qr_prefix(text.trim(), prefix) {
        return Ok(text.trim().to_owned());
    }
    Err(image_error.unwrap_or_else(|| "Copy a matching Sifra QR image or code to the clipboard first.".into()))
}

fn pairing_qr_prefix(receiving: bool) -> &'static str {
    if receiving { "sifra:reply:1:" } else { "sifra:pair:1:" }
}

fn matches_qr_prefix(text: &str, prefix: &str) -> bool {
    text.len() <= 1800 && text.starts_with(prefix)
}

fn recovery_words_input(ui: &mut egui::Ui, label: &str, words: &mut String, id: &str) {
    use crate::vault_file::{recovery_words_from_qr, RECOVERY_QR_PREFIX};
    use zeroize::{Zeroize, Zeroizing};

    settings_text(ui, label, words, id, true);
    let error_id = ui.make_persistent_id((id, "qr-error"));
    let mut result = None;
    ui.horizontal_wrapped(|ui| {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if ui.button("Load QR").clicked() {
            let picker = rfd::FileDialog::new().add_filter("QR image", &["png", "jpg", "jpeg", "webp"]);
            #[cfg(target_os = "macos")]
            let picker = picker.add_filter("Recovery Words PDF", &["pdf"]);
            result = picker.pick_file().map(|path| read_qr_image(&path, RECOVERY_QR_PREFIX));
        }
        if ui.button("Paste QR").clicked() {
            result = Some(read_qr_clipboard(RECOVERY_QR_PREFIX));
        }
    });
    if let Some(result) = result {
        let result = result.map(Zeroizing::new).and_then(|code| {
            let scanned = recovery_words_from_qr(&code)?;
            words.zeroize();
            words.push_str(scanned);
            Ok(())
        });
        ui.data_mut(|data| {
            data.remove_temp::<String>(error_id);
            if let Err(error) = result { data.insert_temp(error_id, error); }
        });
    }
    if let Some(error) = ui.data(|data| data.get_temp::<String>(error_id)) {
        error_line(ui, &error);
    }
}

fn decode_qr_image(frame: image::DynamicImage, prefix: &str) -> Result<String, String> {
    let gray = if frame.width().max(frame.height()) > 1400 {
        frame.thumbnail(1400, 1400).into_luma8()
    } else {
        frame.into_luma8()
    };
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
        gray.width() as usize, gray.height() as usize, |x, y| gray.get_pixel(x as u32, y as u32).0[0],
    );
    prepared.detect_grids().into_iter()
        .filter_map(|grid| grid.decode().ok().map(|(_, text)| text))
        .find(|text| matches_qr_prefix(text, prefix))
        .ok_or_else(|| "No matching Sifra QR code was found.".into())
}

fn draw_pairing_header(ui: &mut egui::Ui) {
    let (bounds, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 106.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(bounds, 12, theme::c_card());
    let center = bounds.center();
    let accent = Color32::from_rgb(246, 184, 67);
    let phone = egui::Rect::from_center_size(center, egui::vec2(54.0, 84.0));
    painter.rect_stroke(phone, 10, Stroke::new(1.5_f32, theme::c_border()), egui::StrokeKind::Inside);

    for (x, y) in [(-12.0, -12.0), (12.0, -12.0), (-12.0, 12.0)] {
        let marker = center + egui::vec2(x, y);
        let outer = egui::Rect::from_center_size(marker, Vec2::splat(11.0));
        painter.rect_stroke(outer, 1, Stroke::new(1.5_f32, theme::c_text()), egui::StrokeKind::Inside);
        painter.rect_filled(egui::Rect::from_center_size(marker, Vec2::splat(4.0)), 0, theme::c_text());
    }
    for (x, y) in [(0.0, 10.0), (9.0, 9.0), (15.0, 15.0), (6.0, 17.0)] {
        let module = center + egui::vec2(x, y);
        painter.rect_filled(egui::Rect::from_center_size(module, Vec2::splat(4.0)), 0, theme::c_text());
    }
    for (x, y) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
        let corner = center + egui::vec2(x * 35.0, y * 27.0);
        painter.line_segment([corner, corner - egui::vec2(x * 9.0, 0.0)], Stroke::new(2.0_f32, accent));
        painter.line_segment([corner, corner - egui::vec2(0.0, y * 9.0)], Stroke::new(2.0_f32, accent));
    }
    painter.line_segment(
        [center - egui::vec2(31.0, 0.0), center + egui::vec2(31.0, 0.0)],
        Stroke::new(1.5_f32, accent),
    );
}

fn draw_pairing_code(ui: &mut egui::Ui, value: &str) {
    let Ok(code) = qrcode::QrCode::new(value) else { return };
    let width = code.width();
    let scale = 5.0;
    let size = (width + 8) as f32 * scale;
    let (bounds, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    ui.painter().rect_filled(bounds, 0, Color32::WHITE);
    for (index, color) in code.into_colors().into_iter().enumerate() {
        if color == qrcode::Color::Dark {
            let origin = bounds.min + egui::vec2((index % width + 4) as f32 * scale, (index / width + 4) as f32 * scale);
            ui.painter().rect_filled(egui::Rect::from_min_size(origin, Vec2::splat(scale)), 0, Color32::BLACK);
        }
    }
}

fn pairing_code_pixels(value: &str) -> Option<image::GrayImage> {
    let code = qrcode::QrCode::new(value).ok()?;
    let width = code.width();
    let size = width + 8;
    let mut pixels = image::GrayImage::from_pixel(size as u32, size as u32, image::Luma([255]));
    for (index, color) in code.into_colors().into_iter().enumerate() {
        if color == qrcode::Color::Dark {
            pixels.put_pixel((index % width + 4) as u32, (index / width + 4) as u32, image::Luma([0]));
        }
    }
    Some(pixels)
}

fn blurred_pairing_code(value: &str) -> Option<egui::ColorImage> {
    let blurred = image::imageops::blur(&pairing_code_pixels(value)?, 4.0);
    let size = blurred.width() as usize;
    Some(egui::ColorImage::from_gray([size, size], blurred.as_raw()))
}

fn pairing_code_image(value: &str) -> Option<image::RgbaImage> {
    let modules = pairing_code_pixels(value)?;
    let size = modules.width() * 8;
    let scaled = image::imageops::resize(&modules, size, size, image::imageops::FilterType::Nearest);
    Some(image::DynamicImage::ImageLuma8(scaled).into_rgba8())
}

fn copy_pairing_code_image(value: &str) -> Result<(), String> {
    let image = pairing_code_image(value).ok_or("Could not prepare the QR code.")?;
    let (width, height) = image.dimensions();
    arboard::Clipboard::new().and_then(|mut clipboard| {
        clipboard.set_image(arboard::ImageData {
            width: width as usize,
            height: height as usize,
            bytes: image.into_raw().into(),
        })
    }).map_err(|error| error.to_string())
}

pub struct SifraApp {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub(crate) tray: Option<crate::tray::Tray>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) browser: Option<crate::browser_bridge::Inbox>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    browser_session: Option<browser_session::BrowserSession>,
    #[cfg(target_os = "macos")]
    browser_passkey: Option<browser_passkey::PendingPasskey>,
    screen: Screen,
    config: Config,
    vault: Option<Vault>,
    vault_path: PathBuf,
    all_vaults: bool,
    password_audit: crate::password_audit::Audit,
    audit_report: crate::password_audit::Report,
    audit_updated: Option<Instant>,
    audit_error: bool,
    audited_detail: Option<crate::password_audit::Location>,
    audit_scope: Option<PathBuf>,
    other_entries: std::collections::BTreeMap<PathBuf, Vec<Entry>>,
    settings_vault: Option<SettingsVault>,
    syncing_settings_vaults: HashMap<PathBuf, SettingsVault>,
    settings_target: Option<PathBuf>,
    settings_selection: Option<PathBuf>,
    settings_tab: SettingsTab,
    locked_settings: LockedVaultSettings,
    local_link: Option<PathBuf>,
    delete_request: Option<(VaultDeletionTarget, Option<String>)>,
    delete_auth: Option<(VaultDeletionTarget, std::sync::mpsc::Receiver<Option<bool>>)>,
    delete_auth_unavailable: bool,
    local_archive_key: Option<crate::vault_file::VaultKey>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    device_unlock: Option<(PathBuf, zeroize::Zeroizing<String>, std::sync::mpsc::Receiver<Result<crate::vault_file::VaultKey, String>>)> ,
    key: Option<[u8; 32]>,
    salt: Option<[u8; 16]>,
    demo: bool,
    selected: Option<String>,
    website_icons: IconCache,
    view: View,
    search: String,
    search_all_fields: bool,
    sort_az: bool,
    mode: Mode,
    edit: Option<EditState>,
    nerd: Option<NerdState>,
    drag: Option<DragState>,
    revealed: HashSet<String>,
    onboarding: OnboardingState,
    unlock_password: String,
    unlock_recovery: String,
    pairing_panel: Option<PairingPanel>,
    unlock_error: Option<String>,
    unlock_show: bool,
    unlock_focus_done: bool,
    lock_notice: Option<String>,
    dial_rotation: f32,
    dial_velocity: f32,
    settings: SettingsState,
    backup_form: Option<BackupForm>,
    trash_panel: Option<TrashPanel>,
    confirm: Option<ConfirmDialog>,
    generator: Generator,
    totp_editor: Option<TotpEditor>,
    toast: Option<Toast>,
    last_saved: Option<Instant>,
    known_mtime: Option<SystemTime>,
    last_activity: TimeoutStart,
    clipboard: Clipboard,
    clipboard_clear: Option<(TimeoutStart, Duration, [u8; 32])>,
    cloud_rx: Option<std::sync::mpsc::Receiver<CloudEvent>>,
    cloud_busy: bool,
    cloud_foreground: bool,
    queued_cloud_job: Option<CloudJob>,
    cloud_disconnect_pending: bool,
    cloud_push_pending: bool,
    cloud_dirty: bool,
    cloud_offline: Option<String>,
    last_cloud_check: Instant,
    pending_remote: Option<PendingRemote>,
    pending_cloud: Option<cloud::CloudConfig>,
    shot: Option<Shot>,
    frame_count: u64,
    focus_search: bool,
    mobile: bool,
    mobile_state: MobileState,
}

struct SettingsVault {
    vault_path: PathBuf,
    vault: Option<Vault>,
    key: Option<[u8; 32]>,
    salt: Option<[u8; 16]>,
    selected: Option<String>,
    mode: Mode,
    edit: Option<EditState>,
    nerd: Option<NerdState>,
    drag: Option<DragState>,
    settings: SettingsState,
    last_saved: Option<Instant>,
    known_mtime: Option<SystemTime>,
    cloud_rx: Option<std::sync::mpsc::Receiver<CloudEvent>>,
    cloud_busy: bool,
    cloud_foreground: bool,
    queued_cloud_job: Option<CloudJob>,
    cloud_disconnect_pending: bool,
    cloud_push_pending: bool,
    cloud_dirty: bool,
    cloud_offline: Option<String>,
    last_cloud_check: Instant,
    pending_remote: Option<PendingRemote>,
    pending_cloud: Option<cloud::CloudConfig>,
}

impl SettingsVault {
    fn new(path: PathBuf, vault: Vault, key: [u8; 32], salt: [u8; 16]) -> Self {
        Self {
            vault_path: path.clone(),
            vault: Some(vault),
            key: Some(key),
            salt: Some(salt),
            selected: None,
            mode: Mode::View,
            edit: None,
            nerd: None,
            drag: None,
            settings: SettingsState::new(),
            last_saved: None,
            known_mtime: storage::modified(&path),
            cloud_rx: None,
            cloud_busy: false,
            cloud_foreground: false,
            queued_cloud_job: None,
            cloud_disconnect_pending: false,
            cloud_push_pending: false,
            cloud_dirty: false,
            cloud_offline: None,
            last_cloud_check: Instant::now(),
            pending_remote: None,
            pending_cloud: None,
        }
    }

    fn exchange(&mut self, app: &mut SifraApp) {
        std::mem::swap(&mut self.vault_path, &mut app.vault_path);
        std::mem::swap(&mut self.vault, &mut app.vault);
        std::mem::swap(&mut self.key, &mut app.key);
        std::mem::swap(&mut self.salt, &mut app.salt);
        std::mem::swap(&mut self.selected, &mut app.selected);
        std::mem::swap(&mut self.mode, &mut app.mode);
        std::mem::swap(&mut self.edit, &mut app.edit);
        std::mem::swap(&mut self.nerd, &mut app.nerd);
        std::mem::swap(&mut self.drag, &mut app.drag);
        std::mem::swap(&mut self.settings, &mut app.settings);
        std::mem::swap(&mut self.last_saved, &mut app.last_saved);
        std::mem::swap(&mut self.known_mtime, &mut app.known_mtime);
        std::mem::swap(&mut self.cloud_rx, &mut app.cloud_rx);
        std::mem::swap(&mut self.cloud_busy, &mut app.cloud_busy);
        std::mem::swap(&mut self.cloud_foreground, &mut app.cloud_foreground);
        std::mem::swap(&mut self.queued_cloud_job, &mut app.queued_cloud_job);
        std::mem::swap(&mut self.cloud_disconnect_pending, &mut app.cloud_disconnect_pending);
        std::mem::swap(&mut self.cloud_push_pending, &mut app.cloud_push_pending);
        std::mem::swap(&mut self.cloud_dirty, &mut app.cloud_dirty);
        std::mem::swap(&mut self.cloud_offline, &mut app.cloud_offline);
        std::mem::swap(&mut self.last_cloud_check, &mut app.last_cloud_check);
        std::mem::swap(&mut self.pending_remote, &mut app.pending_remote);
        std::mem::swap(&mut self.pending_cloud, &mut app.pending_cloud);
        app.config.select_vault(&app.vault_path);
    }
}

impl SifraApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshot: Option<PathBuf>,
        mobile: bool,
    ) -> Self {
        theme::install(&cc.egui_ctx);
        #[cfg(target_os = "macos")]
        cloud::icloud::install_invite_handler();
        let clipboard = Clipboard::new(cc.display_handle().ok().map(|handle| handle.as_raw()));

        if let Some(path) = screenshot {
            cc.egui_ctx.set_pixels_per_point(1.0);
            let vault_path = storage::default_vault_path();
            let vault = Vault::demo();
            let selected = vault.entries.first().map(|e| e.id.clone());
            let mut app = Self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                browser: None,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                browser_session: None,
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                tray: None,
                #[cfg(target_os = "macos")]
                browser_passkey: None,
                screen: Screen::Unlocked,
                config: Config {
                    auto_lock_minutes: 0,
                    vault: storage::VaultProfile {
                        vault_path: vault_path.to_string_lossy().into_owned(),
                        last_entry: selected.clone().unwrap_or_default(),
                        ..Default::default()
                    },
                    ..Config::default()
                },
                vault: Some(vault),
                vault_path,
                all_vaults: false,
                password_audit: Default::default(),
            audit_report: Default::default(),
            audit_updated: None,
            audit_error: false,
            audited_detail: None,
            audit_scope: None,
            other_entries: Default::default(),
                settings_vault: None,
                syncing_settings_vaults: HashMap::new(),
                settings_target: None,
                settings_selection: None,
                settings_tab: SettingsTab::App,
                locked_settings: LockedVaultSettings::default(),
                local_link: None,
                delete_request: None,
                delete_auth: None,
                delete_auth_unavailable: false,
                local_archive_key: None,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                device_unlock: None,
                key: None,
                salt: None,
                demo: true,
                selected,
                website_icons: IconCache::default(),
                view: View::All,
                search: String::new(),
                search_all_fields: false,
                sort_az: false,
                mode: Mode::View,
                edit: None,
                nerd: None,
                drag: None,
                revealed: HashSet::new(),
                onboarding: OnboardingState {
                recovery: NewVaultRecovery::default(),
                    define_recovery_password: false,
                    require_master_password: false,
                    create_mode: false,
                    vault_name: String::new(),
                    password: String::new(),
                    confirm: String::new(),
                    file_text: "~/Documents/Sifra/sifra.vault".into(),

                    error: None,
                    existing_mode: false,
                    restore_cloud: false,
                    existing_path: String::new(),
                },
                unlock_password: String::new(),
                unlock_recovery: String::new(),
                pairing_panel: None,
                unlock_error: None,
                unlock_show: false,
                unlock_focus_done: false,
                lock_notice: None,
                dial_rotation: 0.0,
                dial_velocity: 0.0,
                settings: SettingsState::new(),
                backup_form: None,
                trash_panel: None,
                confirm: None,
                generator: Generator::default(),
                totp_editor: None,
                toast: None,
                last_saved: Some(Instant::now()),
                known_mtime: None,
                last_activity: TimeoutStart::now(),
                clipboard,
                clipboard_clear: None,
                cloud_rx: None,
                cloud_busy: false,
                cloud_foreground: false,
                queued_cloud_job: None,
                cloud_disconnect_pending: false,
                cloud_push_pending: false,
                cloud_dirty: false,
                cloud_offline: None,
                last_cloud_check: Instant::now(),
                pending_remote: None,
                pending_cloud: None,
                shot: Some(Shot {
                    path,
                    frame: 0,
                    requested: false,
                }),
                frame_count: 0,
                focus_search: false,
                mobile,
                mobile_state: MobileState::default(),
            };
            match std::env::var("SIFRA_PREVIEW").unwrap_or_default().as_str() {
                "onboarding" => {
                    app.screen = Screen::Onboarding;
                    app.vault = None;
                    app.selected = None;
                    app.onboarding.password = "correct-horse".into();
                    app.onboarding.confirm = "correct-horse".into();
                }
                "restore" => {
                    app.screen = Screen::Onboarding;
                    app.vault = None;
                    app.selected = None;
                    app.onboarding.existing_mode = true;
                    app.onboarding.restore_cloud = true;
                    app.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Dropbox));
                }
                screen @ ("lock" | "lock-settings") => {
                    app.screen = Screen::Locked;
                    app.vault = None;
                    app.selected = None;
                    app.unlock_password = "correct-horse".into();
                    app.unlock_focus_done = true;
                    if screen == "lock-settings" {
                        app.vault_path = PathBuf::from("/Users/example/Documents/Sifra/personal.vault");
                        app.config.vault.vault_path = app.vault_path.to_string_lossy().into_owned();
                        app.config.recent_vaults.push(storage::VaultProfile {
                            vault_path: "/Users/example/Documents/Sifra/work.vault".into(),
                            cloud: cloud::CloudConfig {
                                provider: cloud::Provider::Dropbox,
                                ..Default::default()
                            },
                            ..Default::default()
                        });
                        app.locked_settings.open = true;
                        app.locked_settings.selected = Some(app.vault_path.clone());
                    }
                }
                screen @ ("settings" | "settings-vault" | "settings-about" | "ios-settings") => {
                    app.settings_tab = match screen {
                        "settings-vault" => SettingsTab::Vault,
                        "settings-about" => SettingsTab::About,
                        _ => SettingsTab::App,
                    };
                    app.settings.open = true;
                }
                "cloud" => {
                    app.settings_tab = SettingsTab::Vault;
                    app.config.vault.cloud = cloud::CloudConfig {
                        provider: cloud::Provider::Dropbox,
                        account: "Dropbox account".into(),
                        remote_file_id: "demo-file".into(),
                        remote_revision: "\"demo-rev\"".into(),
                        conditional_writes: true,
                        ..cloud::CloudConfig::default()
                    };
                    app.config.vault.last_sync = crate::model::now_secs() - 180;
                    app.settings.open = true;
                    app.settings.cloud_provider = cloud::Provider::Dropbox;
                    app.sync_cloud_form();
                    app.settings.cloud_ok = Some("Connected to Dropbox.".into());
                }
                "cloudform" => {
                    app.settings_tab = SettingsTab::Vault;
                    app.settings.open = true;
                    app.settings.cloud_provider = cloud::Provider::S3;
                    app.settings.s3_endpoint = "s3.eu-central-1.amazonaws.com".into();
                    app.settings.s3_region = "eu-central-1".into();
                    app.settings.s3_bucket = "alex-private".into();
                    app.settings.s3_key = "Sifra".into();
                }
                "nerd" | "ios-nerd" => {
                    if let Some(id) = app.selected.clone() {
                        app.open_nerd(&id);
                        app.mobile_state.detail_open = true;
                    }
                }
                "edit" | "ios-edit" => {
                    if let Some(id) = app.selected.clone() {
                        app.start_edit(&id);
                        app.mobile_state.detail_open = true;
                    }
                }
                "detail" | "ios-detail" => {
                    app.mobile_state.detail_open = true;
                }
                _ => {}
            }
            if mobile && app.mode != Mode::View {
                app.mobile_state.detail_open = true;
            }
            return app;
        }

        let mut config = storage::load_config();
        let (screen, vault_path) = if config.vault.vault_path.is_empty() && config.recent_vaults.is_empty() {
            (Screen::Onboarding, storage::normalize_path(&storage::default_vault_path()))
        } else {
            let path = if config.vault.vault_path.is_empty() {
                PathBuf::from(&config.recent_vaults[0].vault_path)
            } else {
                PathBuf::from(&config.vault.vault_path)
            };
            config.select_vault(&path);
            (Screen::Locked, path)
        };
        let file_text = storage::pretty_path(&vault_path);

        Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            browser: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            browser_session: None,
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            tray: None,
            #[cfg(target_os = "macos")]
            browser_passkey: None,
            screen,
            config,
            vault: None,
            vault_path: vault_path.clone(),
            all_vaults: false,
            password_audit: Default::default(),
            audit_report: Default::default(),
            audit_updated: None,
            audit_error: false,
            audited_detail: None,
            audit_scope: None,
            other_entries: Default::default(),
            settings_vault: None,
            syncing_settings_vaults: HashMap::new(),
            settings_target: None,
            settings_selection: None,
            settings_tab: SettingsTab::App,
            locked_settings: LockedVaultSettings::default(),
                local_link: None,
            delete_request: None,
            delete_auth: None,
            delete_auth_unavailable: false,
            local_archive_key: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            device_unlock: None,
            key: None,
            salt: None,
            demo: false,
            selected: None,
            website_icons: IconCache::default(),
            view: View::All,
            search: String::new(),
            search_all_fields: false,
            sort_az: false,
            mode: Mode::View,
            edit: None,
            nerd: None,
            drag: None,
            revealed: HashSet::new(),
            onboarding: OnboardingState {
                recovery: NewVaultRecovery::default(),
                    define_recovery_password: false,
                    require_master_password: false,
                    create_mode: false,
                    vault_name: String::new(),
                password: String::new(),
                confirm: String::new(),
                file_text,

                error: None,
                existing_mode: false,
                restore_cloud: false,
                existing_path: storage::pretty_path(&vault_path),
            },
            unlock_password: String::new(),
            unlock_recovery: String::new(),
            pairing_panel: None,
            unlock_error: None,
            unlock_show: false,
            unlock_focus_done: false,
            lock_notice: None,
            dial_rotation: 0.0,
            dial_velocity: 0.0,
            settings: SettingsState::new(),
            backup_form: None,
            trash_panel: None,
            confirm: None,
            generator: Generator::default(),
            totp_editor: None,
            toast: None,
            last_saved: storage::modified(&vault_path).map(|_| Instant::now()),
            known_mtime: storage::modified(&vault_path),
            last_activity: TimeoutStart::now(),
            clipboard,
            clipboard_clear: None,
            cloud_rx: None,
            cloud_busy: false,
            cloud_foreground: false,
            queued_cloud_job: None,
            cloud_disconnect_pending: false,
            cloud_push_pending: false,
            cloud_dirty: false,
            cloud_offline: None,
            last_cloud_check: Instant::now(),
            pending_remote: None,
            pending_cloud: None,
            shot: None,
            frame_count: 0,
            focus_search: false,
            mobile,
            mobile_state: MobileState::default(),
        }
    }

    // ------------------------------------------------------------------
    // State changes
    // ------------------------------------------------------------------

    fn toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        self.toast = Some(Toast {
            text: text.into(),
            kind,
            at: Instant::now(),
        });
    }

    // ------------------------------------------------------------------
    // Cloud sync
    // ------------------------------------------------------------------

    fn cloud_config(&self) -> Option<cloud::CloudConfig> {
        if self.config.vault.cloud.connected() {
            Some(self.config.vault.cloud.clone())
        } else {
            None
        }
    }

    fn cloud_connected(&self) -> bool {
        self.config.vault.cloud.connected()
    }

    fn provider(&self) -> String {
        self.cloud_config()
            .map(|c| c.provider.label().to_string())
            .unwrap_or_else(|| "Local vault".into())
    }

    fn vault_fingerprint(&self) -> String {
        self.vault
            .as_ref()
            .map(vault_fingerprint)
            .unwrap_or_default()
    }

    fn sync_cloud_form(&mut self) {
        let cfg = &self.config.vault.cloud;
        self.settings.cloud_provider = cfg.provider;
        self.settings.dropbox_full = cfg.dropbox_folder.is_some();
        self.settings.s3_endpoint = cfg.s3.endpoint.clone();
        self.settings.s3_region = cfg.s3.region.clone();
        let regional = aws_s3_endpoint(&cfg.s3.region);
        self.settings.s3_custom = !cfg.s3.endpoint.is_empty()
            && cfg.s3.endpoint != regional && cfg.s3.endpoint != format!("https://{regional}");
        self.settings.s3_bucket = cfg.s3.bucket.clone();
        self.settings.s3_key = cfg.s3.key.clone();
        self.settings.s3_path_style = cfg.s3.path_style;
        self.settings.remote_name = if cfg.connected() {
            cfg.remote_name.clone()
        } else {
            String::new()
        };
    }

    fn cloud_collision(&self, candidate: &cloud::CloudConfig, include_current: bool) -> Option<String> {
        self.config.recent_vaults.iter()
            .chain(include_current.then_some(&self.config.vault))
            .find(|profile| profile.cloud.shares_destination(candidate))
            .map(|profile| format!(
                "This cloud destination is already linked to {}. Choose a different file.",
                storage::pretty_path(Path::new(&profile.vault_path)),
            ))
    }

    fn discard_pending_cloud(&mut self) {
        if let Some(candidate) = self.pending_cloud.take() {
            cloud::disconnect(&candidate);
        }
    }

    fn cloud_matches_open_vault(&mut self) -> bool {
        if self.salt.is_some() && self.config.vault.sync_identity == self.salt {
            return true;
        }
        self.settings.cloud_ok = None;
        self.settings.cloud_error = Some(
            "This file no longer matches the linked vault. Reconnect cloud sync for this vault."
                .into(),
        );
        false
    }

    fn connect_cloud(&mut self) {
        if self.demo {
            self.toast(
                "This is the picture demo; cloud settings are read-only.",
                ToastKind::Info,
            );
            return;
        }
        if self.cloud_busy {
            self.toast("Still talking to the cloud — one moment.", ToastKind::Info);
            return;
        }
        let provider = self.settings.cloud_provider;
        if provider == cloud::Provider::Local {
            self.settings.cloud_error = Some("Choose a cloud provider first.".into());
            return;
        }

        let mut cfg = if self.config.vault.cloud.provider == provider {
            self.config.vault.cloud.clone()
        } else {
            cloud::CloudConfig {
                provider,
                ..cloud::CloudConfig::default()
            }
        };
        cfg.provider = provider;
        cfg.dropbox_folder = (provider == cloud::Provider::Dropbox && self.settings.dropbox_full).then(String::new);
        cfg.remote_file_id = if provider == cloud::Provider::ICloud {
            format!("vault-{}:", self.config.vault.vault_id)
        } else {
            String::new()
        };
        cfg.remote_revision.clear();
        cfg.credential_id = if provider == cloud::Provider::ICloud { String::new() }
            else { crate::model::new_id(provider.id()) };
        cfg.account_id.clear();
        let file = file_name(&self.vault_path);
        let name = self.settings.remote_name.trim();
        cfg.remote_name = if name.is_empty() { file.clone() } else { name.to_string() };
        if provider != cloud::Provider::S3
            && (!cfg.remote_name.to_ascii_lowercase().ends_with(".vault")
                || cfg.remote_name.chars().any(|ch| ch == '/' || ch == '\\' || ch.is_control()))
        {
            self.settings.cloud_error = Some("Choose a file name ending in .vault, without folders.".into());
            return;
        }

        let keys = if provider == cloud::Provider::S3 {
            let endpoint = self.settings.s3_endpoint.trim().to_string();
            let bucket = self.settings.s3_bucket.trim().to_string();
            let access_key = self.settings.s3_access.trim().to_string();
            let secret_key = self.settings.s3_secret.trim().to_string();
            if endpoint.is_empty() {
                self.settings.cloud_error =
                    Some("Type the S3 endpoint, for example s3.eu-central-1.amazonaws.com.".into());
                return;
            }
            if bucket.is_empty() {
                self.settings.cloud_error = Some("Type the name of your private bucket.".into());
                return;
            }
            if access_key.is_empty() || secret_key.is_empty() {
                self.settings.cloud_error =
                    Some("Type the access key ID and the secret access key.".into());
                return;
            }
            let key = if self.settings.s3_key.trim().is_empty() {
                file
            } else {
                self.settings.s3_key.trim().to_string()
            };
            cfg.s3 = cloud::S3Config {
                endpoint,
                region: if self.settings.s3_region.trim().is_empty() {
                    "us-east-1".into()
                } else {
                    self.settings.s3_region.trim().to_string()
                },
                bucket,
                key,
                path_style: self.settings.s3_path_style,
            };
            Some(cloud::S3Keys {
                access_key,
                secret_key,
                session_token: self.settings.s3_session.trim().to_string(),
            })
        } else {
            None
        };
        if provider == cloud::Provider::S3 {
            if let Some(error) = self.cloud_collision(&cfg, false) {
                self.settings.cloud_error = Some(error);
                return;
            }
        }

        self.settings.cloud_error = None;
        self.settings.cloud_warning = None;
        self.settings.cloud_ok = Some(if provider == cloud::Provider::S3 {
            "Checking the bucket and conditional writes".into()
        } else if provider == cloud::Provider::ICloud {
            "Checking iCloud".into()
        } else {
            "Waiting for your browser to finish signing in".into()
        });
        let job = if cfg.dropbox_folder.is_some() {
            CloudJob::BrowseDropbox(cfg, None, true)
        } else {
            CloudJob::PrepareRecovery(cfg, keys.unwrap_or_default())
        };
        self.queue_foreground_cloud_job(job);
        self.finish_cloud_requests();
    }

    fn check_cloud_open(&self, restoring_primary: bool) -> Result<(), String> {
        if self.demo {
            return Err("The picture demo does not use the network.".into());
        }
        if restoring_primary {
            if self.screen != Screen::Onboarding || (!self.config.vault.vault_path.is_empty() || !self.config.recent_vaults.is_empty()) {
                return Err("Use Open vault in Settings to add another vault.".into());
            }
        } else if self.local_archive_key.is_none() {
            return Err("Unlock Sifra before opening another vault.".into());
        }
        if self.cloud_foreground { return Err("Wait for the current cloud operation.".into()); }
        Ok(())
    }

    fn list_cloud_vaults(&mut self, form: &mut CloudImportForm, restoring_primary: bool) -> Result<(), String> {
        self.check_cloud_open(restoring_primary)?;
        let mut config = form.config.clone();
        config.credential_id = crate::model::new_id(config.provider.id());
        let keys = cloud::S3Keys {
            access_key: form.keys.access_key.trim().to_owned(),
            secret_key: form.keys.secret_key.trim().to_owned(),
            session_token: form.keys.session_token.trim().to_owned(),
        };
        if config.provider == cloud::Provider::S3
            && (config.s3.endpoint.trim().is_empty() || config.s3.bucket.trim().is_empty()
                || keys.access_key.is_empty() || keys.secret_key.is_empty())
        {
            return Err("Enter the S3 endpoint, bucket, access key ID and secret key.".into());
        }
        if config.s3.region.trim().is_empty() { config.s3.region = "us-east-1".into(); }
        form.clear_catalog();
        self.settings.vault_error = None;
        self.settings.vault_notice = Some("Loading vaults".into());
        self.queue_foreground_cloud_job(CloudJob::ListVaults(config, keys));
        Ok(())
    }

    fn begin_cloud_open(&mut self, form: &CloudImportForm, restoring_primary: bool) -> Result<(), String> {
        self.check_cloud_open(restoring_primary)?;
        let catalog = form.catalog.as_ref().or_else(|| form.dropbox_picker.selected_catalog())
            .ok_or("Load the cloud vaults first.")?;
        let mut files = Vec::new();
        let mut names = std::collections::HashSet::new();
        for index in &form.selection {
            let file = catalog.files.get(*index).ok_or("Choose a vault first.")?;
            let mut path = cloud_vault_local_path(&file.name)?;
            if let Some(pending) = &form.pending_backup {
                if path.exists() || self.config.remembers(&path) {
                    path = cloud_vault_local_path(&format!("{}.vault", pending.vault.id))?;
                }
            }
            if !names.insert(file.name.to_lowercase()) || path.exists() || self.config.remembers(&path) {
                return Err(format!("A vault already uses {}.", storage::pretty_path(&path)));
            }
            files.push((file.clone(), path));
        }
        let job = match files.len() {
            0 => return Err("Choose a vault first.".into()),
            1 => {
                let (file, path) = files.pop().unwrap();
                let purpose = if restoring_primary { ConnectPurpose::Restore(path) } else { ConnectPurpose::Import(path) };
                CloudJob::OpenVault(catalog.connection.clone(), file, purpose)
            }
            _ => CloudJob::OpenBatch(catalog.connection.clone(), files, restoring_primary),
        };
        self.settings.vault_error = None;
        self.settings.vault_notice = Some("Opening cloud vaults".into());
        self.queue_foreground_cloud_job(job);
        Ok(())
    }

    fn start_cloud_check(&mut self, retries: u8) {
        if self.demo || self.cloud_busy || self.cloud_foreground {
            return;
        }
        let Some(cfg) = self.cloud_config() else {
            return;
        };
        if let Some(error) = self.cloud_collision(&cfg, false) {
            self.settings.cloud_error = Some(error);
            return;
        }
        if !self.cloud_matches_open_vault() {
            return;
        }
        self.cloud_busy = true;
        self.last_cloud_check = Instant::now();
        self.cloud_rx = Some(spawn_cloud_job(CloudJob::Check(cfg, retries), None));
    }

    fn queue_cloud_push(&mut self, retries: u8) {
        if self.demo
            || self.screen != Screen::Unlocked
            || self.key.is_none()
            || !self.cloud_connected()
        {
            return;
        }
        if self.cloud_busy || self.cloud_foreground || self.pending_remote.is_some() {
            self.cloud_push_pending = true;
            return;
        }
        let cfg = self.config.vault.cloud.clone();
        if let Some(error) = self.cloud_collision(&cfg, false) {
            self.settings.cloud_error = Some(error);
            return;
        }
        if !self.cloud_matches_open_vault() {
            return;
        }
        if !cloud::automatic_uploads(&cfg) {
            self.settings.cloud_ok = cloud::needs_manual_warning(&cfg);
            return;
        }
        let bytes = match storage::read_bytes(&self.vault_path) {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        if crypto::vault_identity_token(&bytes) != self.salt
            || self.key.as_ref().is_none_or(|key| crypto::open_with_key(&bytes, key).is_err())
        {
            self.settings.cloud_error = Some("The local vault file changed. Upload was blocked.".into());
            return;
        }
        let precondition = if cfg.remote_revision.is_empty() {
            cloud::Precondition::Create
        } else {
            cloud::Precondition::Match(cfg.remote_revision.clone())
        };
        let fingerprint = self.vault_fingerprint();
        self.cloud_busy = true;
        self.cloud_push_pending = false;
        self.cloud_rx = Some(spawn_cloud_job(CloudJob::Push(
            cfg,
            bytes,
            fingerprint,
            precondition,
            retries,
        ), None));
    }

    fn queue_foreground_cloud_job(&mut self, job: CloudJob) {
        self.cloud_foreground = true;
        self.queued_cloud_job = Some(job);
    }

    fn draw_browser_cancel(&mut self, ui: &mut egui::Ui) -> bool {
        let queued = self.queued_cloud_job.as_ref().is_some_and(CloudJob::may_open_browser);
        let running = self.settings.browser_cancel.as_ref();
        if !queued && running.is_none() { return false; }
        let cancelling = running.is_some_and(|flag| flag.load(Ordering::Relaxed));
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(if cancelling { "Cancelling Dropbox sign-in…" } else { "Connecting to Dropbox…" });
            if ui.add_enabled(!cancelling, egui::Button::new("Cancel sign-in")).clicked() {
                self.cancel_browser_sign_in();
            }
        });
        true
    }

    fn cancel_browser_sign_in(&mut self) {
        if self.queued_cloud_job.as_ref().is_some_and(CloudJob::may_open_browser) {
            self.queued_cloud_job = None;
            self.cloud_foreground = false;
        } else if let Some(flag) = &self.settings.browser_cancel {
            flag.store(true, Ordering::Relaxed);
        } else {
            return;
        }
        self.settings.vault_notice = None;
        self.settings.cloud_ok = None;
    }

    fn finish_cloud_requests(&mut self) {
        if self.cloud_busy {
            return;
        }
        if self.cloud_disconnect_pending {
            self.cloud_disconnect_pending = false;
            self.disconnect_cloud();
        }
        if let Some(job) = self.queued_cloud_job.take() {
            if self.settings.cloud_import_form.is_none()
                && matches!(job, CloudJob::ListVaults(..) | CloudJob::OpenVault(..) | CloudJob::OpenBatch(..))
            {
                self.cloud_foreground = false;
                return;
            }
            self.cloud_busy = true;
            let cancelled = job.may_open_browser().then(|| Arc::new(AtomicBool::new(false)));
            self.settings.browser_cancel = cancelled.clone();
            self.cloud_rx = Some(spawn_cloud_job(job, cancelled));
        }
    }

    fn poll_cloud(&mut self, ctx: &egui::Context) {
        self.finish_cloud_requests();
        let Some(rx) = self.cloud_rx.take() else {
            return;
        };
        if self.screen == Screen::Unlocked && self.mode != Mode::View {
            self.cloud_rx = Some(rx);
            return;
        }
        use std::sync::mpsc::TryRecvError;
        match rx.try_recv() {
            Ok(event) => {
                self.cloud_busy = false;
                self.cloud_foreground = self.queued_cloud_job.is_some();
                let cancelled = self.settings.browser_cancel.take().is_some_and(|flag| flag.load(Ordering::Relaxed));
                if !cancelled && !self.cloud_disconnect_pending {
                    self.handle_cloud_event(event);
                }
            }
            Err(TryRecvError::Empty) => {
                self.cloud_rx = Some(rx);
                ctx.request_repaint_after(Duration::from_millis(150));
                return;
            }
            Err(TryRecvError::Disconnected) => {
                self.cloud_busy = false;
                self.cloud_foreground = self.queued_cloud_job.is_some();
                if !self.settings.browser_cancel.take().is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    self.settings.cloud_error = Some("The cloud helper stopped unexpectedly.".into());
                }
            }
        }
        self.finish_cloud_requests();
        if !self.cloud_busy
            && self.cloud_push_pending
            && self.pending_remote.is_none()
            && self.screen == Screen::Unlocked
        {
            self.cloud_push_pending = false;
            self.queue_cloud_push(0);
        }
    }

    fn connect_selected_vault(&mut self, mut config: cloud::CloudConfig, mut catalog: cloud::VaultCatalog) {
        if self.vault.as_ref().is_none_or(|vault| vault.recovery.is_none()) {
            cloud::disconnect(&catalog.connection);
            self.settings.cloud_error = Some("This vault needs Recovery Words before it can sync.".into());
            return;
        }
        config.credential_id = crate::model::new_id(config.provider.id());
        self.queue_foreground_cloud_job(CloudJob::ConnectVault(config, std::mem::take(&mut catalog.connection)));
    }

    fn handle_cloud_event(&mut self, event: CloudEvent) {
        match event {
            CloudEvent::ICloudVaultDeleted(target, result) => {
                self.settings.vault_notice = None;
                match result {
                    Ok(()) => self.finish_icloud_vault_deletion(&target),
                    Err(error) => self.settings.vault_error = Some(error.message),
                }
            }
            #[cfg(target_os = "macos")]
            CloudEvent::ICloudSharing(result) => {
                if let Err(error) = result { self.settings.cloud_error = Some(error.message); }
            }
            CloudEvent::Catalog(result) => match result {
                Ok(mut catalog) => {
                    if let Some(form) = self.settings.cloud_import_form.as_mut() {
                        if let Some(pending) = &form.pending_backup {
                            use crate::backup::CloudLocation;
                            catalog.files.retain(|file| match &pending.location {
                                CloudLocation::Dropbox { filename, .. } => file.name.eq_ignore_ascii_case(filename),
                                CloudLocation::S3 { key, .. } => file.id == *key,
                                CloudLocation::ICloud { location_id, .. } => file.id == *location_id,
                            });
                            form.selection = (0..catalog.files.len()).collect();
                        }
                        if form.pending_backup.is_none() { form.selection.clear(); }
                        form.icloud_invite = None;
                        if form.pending_backup.is_none() && catalog.connection.dropbox_folder.is_some() {
                            form.dropbox_picker.insert(catalog);
                        } else {
                            form.catalog = Some(catalog);
                        }
                    } else {
                        cloud::disconnect(&catalog.connection);
                    }
                    self.settings.vault_notice = None;
                }
                Err(error) => {
                    self.settings.vault_notice = None;
                    self.settings.vault_error = Some(error.message);
                }
            },
            CloudEvent::BatchOpened(result) => {
                self.settings.vault_notice = None;
                match result {
                    Ok(downloads) => {
                        if let Some(form) = self.settings.cloud_import_form.as_mut() {
                            let mut downloads = downloads.into_iter();
                            form.download = downloads.next();
                            form.additional_downloads = downloads.collect();
                            form.recovering = true;
                        }
                    }
                    Err(error) => self.settings.vault_error = Some(error),
                }
            }
            CloudEvent::DropboxConnectCatalog(result) => {
                self.settings.cloud_ok = None;
                if self.screen == Screen::Unlocked && self.settings.open {
                    match result {
                        Ok(catalog) => self.settings.dropbox_connect_picker.insert(catalog),
                        Err(error) => self.settings.cloud_error = Some(error.message),
                    }
                }
            }
            CloudEvent::RecoveryCatalog(config, catalog) => {
                self.settings.cloud_ok = None;
                match catalog {
                    Ok(catalog) => self.connect_selected_vault(config, catalog),
                    Err(error) => self.settings.cloud_error = Some(error.message),
                }
            }
            CloudEvent::Connected(result, purpose) => match result {
                Ok(connected) => {
                    if !matches!(purpose, ConnectPurpose::Settings) && self.settings.cloud_import_form.is_none() {
                        cloud::disconnect(&connected.config);
                    } else {
                        self.handle_connected(connected, purpose);
                    }
                }
                Err(err) => {
                    if !matches!(purpose, ConnectPurpose::Settings) {
                        self.settings.vault_notice = None;
                        self.settings.vault_error = Some(err.message);
                    } else {
                        self.settings.cloud_ok = None;
                        self.settings.cloud_error = Some(err.message);
                    }
                }
            },
            CloudEvent::Pushed(Ok(result), fingerprint, uploaded_bytes, _) => {
                self.config.vault.cloud.remote_file_id = result.file_id;
                self.config.vault.cloud.remote_revision = result.revision;
                self.config.vault.remote_fingerprint = fingerprint.clone();
                self.config.vault.last_sync = now_secs();
                let _ = storage::save_sync_baseline(&self.vault_path, &uploaded_bytes);
                if self.vault_fingerprint() == fingerprint {
                    self.cloud_dirty = false;
                } else {
                    self.cloud_dirty = true;
                    self.cloud_push_pending = true;
                }
                self.cloud_offline = None;
                self.settings.cloud_error = None;
                self.settings.cloud_warning = cloud::needs_manual_warning(&self.config.vault.cloud);
                self.settings.cloud_ok = Some("Saved to the cloud.".into());
                self.save_config_quiet();
            }
            CloudEvent::Pushed(Err(err), _, _, retries) => {
                if err.kind == cloud::ErrorKind::Conflict && retries < MAX_CLOUD_CONFLICT_RETRIES {
                    self.start_cloud_check(retries + 1);
                    return;
                }
                if err.kind == cloud::ErrorKind::Unsupported {
                    self.config.vault.cloud.conditional_writes = false;
                    self.save_config_quiet();
                }
                self.cloud_offline = Some(err.message.clone());
                self.settings.cloud_error = Some(err.message);
                self.settings.cloud_warning = cloud::needs_manual_warning(&self.config.vault.cloud);
                self.settings.cloud_ok = None;
            }
            CloudEvent::Checked(result, retries) => self.handle_checked(result, retries),
        }
    }

    fn handle_connected(&mut self, connected: cloud::Connected, purpose: ConnectPurpose) {
        let warning = connected.warning.clone();
        let cfg = connected.config;
        let opening_cloud_vault = !matches!(&purpose, ConnectPurpose::Settings);
        if let Some(error) = self.cloud_collision(&cfg, opening_cloud_vault) {
            cloud::disconnect(&cfg);
            if opening_cloud_vault {
                self.settings.vault_notice = None;
                self.settings.vault_error = Some(error);
            } else {
                self.settings.cloud_ok = None;
                self.settings.cloud_error = Some(error);
            }
            return;
        }
        match purpose {
            ConnectPurpose::Settings => {}
            ConnectPurpose::Restore(path) => {
                self.stage_cloud_import(true, path, cfg, connected.remote, warning);
                return;
            }
            ConnectPurpose::Import(path) => {
                self.stage_cloud_import(false, path, cfg, connected.remote, warning);
                return;
            }
        };

        self.settings.cloud_error = None;
        self.settings.cloud_warning = warning;
        if !cfg.conditional_writes {
            cloud::disconnect(&cfg);
            self.settings.cloud_error = Some("This cloud location could not enforce a safe upload.".into());
            return;
        }
        let Some(remote) = connected.remote else {
            self.install_cloud(cfg, String::new());
            self.config.vault.remote_fingerprint.clear();
            self.config.vault.last_sync = 0;
            self.cloud_dirty = true;
            self.save_config_quiet();
            self.settings.cloud_ok = Some("Connected. Uploading this vault".into());
            self.queue_cloud_push(0);
            self.toast("Cloud connected.", ToastKind::Good);
            return;
        };

        if !crypto::looks_like_vault(&remote.bytes) {
            cloud::disconnect(&cfg);
            self.settings.cloud_error =
                Some("The remote file is not a Sifra vault. It was left untouched.".into());
            return;
        }
        if crypto::vault_id(&remote.bytes) != Some(self.config.vault.vault_id.as_str()) {
            cloud::disconnect(&cfg);
            self.settings.cloud_error = Some("A different vault occupies this cloud destination. Choose a different file.".into());
            return;
        }
        let revision = remote.revision.clone();
        let Some(key) = self.key else {
            cloud::disconnect(&cfg);
            return;
        };
        match crypto::open_with_key(&remote.bytes, &key) {
            Ok(remote_vault) => {
                let same = self
                    .vault
                    .as_ref()
                    .map(|local| local == &remote_vault)
                    .unwrap_or(false);
                if same {
                    self.install_cloud(cfg, revision);
                    let _ = storage::save_sync_baseline(&self.vault_path, &remote.bytes);
                    self.config.vault.remote_fingerprint = self.vault_fingerprint();
                    self.config.vault.last_sync = now_secs();
                    self.cloud_dirty = false;
                    self.save_config_quiet();
                    self.settings.cloud_ok = Some("Connected. Both copies already match.".into());
                    self.toast("Cloud connected — both copies match.", ToastKind::Good);
                } else {
                    // Keep both copies and ask which one to use. Nothing is
                    // replaced until the person chooses.
                    self.pending_remote = Some(PendingRemote {
                        bytes: remote.bytes,
                        revision,
                        file_id: remote.file_id,
                        choice: CloudChoice::Connect,
                    });
                    self.pending_cloud = Some(cfg);
                    self.settings.cloud_ok = None;
                }
            }
            Err(_) => {
                cloud::disconnect(&cfg);
                self.settings.cloud_error = Some("The cloud file could not be authenticated.".into());
            }
        }
    }

    fn install_cloud_restore(
        &mut self,
        download: &mut DownloadedCloudVault,
        opened: (Vault, [u8; 32], [u8; 16]),
        archive: crate::vault_file::VaultKey,
    ) -> Result<(), String> {
        if self.screen != Screen::Onboarding || (!self.config.vault.vault_path.is_empty() || !self.config.recent_vaults.is_empty()) {
            return Err("The Sifra session changed. Start the download again.".into());
        }
        let path = download.path.clone();
        let remote = &download.remote;
        storage::create_vault_file(&path, &remote.bytes)?;
        if let Err(error) = storage::save_sync_baseline(&path, &remote.bytes) {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        self.config.forget_vault_profile(&path);
        self.activate_vault_path(path);
        let (vault, key, salt) = opened;
        self.config.vault.vault_id = vault.vault_id.clone();
        if let Some(index) = self.config.pending_backup_cloud.iter().position(|pending| pending.vault.id == vault.vault_id) {
            self.config.vault.display_name = Some(self.config.pending_backup_cloud.remove(index).vault.name);
        }
        self.config.vault.sync_identity = Some(salt);
        self.settings.cloud_warning = download.warning.take();
        self.install_cloud(std::mem::take(&mut download.config), remote.revision.clone());
        self.config.vault.remote_fingerprint = vault_fingerprint(&vault);
        self.config.vault.last_sync = now_secs();
        self.cloud_dirty = false;
        self.local_archive_key = Some(archive);
        self.finish_unlock(vault, key, salt);
        if let Some(vault) = &self.vault {
            let origins = Self::imported_website_origins(vault);
            self.offer_cloud_vault_icons(origins);
        }
        self.settings.cloud_import_form = None;
        self.onboarding.password.zeroize();
        self.onboarding.confirm.zeroize();
        self.onboarding.error = None;
        self.save_config_quiet();
        self.toast("Cloud vault restored.", ToastKind::Good);
        Ok(())
    }

    fn restore_cloud_with_words(&mut self, download: &mut DownloadedCloudVault, words: &str) -> Result<(), String> {
        let bytes = &download.remote.bytes;
        let secret = crate::vault_file::RecoverySecret::parse(words)?;
        secret.recover(bytes)?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if self.keychain_selected() {
            let archive = secrets::use_keychain_archive(None, true)?;
            let opened = crypto::open_with_archive_key(bytes, &archive, Some(words))?;
            return self.install_cloud_restore(download, opened, archive);
        }
        let password = &self.onboarding.password;
        if password.chars().count() < 8 || (!crypto::archive_exists()? && *password != self.onboarding.confirm) {
            return Err("Enter a local master password of at least 8 characters and confirm it for a new installation.".into());
        }
        let opened = crypto::enroll_recovery(bytes, words, password)?;
        let archive = crypto::archive_key(password)?;
        self.install_cloud_restore(download, opened, archive)
    }

    fn restore_cloud_batch(
        &mut self, first: &mut DownloadedCloudVault, rest: &mut [DownloadedCloudVault], words: &str,
    ) -> Result<(), (usize, String)> {
        let secret = crate::vault_file::RecoverySecret::parse(words).map_err(|error| (0, error))?;
        let mut identities = std::collections::HashSet::new();
        for download in std::iter::once(&*first).chain(rest.iter()) {
            let bytes = &download.remote.bytes;
            let name = file_name(&download.path);
            secret.recover(bytes).map_err(|_| (0, format!("The Recovery Words do not open {name}.")))?;
            let identity = crypto::vault_id(bytes).ok_or_else(|| (0, format!("{name} is invalid.")))?;
            if !identities.insert(identity) || download.path.exists() || self.config.remembers(&download.path) {
                return Err((0, format!("A vault already uses {name}.")));
            }
            self.check_unique_vault(&download.path, identity).map_err(|error| (0, error))?;
        }

        for (index, download) in std::iter::once(first).chain(rest.iter_mut()).enumerate() {
            let result = if download.primary {
                self.restore_cloud_with_words(download, words)
            } else {
                self.open_linked_bytes(&download.remote.bytes, words)
                    .and_then(|(vault, _, salt)| self.save_cloud_import(download, vault, salt))
            };
            result.map_err(|error| (index, format!("{}: {error}", file_name(&download.path))))?;
        }
        Ok(())
    }

    fn stage_cloud_import(
        &mut self,
        primary: bool,
        path: PathBuf,
        cfg: cloud::CloudConfig,
        remote: Option<cloud::RemoteFile>,
        warning: Option<String>,
    ) {
        self.settings.vault_notice = None;
        let result = remote
            .ok_or_else(|| format!("No vault found at {}.", cfg.remote_label()))
            .and_then(|remote| {
                let identity = crypto::vault_id(&remote.bytes).ok_or("The cloud file is not a valid Sifra vault.")?;
                if self.settings.cloud_import_form.as_ref().and_then(|form| form.pending_backup.as_ref())
                    .is_some_and(|pending| pending.vault.id != identity)
                {
                    return Err("The cloud file belongs to a different vault.".into());
                }
                self.check_unique_vault(&path, identity)?;
                Ok(remote)
            });
        match result {
            Ok(remote) => {
                if let Some(form) = self.settings.cloud_import_form.as_mut() {
                    form.download = Some(DownloadedCloudVault { primary, path, config: cfg, remote, warning });
                } else {
                    cloud::disconnect(&cfg);
                }
            }
            Err(error) => {
                cloud::disconnect(&cfg);
                self.settings.vault_error = Some(error);
            }
        }
    }

    fn save_cloud_import(&mut self, download: &mut DownloadedCloudVault, vault: Vault, salt: [u8; 16]) -> Result<(), String> {
        let path = &download.path;
        self.check_unique_vault(path, &vault.vault_id)?;
        if self.config.remembers(path) {
            return Err("This local path is already used by a vault.".into());
        }
        let remote = &download.remote;
        storage::create_vault_file(path, &remote.bytes)?;
        let result = (|| {
            storage::save_sync_baseline(path, &remote.bytes)?;
            let mut config = self.config.clone();
            let mut cloud = download.config.clone();
            cloud.remote_revision = remote.revision.clone();
            cloud.remote_file_id = remote.file_id.clone();
            let display_name = config.pending_backup_cloud.iter().position(|pending| pending.vault.id == vault.vault_id)
                .map(|index| config.pending_backup_cloud.remove(index).vault.name);
            config.recent_vaults.push(storage::VaultProfile {
                display_name,
                vault_path: path.to_string_lossy().into_owned(),
                managed_id: crate::model::new_uuid(),
                vault_id: vault.vault_id.clone(),
                sync_identity: Some(salt),
                remote_fingerprint: vault_fingerprint(&vault),
                last_sync: now_secs(),
                cloud,
                ..Default::default()
            });
            storage::save_config(&config)?;
            self.config = config;
            self.offer_cloud_vault_icons(Self::imported_website_origins(&vault));
            if self.all_vaults {
                self.other_entries.insert(path.clone(), vault.entries);
            }
            download.config = cloud::CloudConfig::default();
            self.settings.vault_notice = download.warning.take();
            self.settings.vault_error = None;
            self.toast("Cloud vault imported.", ToastKind::Good);
            Ok::<(), String>(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_file(storage::sync_baseline_path(path));
        }
        result
    }

    fn install_cloud(&mut self, cfg: cloud::CloudConfig, revision: String) {
        let old = self.config.vault.cloud.clone();
        if old.connected() && old.credential_id != cfg.credential_id {
            cloud::disconnect(&old);
        }
        self.config.vault.cloud = cfg;
        if let Some(salt) = self.salt {
            self.config.vault.sync_identity = Some(salt);
        }
        self.config.vault.cloud.remote_revision = revision;
        self.config.vault.last_sync = now_secs();
        self.settings.cloud_provider = self.config.vault.cloud.provider;
        self.sync_cloud_form();
        self.settings.cloud_error = None;
        self.settings.s3_access.clear();
        self.settings.s3_secret.clear();
        self.settings.s3_session.clear();
        self.cloud_offline = None;
        self.cloud_push_pending = false;
        if !self.config.vault.cloud.conditional_writes {
            self.settings.cloud_warning = cloud::needs_manual_warning(&self.config.vault.cloud);
        }
        if self.settings.cloud_ok.is_none() {
            self.settings.cloud_ok = Some(format!("Connected to {}.", self.provider()));
        }
        self.save_config_quiet();
    }

    fn handle_checked(
        &mut self,
        result: Result<Option<cloud::RemoteFile>, cloud::CloudError>,
        retries: u8,
    ) {
        match result {
            Ok(None) if retries > 0 || self.config.vault.cloud.provider == cloud::Provider::ICloud
                || !self.config.vault.cloud.remote_revision.is_empty() => {
                self.cloud_push_pending = false;
                self.settings.cloud_error = Some("The linked cloud vault is missing. Sifra did not recreate it automatically.".into());
                self.settings.cloud_ok = None;
            }
            Ok(None) => {
                self.cloud_offline = None;
                self.settings.cloud_error = None;
                self.config.vault.cloud.remote_revision.clear();
                if self.config.vault.cloud.provider != cloud::Provider::ICloud {
                    self.config.vault.cloud.remote_file_id.clear();
                }
                self.settings.cloud_ok = Some("No cloud copy yet — uploading this vault.".into());
                self.queue_cloud_push(retries);
            }
            Ok(Some(remote)) => {
                if let Err(error) = crate::vault_file::header(&remote.bytes) {
                    self.cloud_push_pending = false;
                    self.settings.cloud_error = Some(error);
                    return;
                }
                if crypto::vault_id(&remote.bytes) != Some(self.config.vault.vault_id.as_str()) {
                    self.settings.cloud_error = Some("The cloud file belongs to a different vault.".into());
                    return;
                }
                if remote.revision.is_empty() {
                    self.config.vault.cloud.conditional_writes = false;
                    self.settings.cloud_error = Some("The provider did not return a revision. Sifra disabled uploads to protect the cloud copy.".into());
                    self.settings.cloud_ok = None;
                    self.save_config_quiet();
                    return;
                }
                if self.config.vault.cloud.provider == cloud::Provider::ICloud
                    && self.config.vault.cloud.read_only != remote.read_only
                {
                    self.config.vault.cloud.read_only = remote.read_only;
                    self.save_config_quiet();
                }
                let cfg = self.config.vault.cloud.clone();
                let same_revision =
                    !cfg.remote_revision.is_empty() && remote.revision == cfg.remote_revision;
                if same_revision && !(remote.read_only && self.cloud_dirty) {
                    self.config.vault.cloud.remote_file_id = remote.file_id;
                    self.config.vault.last_sync = now_secs();
                    self.cloud_offline = None;
                    self.settings.cloud_error = None;
                    self.settings.cloud_ok = Some(if self.cloud_dirty {
                        "No remote changes. Uploading your local edits.".into()
                    } else {
                        "Everything is in sync.".into()
                    });
                    self.save_config_quiet();
                    if self.cloud_dirty {
                        self.queue_cloud_push(retries);
                    }
                    return;
                }
                if self.key.as_ref().is_some_and(|key| {
                    crate::vault_file::has_different_key(&remote.bytes, key).unwrap_or(false)
                }) {
                    self.cloud_push_pending = false;
                    self.settings.cloud_ok = None;
                    self.settings.cloud_error = Some(crate::vault_file::KEY_CHANGED.into());
                    self.pending_remote = Some(PendingRemote {
                        bytes: remote.bytes, revision: remote.revision,
                        file_id: remote.file_id, choice: CloudChoice::NewKey,
                    });
                    return;
                }
                if remote.read_only && self.cloud_dirty {
                    self.pending_remote = Some(PendingRemote {
                        bytes: remote.bytes, revision: remote.revision,
                        file_id: remote.file_id, choice: CloudChoice::Conflict,
                    });
                    self.settings.cloud_ok = None;
                    return;
                }
                let Some(key) = self.key else {
                    return;
                };
                match crypto::open_with_key(&remote.bytes, &key) {
                    Ok(remote_vault) => {
                        let same = self
                            .vault
                            .as_ref()
                            .map(|local| local == &remote_vault)
                            .unwrap_or(false);
                        if same {
                            self.config.vault.cloud.remote_file_id = remote.file_id;
                            self.config.vault.cloud.remote_revision = remote.revision;
                            self.config.vault.remote_fingerprint = self.vault_fingerprint();
                            self.config.vault.last_sync = now_secs();
                            let _ = storage::save_sync_baseline(&self.vault_path, &remote.bytes);
                            self.cloud_dirty = false;
                            self.cloud_offline = None;
                            self.settings.cloud_error = None;
                            self.settings.cloud_ok =
                                Some("Both copies match after a remote check.".into());
                            self.save_config_quiet();
                        } else if self.cloud_dirty {
                            let baseline = storage::read_sync_baseline(&self.vault_path)
                                .and_then(|bytes| crypto::open_with_key(&bytes, &key).ok())
                                .filter(|base| base.vault_id == remote_vault.vault_id);
                            if let (Some(base), Some(local)) = (baseline, self.vault.as_ref()) {
                                if local.recovery != base.recovery && remote_vault.recovery != base.recovery
                                    && local.recovery != remote_vault.recovery {
                                    self.settings.cloud_error = Some("Vault recovery changed on both devices. Both copies were kept.".into());
                                    return;
                                }
                                let merged = crate::model::merge_vault_versions(&base, local, &remote_vault);
                                let previous = self.vault.replace(merged);
                                match self.save_vault_local() {
                                    Ok(()) => {
                                        if let Err(error) = storage::save_sync_baseline(&self.vault_path, &remote.bytes) {
                                            self.settings.cloud_error = Some(error);
                                            self.pending_remote = Some(PendingRemote {
                                                bytes: remote.bytes,
                                                revision: remote.revision,
                                                file_id: remote.file_id,
                                                choice: CloudChoice::Conflict,
                                            });
                                            return;
                                        }
                                        self.config.vault.cloud.remote_revision = remote.revision;
                                        self.config.vault.cloud.remote_file_id = remote.file_id;
                                        self.config.vault.last_sync = now_secs();
                                        self.config.vault.remote_fingerprint = vault_fingerprint(&remote_vault);
                                        self.cloud_dirty = true;
                                        self.settings.cloud_ok = None;
                                        self.save_config_quiet();
                                        self.queue_cloud_push(retries);
                                    }
                                    Err(error) => {
                                        self.vault = previous;
                                        self.settings.cloud_error = Some(error);
                                    }
                                }
                            } else {
                                self.pending_remote = Some(PendingRemote {
                                    bytes: remote.bytes,
                                    revision: remote.revision,
                                    file_id: remote.file_id,
                                    choice: CloudChoice::Conflict,
                                });
                                self.settings.cloud_ok = None;
                            }
                        } else if let Err(e) =
                            self.adopt_remote_vault(&remote.bytes, &cfg, &remote.revision, false)
                        {
                            self.settings.cloud_error = Some(e);
                        } else {
                            self.settings.cloud_ok = Some("Pulled the latest cloud copy.".into());
                            self.settings.cloud_error = None;
                        }
                    }
                    Err(error) => {
                        self.settings.cloud_error = Some(error);
                    }
                }
            }
            Err(err) => {
                self.cloud_offline = Some(err.message.clone());
                self.settings.cloud_error = Some(err.message);
                self.settings.cloud_ok = None;
            }
        }
    }

    fn adopt_remote_vault(
        &mut self,
        bytes: &[u8],
        cfg: &cloud::CloudConfig,
        revision: &str,
        retain_credentials: bool,
    ) -> Result<(), String> {
        let Some(key) = self.key else {
            return Err("Unlock the vault first.".into());
        };
        let mut remote_vault = crypto::open_with_key(bytes, &key)?;
        if remote_vault.vault_id != self.config.vault.vault_id {
            return Err("The cloud file belongs to a different vault.".into());
        }
        let remote_fingerprint = vault_fingerprint(&remote_vault);
        let disk = crypto::open_with_key(&storage::read_bytes(&self.vault_path)?, &key)?;
        if retain_credentials && remote_vault.recovery.is_none() {
            remote_vault.recovery = disk.recovery;
        }
        let previous_vault = self.vault.clone();
        let previous_selection = self.selected.clone();
        self.selected = self
            .selected
            .clone()
            .filter(|id| remote_vault.find(id).is_some())
            .or_else(|| remote_vault.entries.first().map(|e| e.id.clone()));
        self.vault = Some(remote_vault);
        self.mode = Mode::View;
        self.edit = None;
        self.nerd = None;
        if let Err(error) = self.save_vault_local() {
            self.vault = previous_vault;
            self.selected = previous_selection;
            return Err(error);
        }
        self.install_cloud(cfg.clone(), revision.to_string());
        let _ = storage::save_sync_baseline(&self.vault_path, bytes);
        self.config.vault.remote_fingerprint = remote_fingerprint;
        self.config.vault.last_sync = now_secs();
        self.cloud_dirty = self.config.vault.remote_fingerprint != self.vault_fingerprint();
        self.cloud_push_pending = false;
        self.cloud_offline = None;
        self.save_config_quiet();
        if self.cloud_dirty { self.queue_cloud_push(0); }
        Ok(())
    }


    fn use_cloud_copy(&mut self) {
        let Some(pending) = self.pending_remote.take() else {
            return;
        };
        let is_new_connection = self.pending_cloud.is_some();
        let Some(mut cfg) = self.pending_cloud.take().or_else(|| self.cloud_config()) else {
            return;
        };
        cfg.remote_file_id = pending.file_id;
        if let Err(e) = self.adopt_remote_vault(&pending.bytes, &cfg, &pending.revision, true) {
            if is_new_connection {
                cloud::disconnect(&cfg);
            }
            self.toast(e, ToastKind::Bad);
            return;
        }
        self.settings.cloud_ok = Some("Using the cloud copy.".into());
        self.toast("Cloud copy loaded into this vault.", ToastKind::Good);
    }

    fn keep_local_copy(&mut self) {
        if self.config.vault.cloud.read_only { return; }
        let Some(pending) = self.pending_remote.as_ref() else { return };
        let Some(key) = self.key else { return };
        let remote = crypto::open_with_key(&pending.bytes, &key);
        let result = (|| {
            let remote = remote?;
            let local = self.vault.as_mut().ok_or("Unlock the vault first.")?;
            if remote.vault_id != local.vault_id {
                return Err("The cloud file belongs to a different vault.".into());
            }
            let prior = local.clone();
            if local.recovery.is_none() {
                local.recovery = remote.recovery;
            }
            if let Err(error) = self.save_vault_local() {
                self.vault = Some(prior);
                return Err(error);
            }
            Ok::<(), String>(())
        })();
        if let Err(error) = result {
            self.toast(error, ToastKind::Bad);
            return;
        }
        let pending = self.pending_remote.take().expect("pending revision was checked");
        let Some(mut cfg) = self.pending_cloud.take().or_else(|| self.cloud_config()) else {
            return;
        };
        cfg.remote_file_id = pending.file_id;
        self.install_cloud(cfg, pending.revision);
        let _ = storage::save_sync_baseline(&self.vault_path, &pending.bytes);
        self.cloud_dirty = true;
        self.cloud_push_pending = false;
        self.settings.cloud_ok = Some("Uploading this vault".into());
        self.save_config_quiet();
        self.queue_cloud_push(0);
        self.toast("Your copy will replace the cloud copy.", ToastKind::Info);
    }

    fn disconnect_cloud(&mut self) {
        let old = self.config.vault.cloud.clone();
        if old.connected() {
            cloud::disconnect(&old);
        }
        self.config.vault.cloud = cloud::CloudConfig::default();
        self.config.vault.sync_identity = None;
        self.config.vault.remote_fingerprint.clear();
        self.config.vault.last_sync = 0;
        self.discard_pending_cloud();
        self.pending_remote = None;
        self.cloud_dirty = false;
        self.cloud_push_pending = false;
        self.cloud_offline = None;
        self.settings.cloud_error = None;
        self.settings.cloud_ok = None;
        self.settings.cloud_warning = None;
        self.settings.disconnect_confirm = false;
        self.settings.cloud_provider = cloud::Provider::Local;
        self.settings.s3_access.clear();
        self.settings.s3_secret.clear();
        self.settings.s3_session.clear();
        self.save_config_quiet();
        self.toast(
            "Cloud disconnected. Both copies are kept.",
            ToastKind::Info,
        );
    }

    fn finish_icloud_vault_deletion(&mut self, target: &cloud::CloudConfig) {
        if self.config.vault.cloud.shares_destination(target) {
            let _ = std::fs::remove_file(storage::sync_baseline_path(&self.vault_path));
            self.disconnect_cloud();
        }
        for profile in &mut self.config.recent_vaults {
            if profile.cloud.shares_destination(target) {
                let _ = std::fs::remove_file(storage::sync_baseline_path(Path::new(&profile.vault_path)));
                profile.cloud = cloud::CloudConfig::default();
                profile.sync_identity = None;
                profile.remote_fingerprint.clear();
                profile.last_sync = 0;
            }
        }
        self.save_config_quiet();
        if let Some(form) = self.settings.cloud_import_form.as_mut() {
            if let Some(catalog) = form.catalog.as_mut().filter(|catalog| {
                catalog.connection.provider == cloud::Provider::ICloud && catalog.connection.account_id == target.account_id
            }) {
                catalog.files.retain(|file| file.id != target.remote_file_id);
                form.selection.clear();
            }
        }
        self.settings.vault_error = None;
        self.toast("Vault deleted from iCloud.", ToastKind::Good);
    }

    fn tick_cloud_sync(&mut self, ctx: &egui::Context) {
        if self.backup_form.as_ref().is_some_and(|form| form.sync.is_some())
            || self.demo
            || self.screen != Screen::Unlocked
            || self.mode != Mode::View
            || self.cloud_busy
            || self.cloud_foreground
            || self.delete_request.is_some()
            || self.delete_auth.is_some()
            || self.pending_remote.is_some()
            || !self.cloud_connected()
        {
            return;
        }
        if self.last_cloud_check.elapsed() < Duration::from_secs(45) {
            ctx.request_repaint_after(Duration::from_secs(2));
            return;
        }
        self.last_cloud_check = Instant::now();
        self.start_cloud_check(0);
        ctx.request_repaint_after(Duration::from_millis(150));
    }

    fn save_vault(&mut self) -> Result<(), String> {
        if self.config.vault.cloud.read_only { return Err("This iCloud vault is read-only.".into()); }
        self.save_vault_local()?;
        self.cloud_dirty = true;
        self.queue_cloud_push(0);
        Ok(())
    }

    /// Writes and encrypts without scheduling a cloud upload. Used when a
    /// cloud copy has just been applied, so the two sides do not ping-pong.
    fn save_vault_local(&mut self) -> Result<(), String> {
        if self.demo {
            self.last_saved = Some(Instant::now());
            return Ok(());
        }
        self.write_local_vault()?;
        if self.selected.as_ref().is_some_and(|id| self.vault.as_ref().is_none_or(|v| v.find(id).is_none())) {
            self.selected = self.vault.as_ref().and_then(|v| v.entries.first()).map(|entry| entry.id.clone());
        }
        self.known_mtime = storage::modified(&self.vault_path);
        self.last_saved = Some(Instant::now());
        self.config.vault.last_entry = self.selected.clone().unwrap_or_default();
        self.save_config_quiet();
        Ok(())
    }

    fn write_local_vault(&self) -> Result<(), String> {
        let vault = self.vault.as_ref()
            .ok_or_else(|| "There is no open vault.".to_string())?;
        let key = *self.key.as_ref()
            .ok_or_else(|| "The vault key is not unlocked.".to_string())?;
        let salt = *self.salt.as_ref()
            .ok_or_else(|| "The vault key is not unlocked.".to_string())?;
        self.verify_local_vault(&salt)?;
        crypto::open_with_key(&storage::read_bytes(&self.vault_path)?, &key)?;
        let bytes = crypto::seal_with_key(vault, &key, &salt)?;
        storage::write_bytes_atomic(&self.vault_path, &bytes)
    }

    fn verify_local_vault(&self, salt: &[u8; 16]) -> Result<(), String> {
        let bytes = storage::read_bytes(&self.vault_path)?;
        if crypto::vault_identity_token(&bytes).as_ref() != Some(salt) {
            return Err("A different vault now occupies this path. Lock and reopen the vault.".into());
        }
        Ok(())
    }

    fn save_config_quiet(&self) {
        if !self.demo {
            let _ = storage::save_config(&self.config);
        }
    }

    fn activate_vault_path(&mut self, path: PathBuf) {
        let path = storage::normalize_path(&path);
        self.local_link = None;
        self.config.select_vault(&path);
        if self.config.vault.managed_id.is_empty() {
            self.config.vault.managed_id = crate::model::new_uuid();
        }
        self.config.vault.last_opened = now_secs();
        self.vault_path = path;
        self.known_mtime = storage::modified(&self.vault_path);
        self.last_saved = None;
        self.unlock_focus_done = false;
        self.unlock_password.clear();
        self.unlock_recovery.zeroize();
        self.unlock_show = false;
        self.unlock_error = None;
        self.lock_notice = None;
        self.search.clear();
        self.selected = None;
        self.view = View::All;
        self.revealed.clear();
        self.cloud_dirty = false;
        self.cloud_offline = None;
        self.cloud_push_pending = false;
        self.settings = SettingsState::new();
        self.sync_cloud_form();
    }

    fn select_vault_file(&mut self, path: PathBuf) -> Result<(), String> {
        if self.cloud_busy { return Err("Wait for the cloud operation to finish.".into()); }
        let path = storage::normalize_path(&path);
        let bytes = storage::read_bytes(&path)?;
        let identity = crypto::vault_id(&bytes).ok_or("This vault format is not supported.")?;
        self.check_unique_vault(&path, identity)?;
        self.local_link = Some(path.clone());
        self.vault_path = path;
        self.screen = Screen::Locked;
        self.onboarding.define_recovery_password = false;
        self.unlock_error = None;
        Ok(())
    }

    fn finish_local_link(&mut self, path: PathBuf, opened: (Vault, [u8; 32], [u8; 16])) -> Result<(), String> {
        self.check_unique_vault(&path, &opened.0.vault_id)?;
        if self.config.remembers(&path) && !std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .any(|profile| Path::new(&profile.vault_path) == path && profile.vault_id == opened.0.vault_id)
        {
            self.config.forget_vault_profile(&path);
        }
        self.config.unlinked_vault_paths.retain(|candidate| Path::new(candidate) != path);
        self.activate_vault_path(path);
        self.finish_unlock(opened.0, opened.1, opened.2);
        self.save_config_quiet();
        self.start_unlock_sync();
        Ok(())
    }

    fn uses_keychain(&self) -> bool {
        cfg!(any(target_os = "macos", target_os = "linux"))
            && !self.demo && crypto::device_archive_id().ok().flatten().is_some()
    }

    fn keychain_choice(&mut self, ui: &mut egui::Ui) -> bool {
        if secrets::supports_device_archive() && !self.demo && !crypto::archive_exists().unwrap_or(true) {
            if password_switch(ui, &mut self.onboarding.define_recovery_password, "Define master password") {
                self.onboarding.password.zeroize();
                self.onboarding.confirm.zeroize();
                self.unlock_password.zeroize();
            }
        }
        let selected = self.keychain_selected();
        if cfg!(target_os = "linux") && selected && !self.uses_keychain() {
            ui.label("Use the system keyring to unlock Sifra.");
        }
        selected
    }

    fn keychain_selected(&self) -> bool {
        self.uses_keychain() || (secrets::supports_device_archive() && !self.demo
            && !self.onboarding.define_recovery_password && !crypto::archive_exists().unwrap_or(true))
    }

    fn create_vault(&mut self) {
        if self.cloud_busy || (!self.config.vault.vault_path.is_empty() || !self.config.recent_vaults.is_empty()) {
            return;
        }
        let use_keychain = if self.mobile { self.keychain_selected() } else { !self.creation_requires_password() };
        let password = zeroize::Zeroizing::new(self.onboarding.password.clone());
        let confirm = self.mobile || self.creation_can_define_password();
        if !use_keychain && (password.chars().count() < 8 || (confirm && *password != self.onboarding.confirm)) {
            self.onboarding.error = Some("Enter the same master password twice using at least 8 characters.".into());
            return;
        }
        let path = storage::normalize_path(&storage::resolve_vault_path(&self.onboarding.file_text));
        if path.exists() {
            self.onboarding.error = Some(format!(
                "There is already a vault at {}. Open it instead.",
                storage::pretty_path(&path)
            ));
            return;
        }
        let vault = Vault::empty();
        let recovery = match self.onboarding.recovery.secret() {
            Ok(recovery) => recovery,
            Err(error) => { self.onboarding.error = Some(error); return; }
        };
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let device_id = crypto::device_archive_id().ok().flatten();
        let created = (|| {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if use_keychain || device_id.is_some() {
                let archive = secrets::use_keychain_archive(None, true)?;
                let bytes = crypto::create_protected_with_archive_key(&vault, &archive, Some(&recovery))?;
                let (_, key, identity) = crypto::open_with_archive_key(&bytes, &archive, None)?;
                let opened = crypto::open_with_key(&bytes, &key)?;
                return Ok((bytes, key, identity, archive, opened));
            }
            let (bytes, key, identity) = crypto::create_protected(&vault, &password, Some(&recovery))?;
            let opened = crypto::open_with_key(&bytes, &key)?;
            Ok::<_, String>((bytes, key, identity, crypto::archive_key(&password)?, opened))
        })();
        match created {
            Ok((bytes, key, salt, archive, vault)) => {
                if let Err(error) = storage::create_vault_file(&path, &bytes) {
                    self.onboarding.error = Some(error);
                    return;
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let archive = if let Some(id) = device_id.as_deref().filter(|_| !use_keychain) {
                    match self.install_master_password(&archive, &password, id) {
                        Ok(replacement) => replacement,
                        Err(error) => {
                            let _ = crypto::remove_key_with_archive_key(&vault.vault_id, &archive);
                            let _ = std::fs::remove_file(&path);
                            self.onboarding.error = Some(error);
                            return;
                        }
                    }
                } else {
                    archive
                };
                self.config.forget_vault_profile(&path);
                self.activate_vault_path(path);
                self.config.vault.vault_id = vault.vault_id.clone();
                self.vault = Some(vault);
                self.key = Some(key);
                self.local_archive_key = Some(archive);
                self.salt = Some(salt);
                self.selected = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.entries.first())
                    .map(|e| e.id.clone());
                self.screen = Screen::Unlocked;
                self.mode = Mode::View;
                self.config.vault.last_entry = self.selected.clone().unwrap_or_default();
                self.onboarding.recovery = NewVaultRecovery::default();
                self.onboarding.password.clear();
                self.onboarding.confirm.clear();
                self.known_mtime = storage::modified(&self.vault_path);
                self.last_saved = Some(Instant::now());
                self.last_activity = TimeoutStart::now();
                #[cfg(target_os = "macos")]
                let refresh = if device_id.is_some() && !use_keychain { self.refresh_biometric_key() } else { Ok(()) };
                self.save_config_quiet();
                self.toast(
                    "Vault created — it is encrypted and ready.",
                    ToastKind::Good,
                );
                #[cfg(target_os = "macos")]
                if let Err(error) = refresh { self.toast(error, ToastKind::Bad); }
            }
            Err(e) => self.onboarding.error = Some(e),
        }
    }

    fn open_existing(&mut self) {
        let path = storage::resolve_vault_path(&self.onboarding.existing_path);
        self.onboarding.error = self.select_vault_file(path).err();
    }

    fn unlock(&mut self) {
        if self.locked_settings.open { return; }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if self.uses_keychain() || (self.local_link.is_some() && self.keychain_selected()) {
            if self.device_unlock.is_none() && (self.uses_keychain() || !self.unlock_recovery.trim().is_empty()) {
                let (sender, receiver) = std::sync::mpsc::channel();
                std::thread::spawn(move || { let _ = sender.send(secrets::use_keychain_archive(None, true)); });
                self.device_unlock = Some((self.vault_path.clone(),
                    zeroize::Zeroizing::new(std::mem::take(&mut self.unlock_recovery)), receiver));
            } else if self.device_unlock.is_none() {
                self.unlock_error = Some("Enter Recovery Words or pair with another device first.".into());
            }
            return;
        }
        #[cfg(target_os = "macos")]
        if self.unlock_password.is_empty() && self.config.biometric_key_enabled && self.device_unlock.is_none() {
            self.begin_biometric_unlock();
            return;
        }
        if self.unlock_password.is_empty() {
            self.unlock_error = Some("Type your master password.".into());
            return;
        }
        if self.local_link.is_some() && !self.unlock_recovery.trim().is_empty()
            && !crypto::archive_exists().unwrap_or(true)
            && self.unlock_password != self.onboarding.confirm
        {
            self.unlock_error = Some("The two passwords do not match.".into());
            return;
        }
        let result = if self.unlock_recovery.trim().is_empty() {
            crypto::archive_key(&self.unlock_password)
        } else {
            storage::read_bytes(&self.vault_path)
                .and_then(|bytes| crypto::enroll_recovery(&bytes, &self.unlock_recovery, &self.unlock_password))
                .and_then(|_| crypto::archive_key(&self.unlock_password))
        };
        match result.and_then(|key| self.finish_password_unlock(key)) {
            Ok(()) => {}
            Err(error) => {
                self.unlock_error = Some(error);
                self.unlock_password.zeroize();
                self.unlock_recovery.zeroize();
            }
        }
    }

    fn finish_password_unlock(&mut self, key: crate::vault_file::VaultKey) -> Result<(), String> {
        self.unlock_archive(key)?;
        #[cfg(target_os = "macos")]
        if self.config.biometric_key_needs_refresh {
            if let Err(error) = self.refresh_biometric_key() { self.toast(error, ToastKind::Bad); }
        }
        Ok(())
    }

    fn unlock_archive(&mut self, key: crate::vault_file::VaultKey) -> Result<(), String> {
        crypto::verify_archive_key(&key)?;
        if let Some(path) = self.local_link.clone() {
            let bytes = storage::read_bytes(&path)?;
            let opened = crypto::open_with_archive_key(&bytes, &key, None)?;
            self.local_archive_key = Some(key);
            return self.finish_local_link(path, opened);
        }
        let profiles: Vec<_> = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .filter(|profile| !profile.vault_path.is_empty()).cloned().collect();
        self.local_archive_key = Some(key);
        for profile in profiles {
            let path = PathBuf::from(&profile.vault_path);
            if let Ok((vault, key, identity)) = self.open_managed_vault(&path, &profile.managed_id) {
                if path != self.vault_path { self.activate_vault_path(path); }
                self.finish_unlock(vault, key, identity);
                if let Err(error) = self.restore_vault_selection() { self.toast(error, ToastKind::Info); }
                self.start_unlock_sync();
                return Ok(());
            }
        }
        self.screen = Screen::Unlocked;
        self.last_activity = TimeoutStart::now();
        self.unlock_password.zeroize();
        self.unlock_recovery.zeroize();
        self.unlock_error = None;
        self.toast("No linked vault could be opened. Check Vaults in Settings.", ToastKind::Info);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn begin_biometric_unlock(&mut self) {
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = self.vault_path.clone();
        std::thread::spawn(move || {
            let result = match crypto::device_archive_id() {
                Ok(Some(id)) => secrets::load_keychain_archive(&id),
                Ok(None) => secrets::load_device_unlock_key(),
                Err(error) => Err(error),
            };
            let _ = sender.send(result);
        });
        self.device_unlock = Some((path, zeroize::Zeroizing::default(), receiver));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn poll_device_unlock(&mut self) {
        let Some((path, recovery, receiver)) = self.device_unlock.take() else { return };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                self.device_unlock = Some((path, recovery, receiver));
                return;
            }
            Err(_) => Err("Device unlock did not complete.".into()),
        };
        if self.screen != Screen::Locked || self.locked_settings.open || self.vault_path != path { return; }
        let result = result.and_then(|key| {
            if !recovery.trim().is_empty() {
                let bytes = storage::read_bytes(&path)?;
                crypto::open_with_archive_key(&bytes, &key, Some(&recovery))?;
            }
            self.unlock_archive(key)
        });
        if let Err(error) = result { self.unlock_error = Some(error); }
    }

    fn begin_pairing(&mut self, receiving: bool) -> Result<(), String> {
        self.begin_pairing_with_path(receiving, self.vault_path.clone())
    }

    fn begin_pairing_with_path(&mut self, receiving: bool, path: PathBuf) -> Result<(), String> {
        let bytes = storage::read_bytes(&path)?;
        let receiver = if receiving {
            Some(crate::pairing::Pairing::start_with_profile(&bytes, 0, self.config.hybrid_pairing)?)
        } else {
            None
        };
        let sender = if receiving {
            None
        } else {
            let key = self.key.ok_or("Unlock Sifra first.")?;
            crypto::open_with_key(&bytes, &key)?;
            Some((self.vault_path.clone(), zeroize::Zeroizing::new(key)))
        };
        self.show_pairing(receiver, receiving.then_some(path), sender, None);
        Ok(())
    }

    fn show_pairing(
        &mut self,
        receiver: Option<crate::pairing::Pairing>,
        receiving_path: Option<PathBuf>,
        sender: Option<(PathBuf, crate::vault_file::VaultKey)>,
        cloud_import: Option<DownloadedCloudVault>,
    ) {
        self.pairing_panel = Some(PairingPanel {
            recover_remote: false,
            code: receiver.as_ref().map_or_else(String::new, |receiver| receiver.request()),
            receiver, receiving_path, sender, cloud_import, show_reply: false, loading_access: false, blurred_reply: None,
            started: Instant::now(), scanned: None,
            #[cfg(target_os = "linux")]
            qr_image_path: None,
            #[cfg(target_os = "linux")]
            keyring_unlock: None,
            #[cfg(target_os = "macos")]
            camera: None,
            #[cfg(target_os = "macos")]
            cameras: Vec::new(),
            password: zeroize::Zeroizing::default(), confirmation: zeroize::Zeroizing::default(), error: None,
        });
    }

    fn draw_pairing(&mut self, ctx: &egui::Context) {
        let Some(mut panel) = self.pairing_panel.take() else { return };
        if panel.started.elapsed() >= Duration::from_secs(120) {
            self.toast("Pairing expired. Start again.", ToastKind::Info);
            return;
        }
        #[cfg(target_os = "macos")]
        if let Some(result) = panel.camera.as_ref().and_then(|camera| camera.result.try_recv().ok()) {
            panel.camera = None;
            match result {
                Ok(code) => { panel.scanned = Some(code); panel.error = None; }
                Err(error) => panel.error = Some(error),
            }
        }
        let receiving = panel.receiver.is_some();
        let show_input = panel.code.is_empty();
        #[cfg(target_os = "linux")]
        let mut keyring_archive = None;
        let mut submit = false;
        #[cfg(target_os = "linux")]
        if let Some(pending) = &panel.keyring_unlock {
            match pending.try_recv() {
                Ok(Ok(key)) => {
                    panel.keyring_unlock = None;
                    keyring_archive = Some(key);
                    submit = true;
                }
                Ok(Err(error)) => {
                    panel.keyring_unlock = None;
                    panel.error = Some(error);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panel.keyring_unlock = None;
                    panel.error = Some("System keyring unlock did not complete.".into());
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let mut close = false;
        #[cfg(target_os = "macos")]
        let camera_active = panel.camera.is_some();
        #[cfg(not(target_os = "macos"))]
        let camera_active = false;
        let modal = form_modal(ctx, "vault-pairing").show(ctx, |ui| {
            set_form_width(ui, if camera_active { 560.0 } else { 460.0 });
            let header = ui.vertical(|ui| {
                let title = panel.sender.as_ref().map_or_else(
                    || "Get access from another device".into(),
                    |(path, _)| format!("Share access to {}", self.vault_name(path)),
                );
                ui.label(theme::heading(title, 19.0));
            });
            theme::crt_transition(ui.painter(), Id::new("pairing-crt"), header.response.rect,
                (show_input, panel.loading_access, panel.scanned.is_some() && receiving),
                self.config.crt_glitch, |_, _| false);
            #[cfg(target_os = "linux")]
            if panel.keyring_unlock.is_some() || keyring_archive.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Waiting for the system keyring");
                });
                return;
            }
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 130.0).max(100.0))
                .show(ui, |ui| {
                    if receiving && panel.scanned.is_some() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("✓").color(theme::c_accent()));
                            ui.label(theme::heading("Vault access QR code loaded", 15.0));
                        });
                    } else if receiving {
                        ui.label(theme::heading("1. Share pairing request", 15.0));
                        if !panel.loading_access {
                            ui.vertical_centered(|ui| {
                                draw_pairing_code(ui, &panel.code);
                                if ui.button("Copy QR code").clicked() {
                                    match copy_pairing_code_image(&panel.code) {
                                        Ok(()) => self.toast("QR code copied.", ToastKind::Good),
                                        Err(error) => panel.error = Some(error),
                                    }
                                }
                                if button_with_icon(ui, "Continue", None, ButtonTone::Primary) {
                                    panel.loading_access = true;
                                    panel.error = None;
                                }
                            });
                        } else if panel.scanned.is_none() && ui.button("Show pairing request").clicked() {
                            #[cfg(target_os = "macos")]
                            { panel.camera = None; }
                            panel.loading_access = false;
                            panel.error = None;
                        }
                        ui.add_space(8.0);
                        ui.add_enabled_ui(panel.loading_access, |ui| {
                            ui.label(theme::heading("2. Load vault access QR code", 15.0));
                        });
                    } else {
                        ui.add_enabled_ui(show_input, |ui| {
                            ui.label(theme::heading("1. Load pairing request", 15.0));
                            if !camera_active {
                                draw_pairing_header(ui);
                            }
                        });
                    }
                    if !receiving || panel.loading_access {
                        ui.add_enabled_ui(receiving || show_input, |ui| {
                            if !receiving || panel.scanned.is_none() {
                                let mut imported = None;
                                ui.add_space(6.0);
                                #[cfg(target_os = "macos")]
                                if let Some(camera) = &mut panel.camera {
                                    let mut selected = camera.device.clone();
                                    if let Some((_, name)) = panel.cameras.iter().find(|(id, _)| id == &selected) {
                                        if panel.cameras.len() > 1 {
                                            egui::ComboBox::from_id_salt("pairing-camera").selected_text(name).show_ui(ui, |ui| {
                                                for (id, name) in &panel.cameras {
                                                    ui.selectable_value(&mut selected, id.clone(), name);
                                                }
                                            });
                                        } else {
                                            ui.label(name);
                                        }
                                    }
                                    if let Ok(mut frame) = camera.capture.preview.lock() {
                                        if let Some(image) = frame.take() {
                                            if let Some(texture) = &mut camera.texture {
                                                texture.set(image, egui::TextureOptions::LINEAR);
                                            } else {
                                                camera.texture = Some(ctx.load_texture("pairing-camera", image, egui::TextureOptions::LINEAR));
                                            }
                                        }
                                    }
                                    ui.add_space(8.0);
                                    ui.vertical_centered(|ui| {
                                        if let Some(texture) = &camera.texture {
                                            let size = texture.size_vec2();
                                            let height = (ctx.content_rect().height() * 0.55).min(360.0);
                                            ui.image((texture.id(), size * (ui.available_width() / size.x).min(height / size.y)));
                                        } else {
                                            ui.spinner();
                                        }
                                    });
                                    if selected != camera.device {
                                        panel.camera = None;
                                        panel.camera = Some(PairingCamera::start(receiving, selected, ctx.clone()));
                                    }
                                }
                                ui.horizontal_wrapped(|ui| {
                                    #[cfg(target_os = "macos")]
                                    if panel.camera.is_some() {
                                        if ui.add_sized([108.0, 32.0], egui::Button::new("Stop camera")).clicked() { panel.camera = None; }
                                    } else if ui.add_sized([108.0, 32.0], egui::Button::new("Camera")).clicked() {
                                        panel.scanned = None;
                                        panel.error = None;
                                        panel.cameras = PairingCamera::devices();
                                        if let Some((id, _)) = panel.cameras.first() {
                                            panel.camera = Some(PairingCamera::start(receiving, id.clone(), ctx.clone()));
                                        } else {
                                            panel.error = Some("No camera available.".into());
                                        }
                                    }
                                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                                    if ui.button("Load from file").clicked() {
                                        if let Some(path) = rfd::FileDialog::new()
                                            .add_filter("QR image", &["png", "jpg", "jpeg", "webp"])
                                            .pick_file()
                                        {
                                            imported = Some(read_qr_image(&path, pairing_qr_prefix(receiving)));
                                        }
                                    }
                                    #[cfg(target_os = "linux")]
                                    if ui.button("Load from file").clicked() {
                                        match pick_linux_file("Load QR image", "QR images | *.png *.jpg *.jpeg *.webp") {
                                            Ok(Some(path)) => imported = Some(read_qr_image(&path, pairing_qr_prefix(receiving))),
                                            Ok(None) => {}
                                            Err(_) => { panel.qr_image_path = Some(String::new()); }
                                        }
                                    }
                                    if ui.add_sized([108.0, 32.0], egui::Button::new("Clipboard")).clicked() {
                                        imported = Some(read_qr_clipboard(pairing_qr_prefix(receiving)));
                                    }
                                });
                                #[cfg(target_os = "linux")]
                                if let Some(path) = panel.qr_image_path.as_mut() {
                                    settings_text(ui, "QR image path", path, "pairing-qr-image-path", false);
                                    if ui.add_enabled(!path.trim().is_empty(), egui::Button::new("Load QR image")).clicked() {
                                        imported = Some(read_qr_image(&storage::expand_tilde(path), pairing_qr_prefix(receiving)));
                                    }
                                }
                                if let Some(result) = imported {
                                    #[cfg(target_os = "macos")]
                                    { panel.camera = None; }
                                    match result {
                                        Ok(code) => { panel.scanned = Some(code); panel.error = None; }
                                        Err(error) => { panel.scanned = None; panel.error = Some(error); }
                                    }
                                }
                            }
                            let has_qr = panel.scanned.is_some();
                            if !receiving && has_qr { submit = true; }

                            if receiving && has_qr && !panel.recover_remote
                                && self.local_archive_key.is_none() && !self.keychain_choice(ui)
                            {
                                settings_text(ui, "Local master password", &mut panel.password, "pairing-password", true);
                                if !crypto::archive_exists().unwrap_or(true) {
                                    settings_text(ui, "Confirm local master password", &mut panel.confirmation, "pairing-password-confirm", true);
                                }
                            }
                        });
                    }
                    if !receiving {
                        ui.add_space(8.0);
                        ui.add_enabled_ui(!show_input, |ui| {
                            ui.label(theme::heading("2. Share vault access", 15.0));
                            if !panel.code.is_empty() {
                                ui.vertical_centered(|ui| {
                                    if panel.show_reply {
                                        draw_pairing_code(ui, &panel.code);
                                    } else if let Some(texture) = &panel.blurred_reply {
                                        ui.image((texture.id(), texture.size_vec2() * 5.0));
                                    }
                                });
                                theme::checkbox(ui, &mut panel.show_reply, "Show QR code");
                            }
                        });
                    }
                    if let Some(error) = &panel.error { error_line(ui, error); }
                });
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if receiving && panel.loading_access && panel.scanned.is_some() {
                    let label = if panel.recover_remote { "Recover vault" } else { "Add vault" };
                    submit = button_with_icon(ui, label, None, ButtonTone::Primary);
                }
                close = ui.button("Cancel").clicked();
            });
        });
        if close || modal_escape(&modal) { return; }
        #[cfg(target_os = "linux")]
        if submit && receiving && !panel.recover_remote && self.local_archive_key.is_none()
            && keyring_archive.is_none() && self.keychain_selected()
        {
            let (sender, receiver) = std::sync::mpsc::channel();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let _ = sender.send(secrets::use_keychain_archive(None, true));
                ctx.request_repaint();
            });
            panel.keyring_unlock = Some(receiver);
            panel.error = None;
            submit = false;
        }
        if submit {
            let result = (|| {
                let scanned = panel.scanned.as_deref().ok_or("Load a Sifra pairing QR code.")?;
                if let Some(receiver) = &mut panel.receiver {
                    if panel.recover_remote {
                        let remote = self.pending_remote.as_ref().filter(|pending| pending.choice == CloudChoice::NewKey)
                            .ok_or("Download the cloud vault again.")?;
                        let key = receiver.accept(scanned, &remote.bytes, panel.started.elapsed().as_millis() as u64)?;
                        self.adopt_rotated_vault(key)?;
                        return Ok(true);
                    }
                    #[allow(unused_mut)]
                    let mut archive = self.local_archive_key.clone();
                    #[cfg(target_os = "linux")]
                    if let Some(key) = keyring_archive.take() {
                        archive = Some(key);
                    }
                    #[cfg(target_os = "macos")]
                    if archive.is_none() && self.keychain_selected() {
                        archive = Some(secrets::use_keychain_archive(None, true)?);
                    }
                    if archive.is_none() {
                        if panel.password.chars().count() < 8
                            || (!crypto::archive_exists()? && *panel.password != *panel.confirmation)
                        {
                            return Err("Enter the same local master password twice using at least 8 characters.".into());
                        }
                        crypto::verify_enrollment_password(&panel.password)?;
                    } else if let Some(key) = &archive {
                        crypto::verify_archive_key(key)?;
                    }
                    if let Some(download) = panel.cloud_import.as_mut() {
                        let bytes = &download.remote.bytes;
                        let key = receiver.accept(scanned, bytes, panel.started.elapsed().as_millis() as u64)?;
                        let opened = if let Some(archive) = &archive {
                            crypto::enroll_paired_with_archive_key(bytes, key, archive)?
                        } else {
                            crypto::enroll_paired(bytes, key, &panel.password)?
                        };
                        if download.primary {
                            let archive = match archive {
                                Some(key) => key,
                                None => crypto::archive_key(&panel.password)?,
                            };
                            self.install_cloud_restore(download, opened, archive)?;
                        } else {
                            let (vault, _, salt) = opened;
                            self.save_cloud_import(download, vault, salt)?;
                            self.settings.cloud_import_form = None;
                            if let Some(worker) = self.settings_vault.as_mut() {
                                worker.settings.cloud_import_form = None;
                            }
                        }
                        return Ok(true);
                    }
                    let path = panel.receiving_path.as_ref().ok_or("Start pairing again.")?;
                    let bytes = storage::read_bytes(path)?;
                    let key = receiver.accept(scanned, &bytes, panel.started.elapsed().as_millis() as u64)?;
                    let (vault, key, identity) = if let Some(archive) = &archive {
                        crypto::enroll_paired_with_archive_key(&bytes, key, archive)?
                    } else {
                        crypto::enroll_paired(&bytes, key, &panel.password)?
                    };
                    if self.screen == Screen::Unlocked {
                        self.register_managed_vault(&ManagedVaultForm {
                            path: path.to_string_lossy().into_owned(), ..Default::default()
                        })?;
                        self.settings.vault_form = None;
                        self.toast("Vault added to this device.", ToastKind::Good);
                        return Ok(true);
                    }
                    if &self.vault_path != path {
                        return Err("The selected vault changed. Start pairing again.".into());
                    }
                    self.local_archive_key = Some(match archive {
                        Some(key) => key,
                        None => crypto::archive_key(&panel.password)?,
                    });
                    if self.local_link.as_ref() == Some(path) {
                        self.finish_local_link(path.clone(), (vault, key, identity))?;
                        return Ok(true);
                    }
                    self.finish_unlock(vault, key, identity);
                    self.start_unlock_sync();
                    return Ok(true);
                }
                let (path, key) = panel.sender.as_ref().ok_or("Start pairing again.")?;
                panel.code = crate::pairing::reply(scanned, &storage::read_bytes(path)?, key)?;
                panel.blurred_reply = blurred_pairing_code(&panel.code).map(|preview| {
                    ctx.load_texture("hidden-pairing-qr", preview, egui::TextureOptions::LINEAR)
                });
                ctx.request_repaint();
                Ok(false)
            })();
            if !receiving { panel.scanned = None; }
            match result {
                Ok(true) => return,
                Ok(false) => panel.error = None,
                Err(error) => panel.error = Some(error),
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));
        self.pairing_panel = Some(panel);
    }

    fn finish_unlock(&mut self, vault: Vault, key: [u8; 32], salt: [u8; 16]) {
        self.selected = if vault.find(&self.config.vault.last_entry).is_some() {
            Some(self.config.vault.last_entry.clone())
        } else {
            vault.entries.first().map(|e| e.id.clone())
        };
        self.config.vault.vault_id = vault.vault_id.clone();
        self.vault = Some(vault);
        self.key = Some(key);
        self.salt = Some(salt);
        self.screen = Screen::Unlocked;
        self.mode = Mode::View;
        self.edit = None;
        self.nerd = None;
        self.unlock_password.clear();
        self.unlock_recovery.zeroize();
        self.unlock_error = None;
        self.lock_notice = None;
        self.known_mtime = storage::modified(&self.vault_path);
        self.last_saved = Some(Instant::now());
        self.last_activity = TimeoutStart::now();
        self.config.vault.vault_path = self.vault_path.to_string_lossy().to_string();
        self.config.vault.last_opened = now_secs();
        self.save_config_quiet();
        self.toast("Vault unlocked.", ToastKind::Good);
    }

    fn start_unlock_sync(&mut self) {
        if self.cloud_connected() {
            let fingerprint = self.vault_fingerprint();
            if self.config.vault.remote_fingerprint.is_empty() && self.config.vault.last_sync > 0 {
                // This file came from the provider during onboarding.
                self.config.vault.remote_fingerprint = fingerprint;
                self.cloud_dirty = false;
            } else {
                self.cloud_dirty = self.config.vault.remote_fingerprint != fingerprint;
            }
            self.save_config_quiet();
            self.last_cloud_check = Instant::now() - Duration::from_secs(60);
            self.start_cloud_check(0);
        }
    }

    fn lock(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        { self.browser_session = None; }
        #[cfg(target_os = "macos")]
        { self.browser_passkey = None; }
        self.pairing_panel = None;
        self.backup_form = None;
        self.trash_panel = None;
        if self.screen != Screen::Unlocked {
            return;
        }
        self.drag = None;
        let saved = if self.vault.is_some() && self.known_mtime == storage::modified(&self.vault_path) {
            self.save_vault_local()
        } else {
            Ok(())
        };
        self.config.vault.last_entry = self.selected.clone().unwrap_or_default();
        self.save_config_quiet();
        self.vault = None;
        self.key = None;
        self.salt = None;
        self.edit = None;
        self.nerd = None;
        self.mode = Mode::View;
        if let Some(flag) = &self.settings.browser_cancel {
            flag.store(true, Ordering::Relaxed);
        }
        self.settings = SettingsState::new();
        self.generator.close();
        self.totp_editor = None;
        self.confirm = None;
        self.cloud_rx = None;
        self.cloud_busy = false;
        self.cloud_foreground = false;
        self.queued_cloud_job = None;
        if std::mem::take(&mut self.cloud_disconnect_pending) {
            self.disconnect_cloud();
        }
        self.cloud_push_pending = false;
        self.pending_remote = None;
        self.discard_pending_cloud();
        if let Some(key) = self.local_archive_key.as_deref() {
            let _ = self.password_audit.pause(key, now_secs());
        }
        self.password_audit = Default::default();
        self.audit_report = Default::default();
        self.audited_detail = None;
        self.audit_scope = None;
        self.audit_updated = None;
        self.local_archive_key = None;
        self.search_all_fields = false;
        self.all_vaults = false;
        self.other_entries.clear();
        let workers = std::mem::take(&mut self.syncing_settings_vaults);
        for mut worker in self.settings_vault.take().into_iter().chain(workers.into_values()) {
            if worker.cloud_disconnect_pending {
                worker.exchange(self);
                self.disconnect_cloud();
                worker.exchange(self);
            }
            if let Some(config) = worker.pending_cloud { cloud::disconnect(&config); }
        }
        self.settings_target = None;
        self.settings_selection = None;
        self.delete_request = None;
        self.delete_auth = None;
        self.delete_auth_unavailable = false;
        self.save_config_quiet();
        self.unlock_password.clear();
        self.unlock_recovery.zeroize();
        self.unlock_error = None;
        self.unlock_focus_done = false;
        self.dial_rotation = 0.0;
        self.dial_velocity = 0.0;
        self.screen = Screen::Locked;
        self.lock_notice = saved.err().map(|error| format!("Locked, but the last save failed: {error}"));
    }

    fn start_edit(&mut self, id: &str) {
        if self.config.vault.cloud.read_only {
            self.toast("This iCloud vault is read-only.", ToastKind::Info);
            return;
        }
        self.drag = None;
        if let Some(mut entry) = self.vault.as_ref().and_then(|v| v.find(id)).cloned() {
            if entry.sections.is_empty() { entry.sections.push(Section::new("")); }
            self.edit = Some(EditState {
                original: entry.clone(),
                is_new: false,
                draft: entry,
            });
            self.mode = Mode::Edit;
            self.nerd = None;
        }
    }

    fn start_edit_with_section(&mut self, id: &str) {
        self.start_edit(id);
        if let Some(edit) = self.edit.as_mut() {
            edit.draft.sections.push(Section::new("New section"));
        }
    }

    fn new_entry(&mut self) {
        if self.config.vault.cloud.read_only {
            self.toast("This iCloud vault is read-only.", ToastKind::Info);
            return;
        }
        if self.vault.is_none() {
            self.toast("Open a vault before adding an entry.", ToastKind::Info);
            return;
        }
        self.drag = None;
        let mut entry = Entry::blank();
        entry.sections[0].fields.retain(|field| matches!(field.label.as_str(), "Username" | "Password"));
        match &self.view {
            View::Tag(tag) => entry.tags = vec![tag.clone()],
            View::OneTimeCodes => {
                let kind = FieldKind::OneTimeCode;
                entry.sections[0].fields = vec![Field::new(kind.label(), "", kind)];
            }
            _ => {}
        }
        self.edit = Some(EditState {
            original: entry.clone(),
            draft: entry,
            is_new: true,
        });
        self.mode = Mode::Edit;
        self.nerd = None;
    }

    fn save_edit(&mut self) {
        if self.config.vault.cloud.read_only {
            self.toast("This iCloud vault is read-only.", ToastKind::Info);
            return;
        }
        self.drag = None;
        let Some(edit) = self.edit.take() else {
            return;
        };
        let mut entry = edit.draft.clone();
        entry.normalize_sections();
        entry.prune_empty_fields();
        if let Err(error) = entry.validate_totp() {
            self.edit = Some(edit);
            self.toast(error, ToastKind::Bad);
            return;
        }
        entry.title = entry.title.trim().to_string();
        if entry.title.is_empty() {
            entry.title = "Untitled".into();
        }
        entry.normalize_tags();
        entry.updated_at = now_secs();
        match self.store_entry(&entry) {
            Ok(()) => {
                self.mode = Mode::View;
                self.nerd = None;
                self.queue_website_icon(&entry);
                self.toast("Saved and encrypted.", ToastKind::Good);
            }

            Err(e) => {
                self.edit = Some(edit);
                self.mode = Mode::Edit;
                self.toast(e, ToastKind::Bad);
            }
        }
    }

    fn store_entry(&mut self, entry: &Entry) -> Result<(), String> {
        let vault = self.vault.as_mut().ok_or("There is no open vault.")?;
        vault.check_passkey_duplicates(entry)?;
        let previous = vault.find(&entry.id).cloned();
        let previous_selection = self.selected.replace(entry.id.clone());
        vault.upsert(entry.clone());
        if let Err(error) = self.save_vault() {
            if let Some(vault) = self.vault.as_mut() {
                if let Some(previous) = previous { vault.upsert(previous); }
                else { vault.remove(&entry.id); }
            }
            self.selected = previous_selection;
            return Err(error);
        }
        self.config.vault.last_entry = entry.id.clone();
        Ok(())
    }

    fn duplicate_entry(&mut self, id: &str, include_values: bool) {
        let Some(vault) = self.vault.as_mut() else { return };
        let Some(entry) = vault.find(id) else { return };
        let copy = entry.duplicate(include_values);
        let copy_id = copy.id.clone();
        vault.upsert(copy);
        match self.save_vault() {
            Ok(()) => {
                self.selected = Some(copy_id.clone());
                self.config.vault.last_entry = copy_id;
                self.revealed.clear();
                self.toast("Entry duplicated.", ToastKind::Good);
            }
            Err(error) => {
                if let Some(vault) = self.vault.as_mut() {
                    vault.remove(&copy_id);
                }
                self.toast(error, ToastKind::Bad);
            }
        }
    }

    fn can_move_entry(&self) -> bool {
        !self.demo && self.config.recent_vaults.iter().any(|profile| Path::new(&profile.vault_path).is_file())
    }

    fn move_entry_to(&mut self, entry_id: &str, from: &Path, to: &Path) -> Result<(), String> {
        if self.config.vault.cloud.read_only || self.config.recent_vaults.iter().any(|profile|
            Path::new(&profile.vault_path) == to && profile.cloud.read_only)
        {
            return Err("One of the selected iCloud vaults is read-only.".into());
        }
        if self.demo || self.screen != Screen::Unlocked || self.mode != Mode::View || from != self.vault_path {
            return Err("Reopen the source entry and try again.".into());
        }
        let target_settings = self.settings_vault.as_ref().filter(|worker| worker.vault_path == to);
        if self.cloud_busy || self.cloud_foreground || self.pending_remote.is_some()
            || self.syncing_settings_vaults.contains_key(to)
            || target_settings.is_some_and(|worker| worker.cloud_busy || worker.cloud_foreground || worker.pending_remote.is_some())
        {
            return Err("Finish syncing both vaults before moving this entry.".into());
        }
        let entry = self.vault.as_ref().and_then(|vault| vault.find(entry_id))
            .cloned().ok_or("The entry is unavailable.")?;
        let source_key = self.key.ok_or("Unlock the source vault first.")?;
        let source_salt = self.salt.ok_or("Unlock the source vault first.")?;
        let (_, target_id) = self.vault_profiles().into_iter()
            .find(|(path, _)| path == to && path != from)
            .ok_or("The destination vault is unavailable.")?;
        let (target, target_key, target_salt) = self.open_managed_vault(to, &target_id)?;
        let source_bytes = storage::read_bytes(from)?;
        let target_bytes = storage::read_bytes(to)?;
        let mut source = crypto::open_with_key(&source_bytes, &source_key)?;
        let mut destination = crypto::open_with_key(&target_bytes, &target_key)?;
        if source.vault_id != self.config.vault.vault_id || destination.vault_id != target.vault_id {
            return Err("A vault file changed. Reopen it and try again.".into());
        }

        let moved = crate::model::move_entry(
            &entry, &mut source, &mut destination,
            |vault| {
                let bytes = crypto::seal_with_key(vault, &target_key, &target_salt)?;
                if storage::read_bytes(to)? != target_bytes {
                    return Err("The destination vault changed during the move.".into());
                }
                storage::write_bytes_atomic(to, &bytes)
            },
            |vault| {
                let bytes = crypto::seal_with_key(vault, &source_key, &source_salt)?;
                if storage::read_bytes(from)? != source_bytes {
                    return Err("The source vault changed during the move.".into());
                }
                storage::write_bytes_atomic(from, &bytes)
            },
        );

        if destination.find(entry_id) == Some(&entry) {
            if self.all_vaults { self.other_entries.insert(to.to_path_buf(), destination.entries.clone()); }
            let saved_settings = self.settings_vault.take_if(|worker| worker.vault_path == to);
            let updating_settings = saved_settings.is_some();
            let mut worker = saved_settings.unwrap_or_else(|| {
                SettingsVault::new(to.to_path_buf(), destination.clone(), target_key, target_salt)
            });
            worker.vault = Some(destination.clone());
            worker.known_mtime = storage::modified(to);
            worker.exchange(self);
            self.cloud_dirty = self.cloud_connected();
            self.queue_cloud_push(0);
            worker.exchange(self);
            if updating_settings {
                self.settings_vault = Some(worker);
            } else if worker.cloud_busy {
                self.syncing_settings_vaults.insert(to.to_path_buf(), worker);
            }
        }

        moved?;
        self.vault = Some(source);
        self.known_mtime = storage::modified(from);
        self.selected = None;
        self.config.vault.last_entry.clear();
        self.revealed.clear();
        self.mobile_state.detail_open = false;
        self.cloud_dirty = self.cloud_connected();
        self.save_config_quiet();
        self.queue_cloud_push(0);
        Ok(())
    }

    fn needs_discard_confirmation(&self) -> bool {
        self.edit.as_ref().is_some_and(EditState::needs_discard_confirmation)
            || self.nerd.as_ref().is_some_and(|nerd| nerd.text != nerd.initial_text)
    }

    fn request_editor_close(&mut self, destination: EditorClose) {
        if self.needs_discard_confirmation() {
            let is_new = self.edit.as_ref().is_some_and(|edit| edit.is_new);
            self.confirm = Some(ConfirmDialog {
                title: if is_new { "Discard new entry?" } else { "Discard your changes?" }.into(),
                body: "The entry will close without saving.".into(),
                action: ConfirmAction::DiscardEditor(destination),
                target: String::new(),
            });
        } else {
            self.close_editor();
        }
    }

    fn close_editor(&mut self) {
        if self.mobile && self.edit.as_ref().is_some_and(|edit| edit.is_new) {
            self.mobile_state.detail_open = false;
        }
        self.mode = Mode::View;
        self.edit = None;
        self.nerd = None;
        self.drag = None;
        self.generator.close();
        self.totp_editor = None;
    }

    fn delete_entry(&mut self, id: &str) {
        if self.config.vault.cloud.read_only {
            self.toast("This iCloud vault is read-only.", ToastKind::Info);
            return;
        }
        let result = (|| {
            let vault = self.vault.as_mut().ok_or("Unlock the vault first.")?;
            let entry = vault.find(id).ok_or("The entry is unavailable.")?;
            if !self.demo {
                let key = self.key.as_ref().ok_or("Unlock the vault first.")?;
                crate::trash::stage(&vault.vault_id, key, entry)?;
            }
            let previous = vault.clone();
            vault.remove(id);
            if let Err(error) = self.save_vault() {
                self.vault = Some(previous);
                return Err(error);
            }
            if self.selected.as_deref() == Some(id) {
                self.selected = self.vault.as_ref().and_then(|vault| vault.entries.first())
                    .map(|entry| entry.id.clone());
            }
            self.mode = Mode::View;
            self.edit = None;
            self.nerd = None;
            Ok::<(), String>(())
        })();
        match result {
            Ok(()) => self.toast("Moved to Trash.", ToastKind::Info),
            Err(error) => self.toast(error, ToastKind::Bad),
        }
    }

    fn open_trash(&mut self) {
        if self.mode != Mode::View {
            self.toast("Finish editing before opening Trash.", ToastKind::Info);
            return;
        }
        let mut panel = TrashPanel {
            rows: Vec::new(), show_vault: self.all_vaults, selected: Vec::new(),
            confirming: None, error: None, load_error: None, retry: None,
            unreadable: Default::default(),
        };
        for (path, id) in self.vault_profiles() {
            if !panel.show_vault && path != self.vault_path { continue; }
            let result = self.open_managed_vault(&path, &id)
                .and_then(|(vault, key, _)| crate::trash::list(&vault, &key));
            match result {
                Ok(contents) => {
                    if contents.unreadable > 0 { panel.unreadable.insert(path.clone(), contents.unreadable); }
                    panel.rows.extend(contents.items.into_iter().map(|item| TrashRow {
                        path: path.clone(), id: item.id,
                        title: if item.title.is_empty() { "Untitled".into() } else { item.title },
                    }));
                }
                Err(error) => panel.load_error = Some(format!("{}: {error}", self.vault_name(&path))),
            }
        }
        panel.rows.sort_by_cached_key(|row| row.title.to_lowercase());
        self.view = View::Trash;
        self.mobile_state.detail_open = false;
        self.search.clear();
        self.trash_panel = Some(panel);
    }

    fn restore_current_trash(&mut self, id: &str) -> Result<Option<String>, String> {
        let key = self.key.ok_or("Unlock the vault first.")?;
        let vault = self.vault.as_ref().ok_or("Unlock the vault first.")?;
        let vault_id = vault.vault_id.clone();
        let disk = crypto::open_with_key(&storage::read_bytes(&self.vault_path)?, &key)?;
        if disk != *vault {
            return Err("The vault changed. Reopen it and try again.".into());
        }
        if vault.find(id).is_some() { return Err("This entry is already in the vault.".into()); }
        let entry = crate::trash::read(&vault_id, &key, id)?;
        self.vault.as_mut().unwrap().upsert(entry);
        if let Err(error) = self.save_vault() {
            self.vault = Some(disk);
            return Err(error);
        }
        Ok(crate::trash::remove(&vault_id, id).err())
    }

    fn update_trash(&mut self, row: &TrashRow, restore: bool) -> Result<TrashUpdate, String> {
        let current = row.path == self.vault_path;
        if restore {
            let worker = self.settings_vault.as_ref().filter(|worker| worker.vault_path == row.path)
                .or_else(|| self.syncing_settings_vaults.get(&row.path));
            let (busy, conflict) = if current {
                (self.cloud_busy || self.cloud_foreground, self.pending_remote.is_some())
            } else {
                worker.map_or((false, false), |worker| {
                    (worker.cloud_busy || worker.cloud_foreground, worker.pending_remote.is_some())
                })
            };
            if busy { return Ok(TrashUpdate::WaitingForSync); }
            if conflict { return Err("Resolve the vault’s sync conflict before restoring this entry.".into()); }
            if current { return self.restore_current_trash(&row.id).map(TrashUpdate::Done); }
        }
        let (_, id) = self.vault_profiles().into_iter().find(|(path, _)| path == &row.path)
            .ok_or("The vault is unavailable.")?;
        if !restore {
            let (vault, key, _) = self.open_managed_vault(&row.path, &id)?;
            if vault.find(&row.id).is_some() { return Err("This entry is already in the vault.".into()); }
            crate::trash::read(&vault.vault_id, &key, &row.id)?;
            crate::trash::remove(&vault.vault_id, &row.id)?;
            return Ok(TrashUpdate::Done(None));
        }
        let updating_settings = self.settings_vault.as_ref().is_some_and(|worker| worker.vault_path == row.path);
        let mut worker = if updating_settings {
            self.settings_vault.take().unwrap()
        } else {
            self.make_settings_vault(&row.path, &id)?
        };
        worker.exchange(self);
        let result = self.restore_current_trash(&row.id);
        if result.is_ok() && self.all_vaults {
            if let Some(vault) = &self.vault {
                self.other_entries.insert(row.path.clone(), vault.entries.clone());
            }
        }
        worker.exchange(self);
        if updating_settings {
            self.settings_vault = Some(worker);
        } else if worker.cloud_busy {
            self.syncing_settings_vaults.insert(row.path.clone(), worker);
        }
        result.map(TrashUpdate::Done)
    }

    fn visible_trash_rows(&self) -> Vec<TrashRow> {
        let terms = self.search_terms();
        self.trash_panel.iter().flat_map(|panel| &panel.rows).filter(|row| {
            let title = row.title.to_lowercase();
            terms.iter().all(|term| title.contains(term))
        }).cloned().collect()
    }

    fn draw_trash_rows(&mut self, ui: &mut egui::Ui) {
        let rows = self.visible_trash_rows();
        let Some(panel) = self.trash_panel.as_ref() else { return; };
        if rows.is_empty() {
            if !panel.rows.is_empty() {
                ui.label("No matches");
            } else if panel.load_error.is_none() && panel.unreadable.is_empty() {
                ui.label("Trash is empty.");
            }
            return;
        }
        let mut clicked = None;
        for row in rows {
            let selected = panel.selected.contains(&row);
            let name = panel.show_vault.then(|| self.vault_name(&row.path));
            let response = ui.push_id((&row.path, &row.id), |ui| {
                let (rect, response) = item_row_frame(ui, 56.0, selected);
                let avatar = Rect::from_center_size(
                    Pos2::new(rect.left() + 25.0, rect.center().y), Vec2::splat(34.0),
                );
                theme::paint_muted_monogram(ui.painter(), avatar, &row.title, 34.0);
                let text_width = (rect.width() - 62.0).max(0.0);
                let title_font = theme::medium(12.8);
                ui.painter().text(
                    Pos2::new(rect.left() + 50.0, rect.center().y - if name.is_some() { 8.5 } else { 0.0 }),
                    Align2::LEFT_CENTER, elide(ui, &row.title, title_font.clone(), text_width),
                    title_font, theme::c_text(),
                );
                if let Some(name) = name.as_deref() {
                    let font = FontId::proportional(11.2);
                    ui.painter().text(
                        Pos2::new(rect.left() + 50.0, rect.center().y + 9.5), Align2::LEFT_CENTER,
                        elide(ui, name, font.clone(), text_width), font, theme::c_faint(),
                    );
                }
                response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &row.title));
                response
            }).inner;
            if response.clicked() { clicked = Some(row); }
        }
        if let Some(row) = clicked {
            let selection = &mut self.trash_panel.as_mut().unwrap().selected;
            if ui.input(|input| input.modifiers.command) {
                if selection.contains(&row) { selection.retain(|item| item != &row); }
                else { selection.push(row); }
            } else {
                *selection = vec![row];
            }
        }
    }

    fn draw_trash_detail(&mut self, ui: &mut egui::Ui) {
        let Some(panel) = self.trash_panel.as_mut() else { return; };
        let busy = panel.retry.is_some();
        if let [row] = panel.selected.as_slice() {
            ui.label(theme::heading(&row.title, 18.0));
            ui.add_space(8.0);
        } else if !panel.selected.is_empty() {
            ui.label(theme::heading(&format!("{} selected", panel.selected.len()), 18.0));
            ui.add_space(8.0);
        }
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let [row] = panel.selected.as_slice() {
                    if ui.button(RichText::new("Restore").color(theme::c_green())).clicked() {
                        panel.retry = Some((row.clone(), Instant::now()));
                    }
                }
                if !panel.selected.is_empty()
                    && button_with_icon(ui, "Delete permanently", Some(Icon::Trash), ButtonTone::Danger)
                {
                    panel.confirming = Some(TrashConfirmation::Delete(panel.selected.clone()));
                    panel.error = None;
                }
                let can_empty = panel.load_error.is_none() && (!panel.rows.is_empty() || !panel.unreadable.is_empty());
                if ui.add_enabled(can_empty, egui::Button::new(RichText::new("Empty Trash").color(theme::c_red()))).clicked() {
                    panel.confirming = Some(TrashConfirmation::Empty);
                    panel.error = None;
                }
            });
        });
        if busy { ui.label("Waiting for sync…"); }
        if !panel.unreadable.is_empty() {
            error_line(ui, "Some Trash items couldn’t be opened. You can remove them with Empty Trash.");
        }
        if let Some(error) = &panel.load_error { error_line(ui, error); }
        if let Some(error) = &panel.error { error_line(ui, error); }
    }

    fn empty_trash(&self, panel: &TrashPanel) -> Result<(), String> {
        let mut counts = std::collections::BTreeMap::<PathBuf, (usize, usize)>::new();
        for row in &panel.rows { counts.entry(row.path.clone()).or_default().0 += 1; }
        for (path, count) in &panel.unreadable { counts.entry(path.clone()).or_default().1 = *count; }
        let profiles = self.vault_profiles();
        for (path, (readable, unreadable)) in counts {
            let (_, id) = profiles.iter().find(|(candidate, _)| candidate == &path)
                .ok_or("The vault is unavailable.")?;
            let (vault, key, _) = self.open_managed_vault(&path, id)?;
            crate::trash::empty(&vault, &key, readable, unreadable)
                .map_err(|error| format!("{}: {error}", self.vault_name(&path)))?;
        }
        Ok(())
    }

    fn draw_trash(&mut self, ctx: &egui::Context) {
        if self.view != View::Trash {
            self.trash_panel = None;
            return;
        }
        let Some(mut panel) = self.trash_panel.take() else { return; };
        let mut confirmed = None;
        if let Some(confirmation) = panel.confirming.clone() {
            let modal = form_modal(ctx, "entry-trash-confirm").show(ctx, |ui| {
                let (title, label) = match &confirmation {
                    TrashConfirmation::Delete(_) => ("Delete permanently?", "Delete permanently"),
                    TrashConfirmation::Empty => ("Empty Trash?", "Empty Trash"),
                };
                ui.label(theme::heading(title, 18.0));
                match &confirmation {
                    TrashConfirmation::Delete(rows) if rows.len() == 1 => {
                        ui.label(format!("“{}” will be removed from Trash.", rows[0].title));
                    }
                    TrashConfirmation::Delete(rows) => {
                        ui.label(format!("{} items will be removed from Trash.", rows.len()));
                    }
                    TrashConfirmation::Empty if !panel.unreadable.is_empty() => {
                        ui.label("All items in this Trash will be permanently deleted, including items Sifra couldn’t open.");
                    }
                    TrashConfirmation::Empty => {
                        ui.label("All items in this Trash will be permanently deleted.");
                    }
                }
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() { panel.confirming = None; }
                    if button_with_icon(ui, label, Some(Icon::Trash), ButtonTone::Danger) {
                        confirmed = Some(confirmation);
                    }
                });
            });
            if modal.should_close() { panel.confirming = None; }
        }
        if let Some(confirmation) = confirmed {
            panel.confirming = None;
            match confirmation {
                TrashConfirmation::Empty => {
                    let result = self.empty_trash(&panel);
                    self.open_trash();
                    if let Err(error) = result {
                        if let Some(panel) = &mut self.trash_panel { panel.error = Some(error); }
                    }
                    return;
                }
                TrashConfirmation::Delete(rows) => {
                    for row in rows {
                        match self.update_trash(&row, false) {
                            Ok(TrashUpdate::Done(_)) => {
                                panel.rows.retain(|item| item != &row);
                                panel.selected.retain(|item| item != &row);
                            }
                            Err(error) if panel.error.is_none() => {
                                panel.error = Some(format!("{}: {error}", row.title));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some((row, since)) = panel.retry.take() {
            match self.update_trash(&row, true) {
                Ok(TrashUpdate::Done(warning)) => {
                    panel.error = warning;
                    panel.rows.retain(|item| item != &row);
                    panel.selected.retain(|item| item != &row);
                }
                Ok(TrashUpdate::WaitingForSync) if since.elapsed() < Duration::from_secs(8) => {
                    panel.error = None;
                    panel.retry = Some((row, since));
                    ctx.request_repaint_after(Duration::from_millis(150));
                }
                Ok(TrashUpdate::WaitingForSync) => {
                    panel.error = Some("The vault is still syncing. Try restoring the entry again shortly.".into());
                }
                Err(error) => panel.error = Some(error),
            }
        }
        self.trash_panel = Some(panel);
    }

    fn toggle_favorite(&mut self, id: &str) {
        let mut now_favorite = false;
        if let Some(entry) = self.vault.as_mut().and_then(|v| v.find_mut(id)) {
            entry.favorite = !entry.favorite;
            entry.updated_at = now_secs();
            now_favorite = entry.favorite;
        }
        if let Err(e) = self.save_vault() {
            self.toast(e, ToastKind::Bad);
        } else {
            self.toast(
                if now_favorite {
                    "Added to favorites."
                } else {
                    "Removed from favorites."
                },
                ToastKind::Info,
            );
        }
    }

    fn open_nerd(&mut self, id: &str) {
        if let Some(entry) = self.vault.as_ref().and_then(|v| v.find(id)) {
            let text = markdown::to_nerd(entry);
            self.nerd = Some(NerdState {
                initial_text: text.clone(),
                text,
                error: None,
                from_edit: false,
            });
            self.mode = Mode::Nerd;
        }
    }

    fn open_nerd_from_edit(&mut self) {
        if let Some(edit) = self.edit.as_ref() {
            let text = markdown::to_nerd(&edit.draft);
            self.nerd = Some(NerdState {
                initial_text: text.clone(),
                text,
                error: None,
                from_edit: true,
            });
            self.mode = Mode::Nerd;
        }
    }

    fn apply_nerd(&mut self) {
        if self.config.vault.cloud.read_only {
            self.toast("This iCloud vault is read-only.", ToastKind::Info);
            return;
        }
        let Some(nerd) = self.nerd.take() else {
            return;
        };
        let base = if nerd.from_edit {
            self.edit.as_ref().map(|e| e.draft.clone())
        } else {
            self.selected
                .as_ref()
                .and_then(|id| self.vault.as_ref().and_then(|v| v.find(id)))
                .cloned()
        };
        let Some(base) = base else {
            return;
        };
        match markdown::from_nerd(&nerd.text, &base) {
            Ok(mut parsed) => {
                parsed.prune_empty_fields();
                match self.store_entry(&parsed) {
                    Ok(()) => {
                        self.edit = None;
                        self.mode = Mode::View;
                        self.queue_website_icon(&parsed);
                        self.toast("Saved from nerd mode.", ToastKind::Good);
                    }
                    Err(error) => {
                        self.nerd = Some(nerd);
                        self.toast(error, ToastKind::Bad);
                    }
                }
            }
            Err(err) => {
                self.nerd = Some(NerdState {
                    error: Some(err),
                    ..nerd
                });
            }
        }
    }

    /// Leave Nerd mode for the normal editor, carrying the text with it. The
    /// vault is only written when the person presses Save.
    fn nerd_to_edit(&mut self) {
        let Some(nerd) = self.nerd.as_ref() else {
            return;
        };
        let base = self
            .edit
            .as_ref()
            .map(|e| e.draft.clone())
            .or_else(|| {
                self.selected
                    .as_ref()
                    .and_then(|id| self.vault.as_ref().and_then(|v| v.find(id)))
                    .cloned()
            });
        let Some(base) = base else {
            self.nerd = None;
            self.mode = Mode::View;
            return;
        };
        let parsed = if nerd.text == nerd.initial_text {
            Ok(base.clone())
        } else {
            markdown::from_nerd(&nerd.text, &base)
        };
        match parsed {
            Ok(parsed) => {
                if let Some(edit) = self.edit.as_mut() {
                    edit.draft = parsed;
                } else {
                    self.edit = Some(EditState {
                        original: base,
                        draft: parsed,
                        is_new: false,
                    });
                }
                self.nerd = None;
                self.mode = Mode::Edit;
            }
            Err(err) => {
                if let Some(nerd) = self.nerd.as_mut() {
                    nerd.error = Some(err);
                }
            }
        }
    }

    fn check_cloud(&mut self, ctx: &egui::Context) {
        if self.demo
            || self.screen != Screen::Unlocked
            || self.mode != Mode::View
            || self.delete_request.is_some()
            || self.delete_auth.is_some()
        {
            return;
        }
        if self.cloud_connected() {
            if self.pending_remote.is_none() {
                self.start_cloud_check(0);
            }
        }

        if self.all_vaults {
            let paths: Vec<_> = self.config.recent_vaults.iter()
                .filter(|profile| profile.cloud.connected())
                .map(|profile| (PathBuf::from(&profile.vault_path), profile.managed_id.clone()))
                .collect();
            for (path, id) in paths {
                if path == self.vault_path || self.syncing_settings_vaults.contains_key(&path) {
                    continue;
                }
                let settings_worker = self.settings_vault.take_if(|worker| worker.vault_path == path);
                let from_settings = settings_worker.is_some();
                let mut worker = match settings_worker.map_or_else(|| self.make_settings_vault(&path, &id), Ok) {
                    Ok(worker) => worker,
                    Err(error) => {
                        self.toast(error, ToastKind::Bad);
                        continue;
                    }
                };
                worker.exchange(self);
                if self.pending_remote.is_none() {
                    self.start_cloud_check(0);
                }
                worker.exchange(self);
                if from_settings {
                    self.settings_vault = Some(worker);
                } else if worker.cloud_busy {
                    self.syncing_settings_vaults.insert(path, worker);
                } else if let Some(error) = worker.settings.cloud_error {
                    self.toast(error, ToastKind::Bad);
                }
            }
        }
        ctx.request_repaint_after(Duration::from_millis(150));
    }

    fn change_master_password(&mut self) {
        if self.demo {
            self.settings.master_error =
                Some("Master password changes are off in the picture demo.".into());
            return;
        }
        if self.settings.master_new.chars().count() < 8 {
            self.settings.master_error =
                Some("Use at least 8 characters for the new master password.".into());
            return;
        }
        if self.settings.master_new != self.settings.master_confirm {
            self.settings.master_error = Some("The new passwords do not match.".into());
            return;
        }
        if self.key.is_none() {
            self.settings.master_error = Some("Unlock the vault first.".into());
            return;
        }
        let defining = self.uses_keychain();
        let replacement = zeroize::Zeroizing::new(self.settings.master_new.clone());
        let result = if defining {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            {
                (|| {
                    let id = crypto::device_archive_id()?.ok_or("The device key archive is unavailable.")?;
                    let key = secrets::load_keychain_archive(&id)?;
                    self.install_master_password(&key, &replacement, &id)
                })()
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            { Err("Keychain unlock is unavailable on this device.".into()) }
        } else {
            crypto::change_password(&self.settings.master_old, &replacement)
        };
        match result {
            Ok(key) => {
                self.local_archive_key = Some(key);
                #[cfg(target_os = "macos")]
                let refresh = self.refresh_biometric_key();
                self.save_config_quiet();
                self.settings.clear_master_password_form();
                let message = if defining { "Local master password defined." } else { "Local master password changed." };
                self.settings.master_ok = Some(message.into());
                self.toast(message, ToastKind::Good);
                #[cfg(target_os = "macos")]
                if let Err(error) = refresh { self.settings.master_error = Some(error); }
            }
            Err(error) => self.settings.master_error = Some(error),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn install_master_password(&mut self, current: &[u8; 32], password: &str, id: &str) -> Result<crate::vault_file::VaultKey, String> {
        let replacement = crypto::replace_device_key_with_password(current, password)?;
        #[cfg(target_os = "macos")]
        { self.config.biometric_key_enabled = self.config.keychain_biometrics.unwrap_or(true); }
        let _ = secrets::delete_keychain_archive(id);
        Ok(replacement)
    }

    #[cfg(target_os = "macos")]
    fn refresh_biometric_key(&mut self) -> Result<(), String> {
        if !self.config.biometric_key_enabled { return Ok(()); }
        let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        let result = secrets::store_device_unlock_key(key);
        self.config.biometric_key_needs_refresh = result.is_err();
        self.save_config_quiet();
        result.map_err(|error| format!("{error} Unlock with the master password to retry."))
    }

    #[cfg(target_os = "macos")]
    fn biometric_enabled(&self) -> bool {
        if self.uses_keychain() { self.config.keychain_biometrics.unwrap_or(true) }
        else { self.config.biometric_key_enabled }
    }

    #[cfg(target_os = "macos")]
    fn set_biometric_enabled(&mut self, enabled: bool) -> Result<(), String> {
        if self.uses_keychain() {
            let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
            self.local_archive_key = Some(secrets::use_keychain_archive(Some(key), enabled)?);
            self.config.keychain_biometrics = Some(enabled);
        } else if enabled {
            let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
            secrets::store_device_unlock_key(key)?;
            self.config.biometric_key_enabled = true;
            self.config.biometric_key_needs_refresh = false;
        } else {
            secrets::delete_device_unlock_key()?;
            self.config.biometric_key_enabled = false;
            self.config.biometric_key_needs_refresh = false;
        }
        self.save_config_quiet();
        Ok(())
    }

    // ------------------------------------------------------------------
    // Frame
    // ------------------------------------------------------------------

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Unlocked {
            return;
        }
        let cmd = ctx.input(|i| i.modifiers.command);
        if self.settings.open {
            if cmd && ctx.input(|i| i.key_pressed(egui::Key::L)) {
                self.lock();
            } else if ctx.input(|i| i.key_pressed(egui::Key::Escape))
                && self.delete_auth.is_none()
                && !egui::Popup::is_any_open(ctx)
                && ctx.memory(|memory| memory.top_modal_layer().is_none())
            {
                self.settings.open = false;
            }
            return;
        }
        if self.totp_editor.is_some() {
            if cmd && ctx.input(|i| i.key_pressed(egui::Key::L)) {
                self.lock();
            }
            return;
        }
        if !self.mobile
            && self.confirm.is_none()
            && self.pairing_panel.is_none()
            && ctx.input(|input| input.events.iter().any(|event| matches!(
                event,
                egui::Event::Key { key: egui::Key::R, pressed: true, repeat: false, modifiers, .. }
                    if modifiers.matches_exact(egui::Modifiers::COMMAND)
            )))
        {
            self.check_cloud(ctx);
        }
        if cmd && ctx.input(|i| i.key_pressed(egui::Key::F)) {
            self.focus_search = true;
        }
        if cmd && ctx.input(|i| i.key_pressed(egui::Key::N)) {
            if self.mode == Mode::View && self.view != View::Trash && !self.settings.open {
                self.new_entry();
            }
        }
        if cmd && ctx.input(|i| i.key_pressed(egui::Key::L)) {
            self.lock();
        }
        if cmd && ctx.input(|i| i.key_pressed(egui::Key::S)) {
            match self.mode {
                Mode::Edit => self.save_edit(),
                Mode::Nerd => self.apply_nerd(),
                Mode::View => {
                    if let Err(e) = self.save_vault() {
                        self.toast(e, ToastKind::Bad);
                    }
                }
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape))
            && !egui::Popup::is_any_open(ctx)
            && ctx.memory(|memory| memory.top_modal_layer().is_none())
        {
            self.drag = None;
            if self.mode != Mode::View {
                self.request_editor_close(EditorClose::Entry);
            }
        }
    }

    fn handle_editor_tab(&self, ctx: &egui::Context) {
        if self.settings.open { return; }
        let Some(edit) = self.edit.as_ref().filter(|_| self.mode == Mode::Edit) else {
            return;
        };
        if self.settings.open || self.generator.open || self.totp_editor.is_some() || self.confirm.is_some()
            || self.pending_remote.is_some() || egui::Popup::is_any_open(ctx)
        {
            return;
        }
        focus_editor_input(ctx, &edit.draft);
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context, _frame: &eframe::Frame) {
        let Some(mut shot) = self.shot.take() else {
            return;
        };
        shot.frame += 1;

        let image = ctx.input(|i| {
            i.events.iter().find_map(|event| {
                if let egui::Event::Screenshot { image, .. } = event {
                    Some(image.clone())
                } else {
                    None
                }
            })
        });

        let mut done = false;
        if let Some(image) = image {
            #[cfg(target_os = "macos")]
            let result = if self.mobile {
                save_png(&shot.path, &image)
            } else {
                capture_macos_window(_frame, &shot.path)
            };
            #[cfg(not(target_os = "macos"))]
            let result = save_png(&shot.path, &image);
            match result {
                Ok(()) => {
                    println!("Screenshot saved to {}", shot.path.display());
                    done = true;
                }
                Err(e) => {
                    eprintln!("Could not save the screenshot: {e}");
                    done = true;
                }
            }
        }

        if !shot.requested && shot.frame >= 120 {
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(egui::UserData::default()));
            shot.requested = true;
        }

        if shot.frame > 500 {
            eprintln!("Screenshot timed out without a picture.");
            done = true;
        }

        self.shot = Some(shot);
        ctx.request_repaint_after(Duration::from_millis(16));
        if done {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    #[cfg(target_os = "macos")]
    fn poll_password_panel(&mut self, ctx: &egui::Context) {
        if !self.generator.native {
            return;
        }
        let mut output = zeroize::Zeroizing::new([0u8; 128]);
        let mut active = false;
        let result = unsafe { sifra_password_panel_poll(output.as_mut_ptr(), output.len(), &mut active) };
        if active {
            self.last_activity = TimeoutStart::now();
        }
        match result {
            0 => ctx.request_repaint_after(Duration::from_millis(100)),
            2 => {
                if let Some(password) = std::ffi::CStr::from_bytes_until_nul(output.as_ref())
                    .ok()
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| !value.is_empty())
                {
                    self.generator.preview = password.to_owned();
                    self.apply_action(Action::UseGenerated, ctx);
                } else {
                    self.generator.close();
                }
            }
            _ => self.generator.close(),
        }
    }

    fn auto_lock_check(&mut self, ctx: &egui::Context) {
        if self.demo || self.screen != Screen::Unlocked || self.config.auto_lock_minutes == 0 {
            return;
        }
        let delay = Duration::from_secs(u64::from(self.config.auto_lock_minutes) * 60);
        if self.last_activity.elapsed() >= delay {
            self.lock();
            self.toast("Vault locked after inactivity.", ToastKind::Info);
            return;
        }
        let active = ctx.input(|i| {
            i.events.iter().any(|event| {
                !matches!(
                    event,
                    egui::Event::WindowFocused(_)
                        | egui::Event::PointerGone
                        | egui::Event::Screenshot { .. }
                )
            })
        });
        if active {
            self.last_activity = TimeoutStart::now();
        }
        ctx.request_repaint_after(delay.saturating_sub(self.last_activity.elapsed()));
    }

    fn clear_clipboard(&mut self, ctx: &egui::Context) {
        let Some((started, delay, copied_hash)) = &self.clipboard_clear else {
            return;
        };
        let remaining = delay.saturating_sub(started.elapsed());
        if !remaining.is_zero() {
            ctx.request_repaint_after(remaining);
            return;
        }
        let copied_hash = *copied_hash;
        self.clipboard_clear = None;
        if self.clipboard.get().is_some_and(|value| {
            let current_hash: [u8; 32] = Sha256::digest(value.as_bytes()).into();
            current_hash == copied_hash
        }) {
            self.clipboard.set_text(String::new());
        }
    }

    fn apply_action(&mut self, action: Action, ctx: &egui::Context) {
        match action {
            Action::ChooseVault(path) => {
                if let Err(error) = self.choose_vault(path) { self.toast(error, ToastKind::Bad); }
            }
            Action::SelectFrom(path, id, fields) => {
                if self.mode != Mode::View {
                    self.toast("Save or cancel this edit first.", ToastKind::Info);
                    return;
                }
                let audit_origin = (self.view == View::PasswordAudit && !self.all_vaults
                    && self.audit_scope.is_none() && !fields.is_empty() && path != self.vault_path)
                    .then(|| (self.vault_path.clone(), self.config.vault.managed_id.clone()));
                if let Err(error) = self.open_browsing_vault(path) {
                    self.mobile_state.detail_open = false;
                    self.toast(error, ToastKind::Bad);
                    return;
                }
                if let Some((origin, managed_id)) = audit_origin {
                    self.audit_scope = Some(origin);
                    self.config.vault_browser_selection = VaultBrowserSelection::Managed(managed_id);
                }
                let Some(entry) = self.vault.as_ref().and_then(|vault| vault.find(&id)) else {
                    self.toast("This item is no longer available.", ToastKind::Info);
                    return;
                };
                if self.config.website_icons && !self.demo {
                    self.website_icons.open(ctx, entry);
                }
                self.audited_detail = self.vault.as_ref().filter(|_| !fields.is_empty()).map(|vault| {
                    crate::password_audit::Location { vault: vault.vault_id.clone(), entry: id.clone(), fields }
                });
                self.selected = Some(id.clone());
                self.mode = Mode::View;
                self.edit = None;
                self.nerd = None;
                self.config.vault.last_entry = id.clone();
                self.save_config_quiet();
                if self.mobile { self.mobile_state.detail_open = true; }
            }
            Action::NewEntry => {
                if self.mode != Mode::View {
                    self.toast("Save or cancel this edit first.", ToastKind::Info);
                } else {
                    self.new_entry();
                }
            }
            Action::StartEdit(id) => {
                if self.mode == Mode::View {
                    self.start_edit(&id);
                }
            }
            Action::AddSectionTo(id) => self.start_edit_with_section(&id),
            Action::SaveEdit => self.save_edit(),
            Action::CancelEdit => self.request_editor_close(EditorClose::Entry),
            Action::FilterTag(tag) => {
                self.view = View::Tag(tag);
                self.search.clear();
                self.mobile_state.detail_open = false;
            }
            Action::RequestDuplicate(id) => {
                self.confirm = Some(ConfirmDialog {
                    title: "Duplicate entry?".into(),
                    body: "Choose whether to include the field values.".into(),
                    action: ConfirmAction::DuplicateEntry,
                    target: id,
                });
            }
            Action::RequestMove(id) => {
                if self.can_move_entry() {
                    self.confirm = Some(ConfirmDialog {
                        title: "Move to vault".into(),
                        body: String::new(),
                        action: ConfirmAction::MoveEntry { source: self.vault_path.clone(), destination: None },
                        target: id,
                    });
                }
            }
            Action::RequestDelete(id) => {
                let title = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.find(&id))
                    .map(|e| e.title.clone())
                    .unwrap_or_else(|| "this item".into());
                self.confirm = Some(ConfirmDialog {
                    title: format!("Move “{title}” to Trash?"),
                    body: "You can restore this entry from Trash on this device.".into(),
                    action: ConfirmAction::DeleteEntry,
                    target: id,
                });
            }
            Action::DeleteEntry(id) => self.delete_entry(&id),
            Action::OpenTrash => self.open_trash(),
            Action::ToggleFavorite(id) => self.toggle_favorite(&id),
            Action::Copy(text, label) => {
                if text.is_empty() {
                    self.toast("There is nothing to copy yet.", ToastKind::Info);
                } else {
                    let seconds = self.config.clipboard_clear_seconds;
                    self.clipboard_clear = (seconds != 0).then(|| {
                        let delay = Duration::from_secs(u64::from(seconds));
                        ctx.request_repaint_after(delay);
                        (
                            TimeoutStart::now(),
                            delay,
                            Sha256::digest(text.as_bytes()).into(),
                        )
                    });
                    self.clipboard.set_text(text);
                    self.toast(format!("{label} copied"), ToastKind::Good);
                }
            }
            Action::ToggleReveal(key) => {
                if !self.revealed.remove(&key) {
                    self.revealed.insert(key);
                }
            }
            Action::OpenUrl(url) => {
                let url = url.trim();
                if url.is_empty() {
                    self.toast("This entry has no website yet.", ToastKind::Info);
                } else {
                    let full = if url.starts_with("http://") || url.starts_with("https://") {
                        url.to_string()
                    } else {
                        format!("https://{url}")
                    };
                    ctx.open_url(egui::OpenUrl::new_tab(full));
                }
            }
            Action::OpenNerd(id) => self.open_nerd(&id),
            Action::ApplyNerd => self.apply_nerd(),
            Action::NerdToEdit => self.nerd_to_edit(),
            Action::Lock => self.lock(),
            Action::OpenSettings => {
                self.settings.open = true;
                if let Some(path) = self.settings_selection.clone() {
                    self.settings_target = Some(path);
                } else {
                    self.settings_selection = Some(self.vault_path.clone());
                }
                self.settings.master_error = None;
                self.settings.master_ok = None;
                self.settings.cloud_error = None;
                self.settings.cloud_ok = None;
                self.settings.cloud_warning = cloud::needs_manual_warning(&self.config.vault.cloud);
                self.sync_cloud_form();
                self.save_config_quiet();
            }
            Action::CheckSync => self.check_cloud(ctx),
            Action::BeginDrag(group, id, from) => {
                self.drag = Some(DragState { group, id, from });
            }
            Action::ReorderSection(from, to) => {
                if let Some(edit) = self.edit.as_mut() {
                    if from > 0 && to > 0 {
                        reorder_item(&mut edit.draft.sections, from, to);
                    }
                }
            }
            Action::MoveField(field_id, section_id, insertion) => {
                if let Some(edit) = self.edit.as_mut() {
                    edit.draft.move_field(&field_id, &section_id, insertion);
                }
            }
            Action::EndDrag => self.drag = None,
            Action::AddField(section) => {
                if let Some(edit) = self.edit.as_mut() {
                    edit.add_field(&section);
                }
            }
            Action::RemoveField(section, field) => {
                if let Some(edit) = self.edit.as_mut() {
                    if let Some(sec) = edit.draft.sections.iter_mut().find(|s| s.id == section) {
                        sec.fields.retain(|f| f.id != field);
                    }
                }
            }
            Action::RemoveSection(section) => {
                if let Some(edit) = self.edit.as_mut() {
                    if edit.draft.sections.first().is_some_and(|first| first.id != section) {
                        edit.draft.sections.retain(|s| s.id != section);
                    }
                }
            }
            Action::AddSection => {
                if let Some(edit) = self.edit.as_mut() {
                    edit.draft.sections.push(Section::new("New section"));
                }
            }
            Action::ConfigureTotp(field_id) => {
                if let Some(field) = self.edit.as_ref().and_then(|edit|
                    edit.draft.all_fields().find(|field| field.id == field_id)
                ) {
                    self.totp_editor = Some(TotpEditor {
                        field_id,
                        config: TotpConfig::decode(&field.value).unwrap_or_default(),
                        show_secret: false,
                        focus_key: true,
                    });
                }
            }
            Action::OpenGenerator(field_id) => {
                self.generator.field_id = field_id;
                self.generator.open = true;
                if !self.generator.uses_native_panel() {
                    self.generator.regenerate(false);
                }
                ctx.request_repaint();
            }
            Action::UseGenerated => {
                if let Some(edit) = self.edit.as_mut() {
                    if let Some(field) = edit.draft.sections.iter_mut()
                        .flat_map(|section| &mut section.fields)
                        .find(|field| field.id == self.generator.field_id)
                    {
                        field.value.clone_from(&self.generator.preview);
                    }
                }
                self.generator.close();
                self.toast("New password generated.", ToastKind::Good);
            }
            Action::CloudUseRemote => self.use_cloud_copy(),
            Action::CloudKeepMine => self.keep_local_copy(),
            Action::DismissToast => self.toast = None,
        }
    }

    // ------------------------------------------------------------------
    // Lookups
    // ------------------------------------------------------------------

    fn update_password_audit(&mut self, ctx: &egui::Context, rescan: bool) {
        if self.demo || self.screen != Screen::Unlocked { return; }
        ctx.request_repaint_after(Duration::from_secs(1));
        if self.audit_updated.is_some_and(|last| last.elapsed() < Duration::from_secs(1)) { return; }
        self.audit_updated = Some(Instant::now());
        let Some(key) = self.local_archive_key.as_deref() else { return };
        let Some(vault) = self.vault.as_ref() else { return };
        for profile in &self.config.recent_vaults {
            let path = Path::new(&profile.vault_path);
            if path != self.vault_path && path.is_file() && !self.other_entries.contains_key(path) {
                if let Ok((opened, _, _)) = self.open_managed_vault(path, &profile.managed_id) {
                    self.other_entries.insert(path.to_owned(), opened.entries);
                }
            }
        }
        let mut sources = vec![crate::password_audit::Source {
            id: &vault.vault_id, enabled: self.config.vault.check_compromised_passwords, rescan, entries: &vault.entries,
        }];
        for profile in &self.config.recent_vaults {
            if profile.vault_id == vault.vault_id { continue; }
            let entries = self.other_entries.get(Path::new(&profile.vault_path)).map(Vec::as_slice);
            if let Some(entries) = entries.or_else(|| (!profile.check_compromised_passwords).then_some(&[])) {
                sources.push(crate::password_audit::Source {
                    id: &profile.vault_id, enabled: profile.check_compromised_passwords, rescan: false, entries,
                });
            }
        }
        let cache = storage::config_dir().join("password-audit");
        let report = self.password_audit.update(&sources, &cache, key, now_secs());
        self.audit_error = report.is_err();
        self.audit_report = report.unwrap_or_else(|_| {
            for source in &mut sources { source.enabled = false; }
            crate::password_audit::Audit::default()
                .update(&sources, &cache.with_extension("offline"), key, now_secs())
                .unwrap_or_default()
        });
    }

    fn draw_password_audit(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        use crate::password_audit::Location;
        let profiles: Vec<_> = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults).cloned().collect();
        let scope = (!self.all_vaults).then(|| self.audit_scope.as_ref().unwrap_or(&self.vault_path).clone());
        let in_scope = |path: &Path| scope.as_deref().is_none_or(|selected| selected == path);
        let scoped = profiles.iter().filter(|profile| in_scope(Path::new(&profile.vault_path)));
        let show = |id: &str| scoped.clone().any(|profile| profile.vault_id == id);
        let disabled: Vec<_> = scoped.clone().filter(|profile| !profile.check_compromised_passwords).collect();
        let mut messages = Vec::new();
        if disabled.len() == scoped.clone().count() {
            messages.push("Compromised password check not enabled".to_owned());
        } else {
            messages.extend(disabled.iter().map(|profile| {
                format!("Compromised password check not enabled for {} vault", configured_vault_name(profile))
            }));
            if self.audit_report.pending.iter().any(|id| show(id)) {
                messages.push("Checking for compromised passwords…".into());
            }
            if self.audit_error || self.audit_report.failed.iter().any(|id| show(id)) {
                messages.push("Some passwords could not be checked. Sifra will retry.".into());
            }
        }
        let report = self.audit_report.clone();
        let terms = self.search_terms();
        let visible = |app: &Self, findings: &[Location]| {
            let mut rows: Vec<_> = findings.iter().filter_map(|item| {
                let profile = profiles.iter().find(|profile| profile.vault_id == item.vault)?;
                let path = PathBuf::from(&profile.vault_path);
                let entries = if path == app.vault_path {
                    &app.vault.as_ref()?.entries
                } else {
                    if !path.is_file() { return None; }
                    app.other_entries.get(&path)?
                };
                let entry = entries.iter().find(|entry| entry.id == item.entry)?;
                let vault_name = (!in_scope(&path)).then(|| configured_vault_name(profile));
                Some((path, entry.clone(), item.fields.clone(), vault_name))
            }).collect();
            if app.sort_az {
                rows.sort_by_cached_key(|(_, entry, _, _)| entry.title.to_lowercase());
            } else {
                rows.sort_by_key(|(_, entry, _, _)| std::cmp::Reverse(entry.updated_at));
            }
            rows
        };
        let empty = |ui: &mut egui::Ui, text: &str| {
            ui.label(RichText::new(if terms.is_empty() { text } else { "No matches" }).color(theme::c_dim()));
        };
        let matching = |(_, entry, _, _): &(PathBuf, Entry, Vec<String>, Option<String>)| self.matches_search(entry, &terms);
        let compromised: Vec<_> = visible(self, &report.compromised).into_iter().filter(|row| in_scope(&row.0) && matching(row)).collect();
        let weak: Vec<_> = visible(self, &report.weak).into_iter().filter(|row| in_scope(&row.0) && matching(row)).collect();
        let reused: Vec<_> = report.reused_groups.iter().map(|group| visible(self, group))
            .filter(|group| group.iter().any(|row| in_scope(&row.0)) && group.iter().any(matching)).collect();
        let mut draw_rows = |ui: &mut egui::Ui, rows: Vec<(PathBuf, Entry, Vec<String>, Option<String>)>| {
            for (path, entry, fields, vault_name) in rows {
                let selected = path == self.vault_path && self.selected.as_deref() == Some(entry.id.as_str());
                let texture = self.website_icon(ui.ctx(), &entry);
                let resp = ui.push_id(&path, |ui| entry_row(ui, &entry, selected, texture.as_ref(), vault_name.as_deref())).inner;
                if resp.clicked() { actions.push(Action::SelectFrom(path, entry.id, fields)); }
            }
        };
        let heading = |ui: &mut egui::Ui, icon, title, detail| {
            egui::Frame::new().fill(theme::c_input()).inner_margin(Margin::symmetric(10, 9))
                .corner_radius(8).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        icons::paint(ui.painter(), rect, icon, theme::c_dim(), 1.4);
                        ui.label(theme::heading(title, 14.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let info = theme::icon_button(ui, Icon::Info, &format!("About {title}"), 24.0, theme::c_accent());
                            egui::Popup::menu(&info).show(|ui| {
                                ui.set_max_width(275.0);
                                ui.label(theme::heading(title, 14.0));
                                ui.add(egui::Label::new(detail).wrap());
                            });
                        });
                    });
                });
        };
        egui::ScrollArea::vertical().id_salt("password-audit").auto_shrink([false, false]).show(ui, |ui| {
            for (title, icon, rows, none, info, detail) in [
                ("Compromised passwords", Icon::Shield, compromised, "No compromised passwords found", messages.as_slice(),
                 "Passwords found in known data breaches. Sifra shares only a small part of each password’s hash and checks for a match on your device. You can enable this check in the vault’s security settings."),
                ("Weak passwords", Icon::Lock, weak, "No weak passwords found", &[],
                 "Passwords with a low strength score based on their length and the variety of characters they use."),
            ] {
                heading(ui, icon, title, detail);
                for line in info { ui.label(RichText::new(line).size(12.0).color(theme::c_dim())); }
                if rows.is_empty() && info.is_empty() { empty(ui, none); }
                ui.push_id(title, |ui| draw_rows(ui, rows));
                ui.add_space(12.0);
            }
            heading(ui, Icon::Copy, "Reused passwords",
                "Passwords saved in more than one field. Reusing a password across accounts is risky because one leak can put several accounts at risk.");
            if reused.is_empty() { empty(ui, "No reused passwords found"); }
            for (index, group) in reused.into_iter().enumerate() {
                ui.push_id(index, |ui| Self::settings_group(ui, |ui| draw_rows(ui, group)));
            }
        });
    }

    fn matches(&self, entry: &Entry) -> bool {
        match &self.view {
            View::All => true,
            View::Favorites => entry.favorite,
            View::OneTimeCodes | View::PasswordAudit | View::Trash => false,
            View::Tag(tag) => entry.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)),
        }
    }

    fn scoped_entries(&self) -> impl Iterator<Item = (&Path, &Entry)> {
        let active = self.vault.iter().flat_map(|vault| vault.entries.iter())
            .map(|entry| (self.vault_path.as_path(), entry));
        let others = self.other_entries.iter()
            .filter(|(path, _)| {
                self.all_vaults && **path != self.vault_path && !matches!(path.try_exists(), Ok(false))
            })
            .flat_map(|(path, entries)| entries.iter().map(move |entry| (path.as_path(), entry)));
        active.chain(others)
    }

    fn visible_entries(&self) -> Vec<(PathBuf, Entry)> {
        let terms = self.search_terms();
        let mut list: Vec<_> = self.scoped_entries()
            .filter(|(_, entry)| self.matches(entry))
            .filter(|(_, entry)| self.matches_search(entry, &terms))
            .map(|(path, entry)| (path.to_owned(), entry.clone()))
            .collect();
        if self.sort_az {
            list.sort_by_cached_key(|(_, entry)| entry.title.to_lowercase());
        } else {
            list.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.updated_at));
        }
        list
    }

    fn search_terms(&self) -> Vec<String> {
        self.search.split_whitespace().map(str::to_lowercase).collect()
    }

    fn matches_search(&self, entry: &Entry, terms: &[String]) -> bool {
        if terms.is_empty() { return true; }
        let search = if self.search_all_fields { entry.haystack() } else { entry.title.to_lowercase() };
        terms.iter().all(|term| search.contains(term))
    }

    fn search_placeholder(&self) -> &'static str {
        if self.search_all_fields { "Search all fields" } else { "Search by name" }
    }

    fn search_scope_button(&mut self, ui: &mut egui::Ui, size: f32) {
        let label = "Search all fields";
        let response = if self.search_all_fields {
            theme::filled_icon_button(ui, Icon::Paragraph, "Search by name", size, theme::c_accent_soft(), theme::c_accent())
        } else {
            theme::icon_button(ui, Icon::Text, label, size, theme::c_dim())
        };
        if response.clicked() {
            self.search_all_fields = !self.search_all_fields;
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), self.search_all_fields, label)
        });
    }

    fn scoped_tags(&self) -> Vec<(String, usize)> {
        let mut tags = std::collections::BTreeMap::<String, (String, usize)>::new();
        for (_, entry) in self.scoped_entries() {
            for tag in &entry.tags {
                tags.entry(tag.to_lowercase()).or_insert_with(|| (tag.clone(), 0)).1 += 1;
            }
        }
        tags.into_values().collect()
    }

    fn view_title(&self) -> String {
        match &self.view {
            View::All => "All items".into(),
            View::Favorites => "Favorites".into(),
            View::OneTimeCodes => "One-time codes".into(),
            View::PasswordAudit => "Password Audit".into(),
            View::Trash => "Trash".into(),
            View::Tag(t) => format!("Tag · {t}"),
        }
    }

    fn selected_entry(&self) -> Option<&Entry> {
        self.selected
            .as_deref()
            .and_then(|id| self.vault.as_ref().and_then(|v| v.find(id)))
    }

    // ------------------------------------------------------------------
    // UI
    // ------------------------------------------------------------------

    fn draw(&mut self, ctx: &egui::Context, _frame: &eframe::Frame) {
        let mut actions = Vec::new();
        let desktop_settings = !self.mobile && self.screen == Screen::Unlocked && self.settings.open;
        let locked_settings = self.screen != Screen::Unlocked && self.locked_settings.open;
        if locked_settings {
            self.draw_locked_vault_settings(ctx);
        } else if !desktop_settings {
            if self.mobile {
                self.draw_mobile(ctx, &mut actions);
            } else if self.screen == Screen::Unlocked {
                self.draw_main(ctx, &mut actions);
            } else {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(theme::c_bg()))
                    .show(ctx, |ui| {
                        match self.screen {
                            Screen::Onboarding => {
                                paint_glow(ui, ui.max_rect().center() - Vec2::new(0.0, 105.0));
                                theme::paint_crt(ui.painter(), ui.max_rect());
                                self.draw_onboarding(ui, &mut actions);
                            }
                            Screen::Locked => self.draw_lock(ui, &mut actions),
                            Screen::Unlocked => {}
                        }
                    });
            }
        }

        for action in actions {
            #[cfg(target_os = "macos")]
            if matches!(action, Action::OpenGenerator(_)) && !self.mobile && !self.demo {
                self.generator.open_native(_frame, self.config.typography);
            }
            self.apply_action(action, ctx);
        }

        if self.screen == Screen::Unlocked {
            self.update_vault_settings(ctx, self.mobile || desktop_settings);
            self.process_vault_deletion(ctx);
            if !self.mobile && self.settings.open != desktop_settings { ctx.request_repaint(); }
        } else if !locked_settings {
            self.draw_locked_settings_button(ctx);
        }
        if self.screen == Screen::Unlocked && !self.settings.open {
            self.settings.clear_vault_forms();
        }
        if self.pending_remote.is_some() && !(self.settings.open && self.settings_vault.is_some()) {
            self.draw_cloud_choice(ctx);
        }
        if self.generator.open && !self.generator.uses_native_panel() {
            self.draw_generator(ctx);
        }
        if self.totp_editor.is_some() {
            self.draw_totp_editor(ctx);
        }
        if self.confirm.is_some() {
            self.draw_confirm(ctx);
        }
        self.draw_trash(ctx);
        if self.pairing_panel.as_ref().is_some_and(|panel| {
            !panel.recover_remote || panel.receiving_path.as_ref() == Some(&self.vault_path)
        }) {
            self.draw_pairing(ctx);
        }

        if !self.mobile {
            theme::crt_transition(
                &ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, Id::new("screen-crt"))),
                Id::new("screen-crt-state"), ctx.content_rect(),
                (self.screen, self.settings.open || self.locked_settings.open, self.view.clone(), self.mode),
                self.config.crt_glitch,
                |previous, next| previous.0 == Screen::Locked && next.0 == Screen::Unlocked,
            );
        }
        self.draw_toast(ctx);
    }

    fn draw_onboarding(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let compact = ui.available_height() < 740.0;
        egui::ScrollArea::vertical().id_salt("vault-onboarding").show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let choosing = self.onboarding.create_mode || self.onboarding.existing_mode;
                let top = if choosing { 32.0 } else { (ui.available_height() * 0.16).max(38.0) };
                ui.add_space(top);
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(if choosing { 62.0 } else { 136.0 }), Sense::hover());
                if choosing {
                    theme::logo(ui.painter(), rect, 24.0);
                } else {
                    theme::paint_idle_logo(ui.painter(), Id::new("welcome-logo"), rect, 24.0, 0.0, self.config.crt_glitch);
                }
                ui.add_space(16.0);
                if choosing {
                    let preferred = if self.settings.cloud_import_form.as_ref().is_some_and(CloudImportForm::choosing_dropbox_folder) {
                        690.0
                    } else if self.onboarding.existing_mode { 600.0 } else { 460.0 };
                    let width = (ui.available_width() - 48.0).clamp(240.0, preferred);
                    ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        self.onboarding_card(ui, actions, compact);
                    });
                    return;
                }
                let width = ui.available_width().min(244.0);
                ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::Center), |ui| {
                    ui.set_width(width);
                    ui.spacing_mut().item_spacing.y = 10.0;
                    if large_onboarding_button(ui, "Create a vault", Icon::Plus) {
                        self.onboarding.recovery = NewVaultRecovery::default();
                        if let Err(error) = self.reset_local_protection_if_empty() {
                            self.onboarding.error = Some(error);
                            return;
                        }
                        self.onboarding.create_mode = true;
                        self.onboarding.require_master_password = false;
                        self.onboarding.error = None;
                        self.onboarding.vault_name = self.available_vault_name();
                    }
                    if large_onboarding_button(ui, "Open a vault", Icon::Folder) {
                        if let Err(error) = self.reset_local_protection_if_empty() {
                            self.onboarding.error = Some(error);
                            return;
                        }
                        self.onboarding.existing_mode = true;
                        self.onboarding.define_recovery_password = false;
                        self.onboarding.error = None;
                        self.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Local));
                    }
                    if self.can_restore_backup() && large_onboarding_button(ui, "Restore backup", Icon::Folder) {
                        self.backup_form = Some(BackupForm { restore: true, ..Default::default() });
                    }
                    self.draw_pending_backup_cloud(ui);
                });
                if let Some(error) = &self.onboarding.error { error_line(ui, error); }
            });
        });
    }

    fn available_vault_name(&self) -> String {
        let path = storage::default_vault_path();
        for index in 1.. {
            let name = if index == 1 { "sifra".into() } else { format!("sifra-{index}") };
            if !path.with_file_name(format!("{name}.vault")).exists() { return name; }
        }
        unreachable!("vault name indices exhausted")
    }

    fn creation_can_define_password(&self) -> bool {
        self.uses_keychain() || !crypto::archive_exists().unwrap_or(true)
    }

    fn creation_requires_password(&self) -> bool {
        (!self.uses_keychain() && !secrets::supports_device_archive())
            || !self.creation_can_define_password() || self.onboarding.require_master_password
    }

    fn onboarding_card(
        &mut self,
        ui: &mut egui::Ui,
        actions: &mut Vec<Action>,
        compact: bool,
    ) {
        ui.add_space(10.0);
        let margin = if compact { 18 } else { 24 };
        let width = ui.available_width() - 2.0 * f32::from(margin);
        egui::Frame::new()
            .fill(theme::c_card())
            .stroke(Stroke::new(1.0_f32, theme::c_border()))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(margin))
            .show(ui, |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 9.0;
                if self.onboarding.existing_mode {
                    self.draw_cloud_open_form(ui, true);
                    return;
                }

                if form_header(ui, "Create your vault", "Cancel", true) {
                    self.onboarding.create_mode = false;
                    self.onboarding.recovery = NewVaultRecovery::default();
                    self.onboarding.password.zeroize();
                    self.onboarding.confirm.zeroize();
                    self.onboarding.error = None;
                    return;
                }
                ui.label(RichText::new("Your private password vault.").color(theme::c_dim()));
                ui.add_space(4.0);
                field_label(ui, "VAULT NAME");
                text_input(ui, "vault-name", &mut self.onboarding.vault_name, "Name your vault", false);
                ui.add_space(10.0);
                let mut require = self.creation_requires_password();
                let can_define = self.creation_can_define_password();
                let can_choose = can_define && secrets::supports_device_archive();
                if ui.add_enabled_ui(can_choose, |ui| password_switch(ui, &mut require, "Require master password")).inner {
                    self.onboarding.require_master_password = require;
                    self.onboarding.password.zeroize();
                    self.onboarding.confirm.zeroize();
                    self.onboarding.error = None;
                }
                ui.add_enabled_ui(require, |ui| {
                    ui.add_space(8.0);
                    field_label(ui, "MASTER PASSWORD");
                    revealable_password_box(ui, "new-master", &mut self.onboarding.password, "At least 8 characters");
                    if can_define || !require {
                        ui.add_space(8.0);
                        field_label(ui, "TYPE IT AGAIN");
                        revealable_password_box(ui, "confirm-master", &mut self.onboarding.confirm, "Same password");
                    }
                });
                if let Err(error) = self.onboarding.recovery.show(ui, &self.onboarding.vault_name, actions) {
                    self.onboarding.error = Some(error);
                }
                if let Some(error) = &self.onboarding.error { error_line(ui, error); }
                let pending = self.onboarding.recovery.words.is_empty();
                let enabled = pending || self.onboarding.recovery.saved;
                if form_actions(ui, |ui| ui.add_enabled_ui(enabled, |ui|
                    button_with_icon(ui, if pending { "Continue" } else { "Create vault" }, Some(Icon::Lock), ButtonTone::Primary)
                ).inner) {
                    match import_vault_name(&self.onboarding.vault_name) {
                        Ok(_) if pending => match crate::vault_file::RecoverySecret::generate() {
                            Ok(secret) => self.onboarding.recovery.words = secret.words(),
                            Err(error) => self.onboarding.error = Some(error),
                        },
                        Ok(name) => {
                            let path = storage::default_vault_path().with_file_name(format!("{name}.vault"));
                            self.onboarding.file_text = path.to_string_lossy().into_owned();
                            self.create_vault();
                        }
                        Err(error) => self.onboarding.error = Some(error),
                    }
                }
            });
    }

    fn unlinked_vault_paths(&self) -> std::collections::BTreeSet<PathBuf> {
        let local = storage::default_vault_path();
        let scanned = local.parent().into_iter().flat_map(|folder| std::fs::read_dir(folder).into_iter().flatten())
            .filter_map(Result::ok).map(|entry| entry.path());
        self.config.unlinked_vault_paths.iter().map(PathBuf::from).chain(scanned)
            .filter(|path| path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
                && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
                && !self.config.remembers(&storage::normalize_path(path)))
            .map(|path| storage::normalize_path(&path)).collect()
    }

    fn reset_local_protection_if_empty(&mut self) -> Result<(), String> {
        if self.demo || self.cloud_busy || !self.config.vault.vault_path.is_empty()
            || !self.config.recent_vaults.is_empty() || !self.config.pending_backup_cloud.is_empty()
            || !crypto::archive_exists()?
        {
            return Ok(());
        }
        for path in &self.config.unlinked_vault_paths {
            if Path::new(path).try_exists().map_err(|error| error.to_string())? { return Ok(()); }
        }
        if let Some(directory) = storage::default_vault_path().parent() {
            match std::fs::read_dir(directory) {
                Ok(files) => for file in files {
                    let file = file.map_err(|error| error.to_string())?;
                    if file.path().extension().is_some_and(|ext| ext.eq_ignore_ascii_case("vault")) {
                        return Ok(());
                    }
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        if crypto::set_aside_archive(false)? {
            self.config.biometric_key_enabled = false;
            self.onboarding.define_recovery_password = false;
            self.save_config_quiet();
        }
        Ok(())
    }

    fn can_restore_backup(&self) -> bool {
        !self.demo && self.config.vault.vault_path.is_empty()
            && self.config.recent_vaults.is_empty() && self.config.pending_backup_cloud.is_empty()
            && self.unlinked_vault_paths().is_empty()
    }

    fn draw_pending_backup_cloud(&mut self, ui: &mut egui::Ui) {
        use crate::backup::CloudLocation;
        for pending in &self.config.pending_backup_cloud {
            if matches!(pending.location, CloudLocation::ICloud { .. }) && !cfg!(target_os = "macos") {
                ui.label(format!("{} · Restore on an Apple device", pending.vault.name));
                continue;
            }
            if !ui.button(format!("Restore {}", pending.vault.name)).clicked() {
                continue;
            }
            let mut form = match &pending.location {
                CloudLocation::ICloud { .. } => CloudImportForm::new(cloud::Provider::ICloud),
                CloudLocation::Dropbox { dropbox_folder, .. } => {
                    let mut form = CloudImportForm::new(cloud::Provider::Dropbox);
                    form.config.dropbox_folder = dropbox_folder.clone();
                    form
                }
                CloudLocation::S3 { endpoint, region, bucket, key, path_style } => {
                    let mut form = CloudImportForm::new(cloud::Provider::S3);
                    let regional = aws_s3_endpoint(region);
                    form.s3_custom = *endpoint != regional && *endpoint != format!("https://{regional}");
                    form.config.s3 = cloud::S3Config {
                        endpoint: endpoint.clone(),
                        region: region.clone(),
                        bucket: bucket.clone(),
                        key: key.rsplit_once('/').map_or("", |(parent, _)| parent).into(),
                        path_style: *path_style,
                    };
                    form
                }
            };
            form.pending_backup = Some(pending.clone());
            self.settings.vault_error = None;
            self.settings.cloud_import_form = Some(form);
            if self.screen == Screen::Onboarding {
                self.onboarding.existing_mode = true;
                self.onboarding.restore_cloud = true;
            }
            break;
        }
    }

    fn advance_backup_sync(&mut self, sync: &mut BackupSync) -> Result<bool, String> {
        if self.screen != Screen::Unlocked || self.local_archive_key.is_none() {
            return Err("Sifra locked during the backup.".into());
        }
        if self.cloud_jobs_running() { return Ok(false); }
        if let Some(path) = sync.current.take() {
            let (settings, dirty, conflict) = if path == self.vault_path {
                (&self.settings, self.cloud_dirty, self.pending_remote.is_some())
            } else {
                let worker = self.settings_vault.as_ref().filter(|worker| worker.vault_path == path)
                    .ok_or("The vault changed during sync.")?;
                (&worker.settings, worker.cloud_dirty, worker.pending_remote.is_some())
            };
            if let Some(error) = &settings.cloud_error {
                return Err(format!("{}: {error}", file_name(&path)));
            }
            if conflict || dirty || settings.cloud_ok.is_none() {
                return Err(format!("{}: Sync did not finish. Check Storage & sync and try again.", file_name(&path)));
            }
        }
        let Some(path) = sync.queue.pop_front() else { return Ok(true); };
        let start = |app: &mut Self| {
            app.settings.cloud_error = None;
            app.settings.cloud_ok = None;
            if app.pending_remote.is_some() {
                return Err("Resolve the sync conflict first.".into());
            }
            app.start_cloud_check(0);
            if app.cloud_busy { Ok(()) }
            else { Err(app.settings.cloud_error.clone().unwrap_or_else(|| "Sync could not start.".into())) }
        };
        let result = if path == self.vault_path {
            start(self)
        } else {
            self.select_settings_vault(path.clone()).map_err(|error| format!("{}: {error}", file_name(&path)))?;
            let mut worker = self.settings_vault.take().ok_or("The vault is unavailable.")?;
            worker.exchange(self);
            let result = start(self);
            worker.exchange(self);
            self.settings_vault = Some(worker);
            result
        };
        result.map_err(|error| format!("{}: {error}", file_name(&path)))?;
        sync.current = Some(path);
        Ok(false)
    }

    fn write_backup(&self, path: &Path, password: &str) -> Result<(), String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use crate::backup::{self, CloudLocation, CloudVault, LocalSource, VaultInfo};
        let archive = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        let mut sources = backup::Sources { local: Vec::new(), cloud: self.config.pending_backup_cloud.clone() };
        let mut total = 0;
        let mut add_local = |path: &Path, name: String| -> Result<(), String> {
            let data = backup::read_limited(path).map_err(|error| format!("{name}: {error}"))?;
            total += data.len();
            if total > backup::MAX_BYTES { return Err("The backup exceeds 64 MiB.".into()); }
            let id = crypto::vault_id(&data).ok_or_else(|| format!("{name}: Invalid vault file."))?;
            sources.local.push(LocalSource {
                vault: VaultInfo { id: id.into(), name, filename: file_name(path) },
                bytes: STANDARD.encode(data),
            });
            Ok(())
        };
        for profile in self.locked_vault_profiles() {
            let path = Path::new(&profile.vault_path);
            let name = configured_vault_name(&profile);
            let location = match profile.cloud.provider {
                cloud::Provider::ICloud => CloudLocation::ICloud {
                    filename: profile.cloud.remote_name.clone(), location_id: profile.cloud.remote_file_id.clone(),
                },
                cloud::Provider::Dropbox => CloudLocation::Dropbox { filename: profile.cloud.remote_name.clone(), dropbox_folder: profile.cloud.dropbox_folder.clone() },
                cloud::Provider::S3 => {
                    let s3 = &profile.cloud.s3;
                    CloudLocation::S3 {
                        endpoint: s3.endpoint.clone(), region: s3.region.clone(), bucket: s3.bucket.clone(),
                        key: cloud::s3_object_key(s3), path_style: s3.path_style,
                    }
                }
                cloud::Provider::Local => {
                    add_local(path, name)?;
                    continue;
                }
            };
            sources.cloud.push(CloudVault {
                vault: VaultInfo { id: profile.vault_id, name, filename: file_name(path) },
                location,
            });
        }
        for path in self.unlinked_vault_paths() {
            add_local(&path, file_name(&path))?;
        }
        let bytes = backup::create(sources, archive, password)?;
        backup::write_new(path, &bytes)
    }

    fn restore_desktop_backup(&mut self, path: &Path, password: &str) -> Result<(), String> {
        use crate::backup;
        if !self.can_restore_backup() { return Err(BACKUP_RESTORE_BLOCKED.into()); }
        let destination = storage::default_vault_path();
        let directory = destination.parent().ok_or("The Sifra vault folder is unavailable.")?;
        let bytes = backup::read_limited(path)?;
        let mut config = self.config.clone();
        let restored = backup::restore(&bytes, password, directory, |restored| {
            config.pending_backup_cloud = restored.cloud.clone();
            for entry in &restored.local {
                config.recent_vaults.push(storage::VaultProfile {
                    vault_path: directory.join(&entry.filename).to_string_lossy().into_owned(),
                    display_name: Some(entry.name.clone()),
                    managed_id: crate::model::new_uuid(),
                    vault_id: entry.id.clone(),
                    ..Default::default()
                });
            }
            if let Some(first) = config.recent_vaults.first() {
                let first = PathBuf::from(&first.vault_path);
                config.select_vault(&first);
                config.biometric_key_enabled = false;
                config.keychain_biometrics = None;
                config.biometric_key_needs_refresh = false;
                config.vault_browser_selection = storage::VaultBrowserSelection::Last;
            }
            storage::save_config(&config)
        })?;
        self.config = config;
        self.onboarding = OnboardingState::default();
        self.locked_settings = LockedVaultSettings::default();
        if let Some(first) = restored.local.first() {
            self.activate_vault_path(directory.join(&first.filename));
            self.screen = Screen::Locked;
        }
        Ok(())
    }

    fn draw_backup(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.backup_form.take() else { return; };
        if form.restore && !self.can_restore_backup() {
            let dialog = egui::Modal::new(Id::new("sifra-backup-blocked")).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(theme::heading("Cannot restore backup", 19.0));
                ui.label(BACKUP_RESTORE_BLOCKED);
                ui.button("OK").clicked()
            });
            if !dialog.inner && !modal_escape(&dialog) { self.backup_form = Some(form); }
            return;
        }
        if let Some(mut sync) = form.sync.take() {
            match self.advance_backup_sync(&mut sync) {
                Ok(true) => {
                    let result = self.write_backup(&storage::expand_tilde(&form.path), &form.password);
                    match result {
                        Ok(()) => { self.toast("Backup created.", ToastKind::Good); return; }
                        Err(error) => form.error = Some(error),
                    }
                }
                Ok(false) => form.sync = Some(sync),
                Err(error) => form.error = Some(error),
            }
        }

        let title = if form.restore { "Restore backup" } else { "Create backup" };
        let mut submit = false;
        let mut cancel = false;
        let modal = form_modal(ctx, "sifra-backup").show(ctx, |ui| {
            set_form_width(ui, 500.0);
            ui.label(theme::heading(title, 19.0));
            if let Some(sync) = &form.sync {
                ui.horizontal(|ui| {
                    ui.spinner();
                    let label = sync.current.as_deref().map_or_else(|| "Waiting for sync".into(), |path| format!("Syncing {}", file_name(path)));
                    ui.label(label);
                });
                ctx.request_repaint_after(Duration::from_millis(150));
                return;
            }
            if form.restore {
                ui.label("Restores local vaults from a Sifra backup. For cloud vaults, Sifra restores their locations so you can reconnect and download them.");
                ui.label("Use the passphrase you set when creating the backup. It also unlocks the restored local vaults.");
                if ui.button("Choose backup").clicked() {
                    match pick_backup_file() {
                        Ok(Some(path)) => {
                            form.restore_path = Some(path);
                            form.error = None;
                        }
                        Ok(None) => {}
                        Err(error) => form.error = Some(error),
                    }
                }
                if let Some(path) = &form.restore_path { ui.label(file_name(path)); }
            } else if HAS_NATIVE_PICKER {
                if ui.button("Choose where to save").clicked() {
                    if let Some(path) = pick_export_file("Sifra backup", "Sifra Backup.sifrabackup", "sifrabackup") {
                        form.path = storage::pretty_path(&path);
                    }
                }
                if !form.path.is_empty() { ui.label(file_name(Path::new(&form.path))); }
            } else {
                settings_text(ui, "Backup file", &mut form.path, "backup-path", false);
            }
            settings_text(ui, "Backup passphrase", &mut form.password, "backup-password", true);
            if !form.restore {
                settings_text(ui, "Confirm passphrase", &mut form.confirmation, "backup-confirm", true);
                ui.label("Use at least 12 characters. This passphrase restores the backup and unlocks restored local vaults.");
            }
            if let Some(error) = &form.error { error_line(ui, error); }
            ui.horizontal(|ui| {
                let has_file = if form.restore { form.restore_path.is_some() } else { !form.path.trim().is_empty() };
                submit = ui.add_enabled(has_file && !form.password.is_empty(), egui::Button::new(title)).clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        if cancel || modal_escape(&modal) { return; }
        if submit {
            form.error = None;
            if let Some(path) = &form.restore_path {
                match self.restore_desktop_backup(path, &form.password) {
                    Ok(()) => {
                        let message = if self.screen == Screen::Locked { "Backup restored. Unlock with the backup passphrase." }
                            else { "Backup restored." };
                        self.toast(message, ToastKind::Good);
                        return;
                    }
                    Err(error) => form.error = Some(error),
                }
            } else if form.password.chars().count() < 12 {
                form.error = Some("Use at least 12 characters for the backup passphrase.".into());
            } else if form.password != form.confirmation {
                form.error = Some("The passphrases do not match.".into());
            } else {
                let mut path = storage::expand_tilde(&form.path);
                if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("sifrabackup")) {
                    let mut filename = path.into_os_string();
                    filename.push(".sifrabackup");
                    path = filename.into();
                    form.path = storage::pretty_path(&path);
                }
                if path.exists() {
                    form.error = Some("Choose a new backup file.".into());
                } else {
                    form.sync = Some(BackupSync {
                        queue: self.locked_vault_profiles().into_iter()
                            .filter(|profile| profile.cloud.connected())
                            .map(|profile| PathBuf::from(profile.vault_path)).collect(),
                        current: None,
                    });
                    ctx.request_repaint();
                }
            }
        }
        self.backup_form = Some(form);
    }

    fn locked_vault_profiles(&self) -> Vec<storage::VaultProfile> {
        let mut profiles: Vec<_> = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .filter(|profile| !profile.vault_path.is_empty())
            .cloned()
            .collect();
        profiles.sort_by_cached_key(|profile| configured_vault_name(profile).to_lowercase());
        profiles
    }

    fn draw_locked_settings_button(&mut self, ctx: &egui::Context) {
        let top = if self.mobile { 56.0 } else { 14.0 };
        egui::Area::new(Id::new("login-settings-button"))
            .anchor(Align2::RIGHT_TOP, egui::vec2(-14.0, top))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                if theme::icon_button(ui, Icon::Gear, "Settings", 30.0, theme::c_dim()).clicked() {
                    use zeroize::Zeroize;
                    self.unlock_password.zeroize();
                    self.unlock_show = false;
                    self.locked_settings.open = true;
                    ctx.memory_mut(|memory| memory.surrender_focus(Id::new("unlock-password")));
                    ctx.request_repaint();
                }
            });
    }

    fn draw_locked_vault_settings(&mut self, ctx: &egui::Context) {
        self.poll_locked_vault_authentication();
        if !self.locked_settings.open {
            ctx.request_repaint();
            return;
        }
        let busy = self.locked_settings.authentication.is_some();
        let mut profiles = self.locked_vault_profiles();
        profiles.extend(self.unlinked_vault_paths().into_iter().map(|path| storage::VaultProfile {
            vault_path: path.to_string_lossy().into_owned(), ..Default::default()
        }));
        if self.locked_settings.selected.is_none() {
            self.locked_settings.selected = profiles.first().map(|profile| PathBuf::from(&profile.vault_path));
        }
        let close = Self::settings_page(ctx, "locked-settings-page", false, !busy, |ui| {
            let detail = (self.locked_settings.about, self.locked_settings.selected.clone());
            Self::settings_split(ui, "locked-vault", detail, |ui, sidebar| {
                if sidebar {
                    if ui.add_enabled_ui(!busy, |ui| {
                        Self::settings_nav_row(ui, "About", None, Icon::Info, self.locked_settings.about).clicked()
                    }).inner {
                        self.locked_settings.about = true;
                        self.locked_settings.confirmation = None;
                        self.locked_settings.error = None;
                    }
                    ui.add_space(12.0);
                    self.draw_locked_vault_list(ui, &profiles, busy);
                } else if self.locked_settings.about {
                    Self::settings_about(ui);
                } else {
                    if ui.add_enabled(!busy, egui::Button::new("Restore backup")).clicked() {
                        self.backup_form = Some(BackupForm { restore: true, ..Default::default() });
                    }
                    self.draw_locked_vault_details(ui, &profiles, busy);
                }
            });
        });
        let escape = self.backup_form.is_none()
            && ctx.memory(|memory| memory.top_modal_layer().is_none())
            && !egui::Popup::is_any_open(ctx)
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if !busy && self.locked_settings.authentication.is_none() && (close || escape) {
            self.locked_settings = LockedVaultSettings::default();
            self.unlock_focus_done = false;
            ctx.request_repaint();
        }
    }

    fn draw_locked_vault_list(&mut self, ui: &mut egui::Ui, profiles: &[storage::VaultProfile], busy: bool) {
        ui.label(theme::heading("Vaults", 14.0));
        ui.add_space(6.0);
        ui.add_enabled_ui(!busy, |ui| {
            for profile in profiles {
                let path = Path::new(&profile.vault_path);
                let selected = !self.locked_settings.about && self.locked_settings.selected.as_deref() == Some(path);
                let name = configured_vault_name(profile);
                let linked = self.config.remembers(path);
                let subtitle = if Self::incompatible_vault_file(path) { "Unsupported format" }
                else if linked && !Self::profile_file_available(profile) { "Unavailable" }
                else if linked {
                    Self::settings_storage_label(profile.cloud.provider)
                } else { "Unlinked" };
                if Self::settings_nav_row(ui, &name, Some(subtitle), Icon::Safe, selected)
                    .on_hover_text(&name).clicked()
                {
                    self.locked_settings.about = false;
                    self.locked_settings.selected = Some(path.to_path_buf());
                    self.locked_settings.confirmation = None;
                    self.locked_settings.error = None;
                }
            }
        });
    }

    fn draw_locked_vault_details(&mut self, ui: &mut egui::Ui, profiles: &[storage::VaultProfile], busy: bool) {
        let Some(profile) = profiles.iter().find(|profile| {
            self.locked_settings.selected.as_deref() == Some(Path::new(&profile.vault_path))
        }) else {
            ui.label(theme::heading("No vaults configured", 20.0));
            return;
        };
        let path = Path::new(&profile.vault_path);
        let linked = self.config.remembers(path);
        let available = !linked || Self::profile_file_available(profile);
        let unsupported = Self::incompatible_vault_file(path);
        let can_delete = available || unsupported;
        let name = configured_vault_name(profile);
        Self::settings_detail_title(ui, &name);
        Self::settings_group(ui, |ui| {
            if !available {
                ui.label(RichText::new(if unsupported { "Unsupported format" } else { "Unavailable" }).color(theme::c_red()));
            }
            ui.add_enabled_ui(!busy, |ui| {
                if let Some(removal) = self.locked_settings.confirmation.take() {
                    let name = file_name(Path::new(&removal.profile.vault_path));
                    let message = if removal.delete_file {
                        format!("Permanently delete {name} from this device?")
                    } else {
                        format!("This removes {name} from this device’s settings. The vault file stays in place.")
                    };
                    ui.label(RichText::new(message).color(theme::c_dim()));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.locked_settings.error = None;
                        } else if button_with_icon(ui, if removal.delete_file { "Delete permanently" } else { "Unlink" },
                                                   Some(if removal.delete_file { Icon::Trash } else { Icon::Link }), ButtonTone::Danger) {
                            if let Err(error) = self.start_locked_vault_authentication(ui.ctx(), removal) {
                                self.locked_settings.error = Some(error);
                            }
                        } else {
                            self.locked_settings.confirmation = Some(removal);
                        }
                    });
                } else {
                    if !linked && ui.add_enabled_ui(!unsupported, |ui| {
                        button_with_icon(ui, "Relink vault", Some(Icon::Link), ButtonTone::Secondary)
                    }).inner {
                        match self.select_vault_file(path.to_path_buf()) {
                            Ok(()) => self.locked_settings = LockedVaultSettings::default(),
                            Err(error) => self.locked_settings.error = Some(error),
                        }
                    }
                    if linked && button_with_icon(ui, "Unlink vault", Some(Icon::Link), ButtonTone::Secondary) {
                        self.locked_settings.confirmation = Some(LockedVaultRemoval { profile: profile.clone(), delete_file: false });
                        self.locked_settings.error = None;
                    }
                }
            });
        });
        Self::settings_group(ui, |ui| {
            ui.label(theme::heading("Danger Zone", 16.0));
            ui.add_enabled_ui(!busy && can_delete && self.locked_settings.confirmation.is_none(), |ui| {
                if button_with_icon(ui, "Permanently delete vault", Some(Icon::Trash), ButtonTone::Danger) {
                    self.locked_settings.confirmation = Some(LockedVaultRemoval { profile: profile.clone(), delete_file: true });
                    self.locked_settings.error = None;
                }
            });
            ui.label(RichText::new(VAULT_DELETION_WARNING).color(theme::c_dim()));
            if busy {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Waiting for system authentication"); });
            }
            if let Some(error) = &self.locked_settings.error { error_line(ui, error); }
        });
    }

    fn check_locked_vault_removal(&self, removal: &LockedVaultRemoval) -> Result<(), String> {
        let profile = &removal.profile;
        let matches_profile = |current: &storage::VaultProfile| {
            current.vault_path == profile.vault_path && current.managed_id == profile.managed_id
                && current.vault_id == profile.vault_id
        };
        if self.demo || self.screen == Screen::Unlocked || self.cloud_busy {
            return Err("The selected vault changed or is unavailable.".into());
        }
        let linked = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults).any(matches_profile);
        if !linked {
            if removal.delete_file && profile.managed_id.is_empty()
                && self.unlinked_vault_paths().contains(Path::new(&profile.vault_path)) {
                return Ok(());
            }
            return Err("The selected vault changed or is unavailable.".into());
        }
        if removal.delete_file && !Self::profile_file_available(profile)
            && !Self::incompatible_vault_file(Path::new(&profile.vault_path))
        {
            return Err("The vault file is unavailable. You can unlink it from this device.".into());
        }
        Ok(())
    }

    fn start_locked_vault_authentication(&mut self, ctx: &egui::Context, removal: LockedVaultRemoval) -> Result<(), String> {
        self.check_locked_vault_removal(&removal)?;
        if removal.delete_file && !self.config.remembers(Path::new(&removal.profile.vault_path)) {
            return self.finish_locked_vault_removal(removal);
        }
        #[cfg(target_os = "macos")]
        {
            let (sender, receiver) = std::sync::mpsc::channel();
            let ctx = ctx.clone();
            let reason = if removal.delete_file { "Permanently delete this vault" } else { "Unlink this vault from the device" };
            std::thread::spawn(move || {
                let _ = sender.send(secrets::confirm_vault_management(reason));
                ctx.request_repaint();
            });
            self.locked_settings.authentication = Some((removal, receiver));
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ctx;
            self.finish_locked_vault_removal(removal)
        }
    }

    fn poll_locked_vault_authentication(&mut self) {
        use std::sync::mpsc::TryRecvError;
        let Some((_, receiver)) = &self.locked_settings.authentication else { return };
        match receiver.try_recv() {
            Ok(answer) => {
                let (removal, _) = self.locked_settings.authentication.take().expect("authentication was pending");
                match answer {
                    Some(true) => {
                        if let Err(error) = self.finish_locked_vault_removal(removal) {
                            self.locked_settings.error = Some(error);
                        }
                    }
                    Some(false) => {}
                    None => self.locked_settings.error = Some("System authentication is unavailable.".into()),
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.locked_settings.authentication = None;
                self.locked_settings.error = Some("System authentication did not complete.".into());
            }
        }
    }

    fn finish_locked_vault_removal(&mut self, removal: LockedVaultRemoval) -> Result<(), String> {
        self.check_locked_vault_removal(&removal)?;
        let profile = &removal.profile;
        let path = Path::new(&profile.vault_path);
        let mut updated = self.config.clone();
        updated.forget_vault_profile(path);
        if matches!(&updated.vault_browser_selection, VaultBrowserSelection::Managed(id) if id == &profile.managed_id) {
            updated.vault_browser_selection = VaultBrowserSelection::Last;
        }
        if removal.delete_file {
            let identity = storage::read_bytes(path).ok().and_then(|bytes| crypto::vault_id(&bytes).map(str::to_owned));
            std::fs::remove_file(path).map_err(|error| format!("Could not delete the vault file: {error}"))?;
            if let Some(identity) = identity {
                let also_linked = std::iter::once(&updated.vault).chain(&updated.recent_vaults)
                    .any(|profile| profile.vault_id == identity);
                if !also_linked { let _ = crate::trash::clear_vault(&identity); }
            }
            updated.unlinked_vault_paths.retain(|candidate| candidate != &profile.vault_path);
        } else if path.is_file() && !updated.unlinked_vault_paths.contains(&profile.vault_path) {
            updated.unlinked_vault_paths.push(profile.vault_path.clone());
        }
        storage::save_config(&updated)?;
        self.config = updated;
        if !profile.managed_id.is_empty() { self.forget_deleted_vault_profile(profile, path); }
        self.locked_settings.selected = None;
        self.locked_settings.error = None;
        self.select_locked_display_vault();
        Ok(())
    }

    fn select_locked_display_vault(&mut self) {
        if self.config.vault.vault_path.is_empty() {
            if let Some(next) = self.config.recent_vaults.first() {
                self.activate_vault_path(PathBuf::from(&next.vault_path));
            }
        }
        if self.config.vault.vault_path.is_empty() {
            self.settings = SettingsState::new();
            self.onboarding.existing_mode = false;
            self.onboarding.create_mode = false;
            self.onboarding.restore_cloud = false;
            self.onboarding.error = None;
            self.vault_path = storage::default_vault_path();
            self.onboarding.file_text = storage::pretty_path(&self.vault_path);
            self.onboarding.existing_path = self.onboarding.file_text.clone();
            self.screen = Screen::Onboarding;
            self.onboarding.error = self.reset_local_protection_if_empty().err();
        } else {
            self.vault_path = PathBuf::from(&self.config.vault.vault_path);
            self.screen = Screen::Locked;
        }
        self.unlock_error = None;
    }

    fn draw_lock_dial(&mut self, ui: &mut egui::Ui) {
        const SIZE: f32 = 176.0;
        const STOPS: [f32; 12] = [
            0.0, 5.0, 97.0, 112.0, 29.0, 25.0, 0.0, -86.0, -93.0, -110.0, -19.0, -6.0,
        ];
        // Reserve room for the rotated badge without moving the password field.
        let (container, _) = ui.allocate_exact_size(Vec2::new(SIZE + 32.0, SIZE + 24.0), Sense::hover());
        let rect = Rect::from_center_size(container.center(), Vec2::splat(SIZE));
        let stop = self.unlock_password.chars().count() % STOPS.len();
        let target = STOPS[stop].to_radians();

        // Keep the current velocity when the dial changes direction during typing.
        let dt = ui.ctx().input(|i| i.stable_dt).min(1.0 / 30.0) / 4.0;
        for _ in 0..4 {
            let acceleration = 190.0 * (target - self.dial_rotation) - 18.0 * self.dial_velocity;
            self.dial_velocity += acceleration * dt;
            self.dial_rotation += self.dial_velocity * dt;
        }
        if (target - self.dial_rotation).abs() > 0.001 || self.dial_velocity.abs() > 0.01 {
            ui.ctx().request_repaint();
        } else {
            self.dial_rotation = target;
            self.dial_velocity = 0.0;
        }
        let painter = ui.painter();
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let device_unlock_idle = self.device_unlock.is_none();
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let device_unlock_idle = true;
        let steady = theme::paint_idle_logo(painter, Id::new("unlock-logo"), rect, 32.0, self.dial_rotation, self.config.crt_glitch
            && !self.locked_settings.open && device_unlock_idle);
        if steady && self.config.crt_glitch && self.dial_velocity.abs() < 0.01 {
            for (height, offset) in [(0.34, -4.0), (0.66, 5.0), (0.77, -3.0)] {
                let top = rect.top() + rect.height() * height;
                let strip = Rect::from_min_size(
                    Pos2::new(rect.left() - 6.0, top),
                    Vec2::new(rect.width() + 12.0, 1.5),
                );
                theme::paint_logo(
                    &painter.with_clip_rect(strip),
                    rect.translate(Vec2::new(offset, 0.0)),
                    32.0,
                    self.dial_rotation,
                );
            }
        }
    }

    fn draw_lock(&mut self, ui: &mut egui::Ui, _actions: &mut Vec<Action>) {
        let rect = ui.max_rect();
        // Read Enter before the text field can consume it.
        let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.painter().rect_filled(rect, 0, theme::c_bg());
        paint_glow(ui, Pos2::new(rect.center().x, rect.center().y - 105.0));
        theme::paint_crt(ui.painter(), rect);

        let card_w = 400.0;
        let card_h = 460.0_f32.min((rect.height() - 32.0).max(460.0));
        let x = rect.center().x - card_w / 2.0;
        let y = (rect.center().y - card_h / 2.0).max(24.0);
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                Pos2::new(x, y),
                Vec2::new(card_w, card_h),
            )),
            |ui| {
                egui::Frame::new()
                    .fill(theme::c_card())
                    .stroke(Stroke::new(1.0_f32, theme::c_border()))
                    .corner_radius(CornerRadius::same(18))
                    .inner_margin(Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_width(card_w - 48.0);
                        egui::ScrollArea::vertical()
                            .id_salt("lock-scroll")
                            .max_height((card_h - 48.0).max(320.0))
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_width(card_w - 48.0);
                                ui.vertical_centered(|ui| {
                                    self.draw_lock_dial(ui);
                                    ui.add_space(14.0);
                                });

                                let keychain = if self.local_link.is_some() { self.keychain_choice(ui) } else { self.uses_keychain() };
                                let mut password_submitted = false;
                                if !keychain {
                                ui.label(
                                    RichText::new("MASTER PASSWORD")
                                        .size(10.5)
                                        .color(theme::c_faint()),
                                );
                                ui.add_space(5.0);
                                let show = self.unlock_show;
                                if !self.locked_settings.open && ui.ctx().memory(|m| m.focused().is_none())
                                {
                                    // Ready to type as soon as the lock screen appears.
                                    ui.ctx()
                                        .memory_mut(|m| m.request_focus(Id::new("unlock-password")));
                                }
                                let out = password_box(
                                    ui,
                                    "unlock-password",
                                    &mut self.unlock_password,
                                    "Your master password",
                                    show,
                                );
                                if out.toggle { self.unlock_show = !show; }
                                if out.changed { ui.ctx().request_repaint(); }
                                password_submitted = out.submitted;
                                if self.local_link.is_some() && !crypto::archive_exists().unwrap_or(true) {
                                    settings_text(ui, "Confirm local master password", &mut self.onboarding.confirm, "unlock-local-confirm", true);
                                }
                                }
                                if self.local_link.is_some() {
                                    if ui.button("Pair via QR").clicked() {
                                        if let Err(error) = self.begin_pairing(true) { self.unlock_error = Some(error); }
                                    }
                                    ui.collapsing("Use Recovery Words", |ui| {
                                        recovery_words_input(ui, "Recovery Words", &mut self.unlock_recovery, "unlock-recovery");
                                    });
                                    if ui.button("Cancel opening vault").clicked() {
                                        self.local_link = None;
                                        self.select_locked_display_vault();
                                        return;
                                    }
                                }
                                if password_submitted || enter_pressed {
                                    self.unlock();
                                }
                                if let Some(err) = &self.unlock_error {
                                    ui.add_space(9.0);
                                    error_line(ui, err);
                                }
                                if let Some(note) = &self.lock_notice {
                                    ui.add_space(9.0);
                                    ui.label(
                                        RichText::new(note).size(12.0).color(theme::c_faint()),
                                    );
                                }
                                ui.add_space(14.0);
                                if wide_button(
                                    ui,
                                    "Unlock",
                                    Some(Icon::Lock),
                                    ButtonTone::Primary,
                                ) {
                                    self.unlock();
                                }
                                ui.add_space(12.0);
                            });
                    });
            },
        );

        if !self.unlock_focus_done && !self.locked_settings.open {
            ui.ctx()
                .memory_mut(|m| m.request_focus(Id::new("unlock-password")));
            self.unlock_focus_done = true;
        }
    }

    fn draw_main(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let full = ctx.content_rect();
        let glow = full.min + full.size() * Vec2::new(0.58, 0.40);
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(full, 0, theme::c_bg());
        let roomy = full.width() >= 1120.0;
        let sidebar_w = if roomy { SIDEBAR_W } else { 206.0 };
        let list_w = if roomy { LIST_W } else { 296.0 };

        egui::SidePanel::left("sidebar")
            .exact_width(sidebar_w)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::c_sidebar())
                    .inner_margin(Margin {
                        left: 14,
                        right: 14,
                        top: 16,
                        bottom: 14,
                    }),
            )
            .show(ctx, |ui| {
                paint_glow(ui, glow);
                theme::paint_crt(ui.painter(), ui.clip_rect());
                self.draw_sidebar(ui, actions);
            });

        egui::SidePanel::left("list")
            .exact_width(list_w)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::c_list())
                    .inner_margin(Margin {
                        left: 12,
                        right: 12,
                        top: 16,
                        bottom: 10,
                    }),
            )
            .show(ctx, |ui| {
                paint_glow(ui, glow);
                theme::paint_crt(ui.painter(), ui.clip_rect());
                self.draw_list(ui, actions);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::c_content()))
            .show(ctx, |ui| {
                paint_glow(ui, glow);
                theme::paint_crt(ui.painter(), ui.clip_rect());
                self.draw_detail(ui, actions);
            });
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
            theme::logo(ui.painter(), rect, 8.0);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Sifra")
                        .font(theme::semibold(17.0))
                        .color(theme::c_text()),
                );
            });
        });
        ui.horizontal(|ui| {
            self.draw_vault_picker(ui, actions);
            if theme::icon_button(ui, Icon::Lock, "Lock vault", SIDEBAR_ACTION_SIZE, theme::c_dim()).clicked() {
                actions.push(Action::Lock);
            }
            if theme::icon_button(ui, Icon::Gear, "Settings", SIDEBAR_ACTION_SIZE, theme::c_dim()).clicked() {
                actions.push(Action::OpenSettings);
            }
        });
        ui.add_space(20.0);

        let all_count = self.scoped_entries().count();
        let fav_count = self.scoped_entries().filter(|(_, entry)| entry.favorite).count();

        if nav_row(
            ui,
            Icon::Star,
            "Favorites",
            fav_count,
            matches!(self.view, View::Favorites),
        ) {
            self.view = View::Favorites;
        }
        if nav_row(
            ui,
            Icon::Key,
            "All items",
            all_count,
            matches!(self.view, View::All),
        ) {
            self.view = View::All;
        }
        if nav_row(ui, Icon::Trash, "Trash", "", self.view == View::Trash) && self.view != View::Trash {
            actions.push(Action::OpenTrash);
        }
        let code_count = self.code_rows(false).len();
        if nav_row(ui, Icon::Totp, "One-time codes", code_count, self.view == View::OneTimeCodes) {
            self.view = View::OneTimeCodes;
        }

        if nav_row(ui, Icon::Shield, "Password Audit", "", self.view == View::PasswordAudit) {
            self.view = View::PasswordAudit;
            self.audit_updated = None;
        }
        if self.view == View::PasswordAudit { return; }

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("TAGS")
                    .size(11.0)
                    .font(theme::medium(10.0))
                    .color(theme::c_faint()),
            );
        });
        ui.add_space(4.0);

        let tags = self.scoped_tags();
        let tag_height = ui.available_height().max(60.0);
        egui::ScrollArea::vertical()
            .id_salt("tag-scroll")
            .max_height(tag_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                if tags.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Tags appear here as you add them to entries.")
                            .size(11.5)
                            .color(theme::c_faint()),
                    );
                }
                for (tag, count) in tags {
                    let active = matches!(&self.view, View::Tag(t) if t == &tag);
                    if tag_row(ui, &tag, count, active) {
                        self.view = View::Tag(tag.clone());
                    }
                }
            });
    }

    fn draw_list(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(theme::heading(self.view_title(), 16.0));
            ui.add_space(4.0);
            let count = if self.view == View::OneTimeCodes {
                self.code_rows(true).len()
            } else if self.view == View::Trash {
                self.visible_trash_rows().len()
            } else {
                self.visible_entries().len()
            };
            if self.view == View::PasswordAudit { return; }
            ui.label(
                RichText::new(count.to_string())
                    .size(12.0)
                    .color(theme::c_faint()),
            );
            if self.view == View::Trash { return; }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::filled_icon_button(
                    ui,
                    Icon::Plus,
                    "New item",
                    30.0,
                    theme::c_accent(),
                    theme::on_accent(),
                )
                .clicked()
                {
                    actions.push(Action::NewEntry);
                }
            });
        });
        ui.add_space(12.0);

        let search_frame = egui::Frame::new()
            .fill(theme::c_input())
            .stroke(Stroke::new(1.0_f32, theme::c_border()))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(9, 6));
        search_frame.show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(17.0), Sense::hover());
                icons::paint(ui.painter(), rect, Icon::Search, theme::c_faint(), 1.35);
                let hint = if cfg!(target_os = "macos") {
                    "⌘F"
                } else {
                    "Ctrl F"
                };
                let trash = self.view == View::Trash;
                let trailing = match (trash, self.search.is_empty()) {
                    (true, true) => 61.0,
                    (true, false) => 37.0,
                    (false, true) => 84.0,
                    (false, false) => 60.0,
                };
                let placeholder = if trash { "Search Trash" } else { self.search_placeholder() };
                let resp = ui.add_sized(
                    Vec2::new((ui.available_width() - trailing).max(0.0), 20.0),
                    egui::TextEdit::singleline(&mut self.search)
                        .id(Id::new("search"))
                        .hint_text(theme::placeholder(placeholder))
                        .frame(egui::Frame::NONE),
                );
                if self.focus_search {
                    resp.request_focus();
                    self.focus_search = false;
                }
                if self.search.is_empty() {
                    ui.add_space(1.0);
                    egui::Frame::new()
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(5, 2))
                        .show(ui, |ui| {
                            ui.label(RichText::new(hint).size(10.5).color(theme::c_faint()));
                        });
                } else if theme::icon_button(ui, Icon::X, "Clear search", 20.0, theme::c_faint())
                    .clicked()
                {
                    self.search.clear();
                }
                if !trash { self.search_scope_button(ui, 22.0); }
            });
        });

        ui.add_space(6.0);
        if self.view != View::Trash && sort_control(ui, self.sort_az) {
            self.sort_az = !self.sort_az;
        }
        ui.add_space(2.0);

        theme::divider(ui);
        ui.add_space(4.0);

        if self.view == View::OneTimeCodes {
            self.draw_code_rows(ui, actions);
            return;
        }
        if self.view == View::PasswordAudit {
            self.draw_password_audit(ui, actions);
            return;
        }
        if self.view == View::Trash {
            egui::ScrollArea::vertical().id_salt("trash-list").auto_shrink([false, false])
                .show(ui, |ui| self.draw_trash_rows(ui));
            return;
        }
        let entries = self.visible_entries();
        if entries.is_empty() {
            ui.add_space(60.0);
            ui.vertical_centered(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(16), theme::c_card());
                icons::paint(
                    ui.painter(),
                    rect.shrink(17.0),
                    Icon::Search,
                    theme::c_faint(),
                    1.4,
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new(if self.search.is_empty() {
                        "Nothing here yet"
                    } else {
                        "No matches"
                    })
                    .font(theme::medium(13.0))
                    .color(theme::c_text()),
                );
                ui.add_space(3.0);
                ui.label(
                    RichText::new(if self.search.is_empty() {
                        "Add your first item to get started."
                    } else {
                        "Try a different word, or clear the search."
                    })
                    .size(12.5)
                    .color(theme::c_faint()),
                );
            });
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("entry-list")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (path, entry) in &entries {
                    let selected = path == &self.vault_path && self.selected.as_deref() == Some(entry.id.as_str());
                    let texture = self.website_icon(ui.ctx(), entry);
                    let resp = ui.push_id(path, |ui| entry_row(ui, entry, selected, texture.as_ref(), None)).inner;
                    if resp.clicked() {
                        actions.push(Action::SelectFrom(path.clone(), entry.id.clone(), Vec::new()));
                    }
                }
            });
    }

    fn draw_detail(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.view == View::Trash {
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                ui.add_space(24.0);
                ui.vertical(|ui| self.draw_trash_detail(ui));
            });
            return;
        }
        self.detail_topbar(ui, actions);
        match self.mode {
            Mode::View => self.detail_view(ui, actions),
            Mode::Edit => self.detail_edit(ui, actions),
            Mode::Nerd => self.detail_nerd(ui, actions),
        }
    }

    fn detail_topbar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let rect = ui.max_rect();
        let bar = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 54.0));
        let compact = rect.width() < 440.0;
        ui.painter().line_segment(
            [
                Pos2::new(bar.left(), bar.bottom()),
                Pos2::new(bar.right(), bar.bottom()),
            ],
            Stroke::new(1.0_f32, theme::c_border_soft()),
        );
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(bar.shrink2(Vec2::new(24.0, 0.0))),
            |ui| {
                ui.horizontal_centered(|ui| {
                    let title = self
                        .selected_entry()
                        .map(|e| e.title.clone())
                        .unwrap_or_else(|| "Vault".into());
                    ui.label(
                        RichText::new(self.view_title())
                            .size(11.5)
                            .font(theme::medium(10.5))
                            .color(theme::c_faint()),
                    );
                    if !compact {
                        let (separator, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                        icons::paint(
                            ui.painter(),
                            separator,
                            Icon::ChevronRight,
                            theme::c_faint(),
                            1.2,
                        );
                        ui.label(
                            RichText::new(elide(ui, &title, theme::medium(12.0), 260.0))
                                .font(theme::medium(12.0))
                                .color(theme::c_dim()),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| match self.mode {
                        Mode::View => {
                            let id = self.selected.clone();
                            if let Some(id) = id {
                                let entry = self.selected_entry().cloned();
                                let favorite = entry.as_ref().map(|e| e.favorite).unwrap_or(false);
                                // Built right to left: the quiet actions sit furthest
                                // right and the destructive one is pushed away from them.
                                let _ = compact;
                                // Just the pencil: Nerd mode belongs to the
                                // editor, so it is not offered here.
                                if theme::icon_button(
                                    ui,
                                    Icon::Edit,
                                    "Edit",
                                    34.0,
                                    theme::c_dim(),
                                )
                                .clicked()
                                {
                                    actions.push(Action::StartEdit(id.clone()));
                                }
                                if theme::icon_button(
                                    ui,
                                    if favorite {
                                        Icon::StarFilled
                                    } else {
                                        Icon::Star
                                    },
                                    if favorite {
                                        "Remove favorite"
                                    } else {
                                        "Favorite"
                                    },
                                    32.0,
                                    if favorite {
                                        theme::c_amber()
                                    } else {
                                        theme::c_faint()
                                    },
                                )
                                .clicked()
                                {
                                    actions.push(Action::ToggleFavorite(id.clone()));
                                }
                                if theme::icon_button(ui, Icon::Copy, "Duplicate entry", 32.0, theme::c_dim()).clicked() {
                                    actions.push(Action::RequestDuplicate(id.clone()));
                                }
                                let move_button = theme::icon_button(ui, Icon::Folder, "Move to vault", 32.0, theme::c_dim());
                                if self.can_move_entry() {
                                    if move_button.clicked() { actions.push(Action::RequestMove(id.clone())); }
                                } else {
                                    egui::Popup::menu(&move_button).show(|ui| {
                                        ui.set_max_width(235.0);
                                        ui.label("No other vault is available. Add another vault to move this entry.");
                                    });
                                }
                                if !compact {
                                    ui.add_space(6.0);
                                }
                                if theme::icon_button(
                                    ui,
                                    Icon::Trash,
                                    "Delete item",
                                    32.0,
                                    theme::c_faint(),
                                )
                                .clicked()
                                {
                                    actions.push(Action::RequestDelete(id));
                                }
                            }
                        }
                        Mode::Edit => {
                            if theme::filled_icon_button(
                                ui,
                                Icon::Check,
                                "Save",
                                34.0,
                                theme::c_accent(),
                                theme::on_accent(),
                            )
                            .clicked()
                            {
                                actions.push(Action::SaveEdit);
                            }
                            if theme::icon_button(ui, Icon::X, "Cancel", 34.0, theme::c_dim())
                                .clicked()
                            {
                                actions.push(Action::CancelEdit);
                            }
                            // Offered only while editing: switch the same
                            // entry to the plain-text editor.
                            if theme::icon_button(
                                ui,
                                Icon::Nerd,
                                "Nerd mode",
                                34.0,
                                theme::c_accent(),
                            )
                            .clicked()
                            {
                                self.open_nerd_from_edit();
                            }
                        }
                        Mode::Nerd => {
                            if theme::filled_icon_button(
                                ui,
                                Icon::Check,
                                "Save",
                                34.0,
                                theme::c_accent(),
                                theme::on_accent(),
                            )
                            .clicked()
                            {
                                actions.push(Action::ApplyNerd);
                            }
                            if theme::icon_button(ui, Icon::X, "Cancel", 34.0, theme::c_dim())
                                .clicked()
                            {
                                actions.push(Action::CancelEdit);
                            }
                            // The glasses toggle back to the normal editor.
                            if theme::filled_icon_button(
                                ui,
                                Icon::Nerd,
                                "Back to normal editing",
                                34.0,
                                theme::c_accent_soft(),
                                theme::c_accent(),
                            )
                            .clicked()
                            {
                                actions.push(Action::NerdToEdit);
                            }
                        }
                    });
                });
            },
        );
    }

}

// ----------------------------------------------------------------------
// Small helpers
// ----------------------------------------------------------------------

const HAS_NATIVE_PICKER: bool = cfg!(any(target_os = "macos", target_os = "windows"));

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pick_vault_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Open a Sifra vault")
        .add_filter("Sifra vault", &["vault"])
        .add_filter("All files", &["*"])
        .pick_file()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pick_import_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Import vault")
        .add_filter("Password manager exports", &["json", "csv", "1pux", "zip"])
        .pick_file()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pick_export_file(title: &str, filename: &str, extension: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(filename)
        .add_filter(title, &[extension])
        .save_file()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn pick_export_file(_title: &str, _filename: &str, _extension: &str) -> Option<PathBuf> { None }

fn recovery_pdf_location(cloud: &cloud::CloudConfig) -> Option<String> {
    match cloud.provider {
        cloud::Provider::ICloud => Some("iCloud".into()),
        cloud::Provider::Dropbox => Some(cloud.dropbox_folder.as_ref()
            .map_or_else(|| "Dropbox app folder".into(), |path| format!("Dropbox{path}"))),
        cloud::Provider::S3 => {
            let prefix = cloud.s3.key.trim_matches('/');
            let bucket = &cloud.s3.bucket;
            let path = if prefix.is_empty() { bucket.clone() } else { format!("{bucket}/{prefix}") };
            Some(format!("S3-compatible / {path} ({})", cloud.s3.region))
        }
        cloud::Provider::Local => None,
    }
}

#[cfg(test)]
fn save_recovery_words_pdf(destination: PathBuf, words: &str, vault: &str, location: &str) -> Result<(), String> {
    let pdf = recovery_words_pdf(words, &[("Initial vault", vault), ("Cloud location", location)])?;
    write_recovery_words_pdf(destination, &pdf)
}

fn recovery_words_pdf(words: &str, details: &[(&str, &str)]) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
    use zeroize::Zeroizing;

    let [catalog, pages, page, font, metadata_font, stream] = [1, 2, 3, 4, 5, 6].map(Ref::new);
    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(pages);
    pdf.pages(pages).kids([page]).count(1);
    let mut page = pdf.page(page);
    page.parent(pages).media_box(Rect::new(0.0, 0.0, 595.0, 842.0)).contents(stream);
    let face = Name(b"F1");
    let metadata_face = Name(b"F2");
    page.resources().fonts().pair(face, font).pair(metadata_face, metadata_font);
    page.finish();
    pdf.type1_font(font).base_font(Name(b"Helvetica"));
    pdf.type1_font(metadata_font).base_font(Name(b"Courier")).encoding_predefined(Name(b"WinAnsiEncoding"));

    let mut content = Content::new();
    content.begin_text().set_font(face, 26.0).next_line(52.0, 780.0)
        .show(Str(b"Sifra Recovery Words"));
    content.set_font(face, 13.0).next_line(0.0, -30.0)
        .show(Str(b"The PDF is unencrypted. Store it somewhere safe."));
    content.set_font(metadata_face, 11.0).next_line_and_set_leading(0.0, -16.0);
    let mut list_top = 734.0;
    for (label, value) in details {
        let text = format!("{label}  {value}");
        let mut encoded = Vec::new();
        for ch in text.chars() {
            if ch.is_control() {
                encoded.push(b' ');
            } else if ch <= 'ÿ' {
                encoded.push(ch as u8);
            } else {
                encoded.extend(ch.escape_unicode().map(|ascii| ascii as u8));
            }
            if encoded.len() > 432 {
                encoded.truncate(429);
                encoded.extend(b"...");
                break;
            }
        }
        for line in encoded.chunks(72) {
            content.next_line_show(Str(line));
            list_top -= 16.0;
        }
    }
    content.set_font(face, 16.0).next_line_and_set_leading(0.0, -30.0);
    for (index, word) in words.split_ascii_whitespace().enumerate() {
        if index == 12 {
            content.end_text();
            content.begin_text().set_font(face, 16.0).next_line_and_set_leading(184.0, list_top - 30.0);
        }
        let line = Zeroizing::new(format!("{}. {word}", index + 1));
        content.next_line_show(Str(line.as_bytes()));
    }
    content.end_text();
    let payload = Zeroizing::new(format!("{}{words}", crate::vault_file::RECOVERY_QR_PREFIX));
    let qr = pairing_code_pixels(&payload).ok_or("Could not create the Recovery Words QR code.")?;
    let unit = 190.0 / qr.width() as f32;
    for (x, y, pixel) in qr.enumerate_pixels() {
        if pixel.0[0] == 0 {
            content.rect(335.0 + x as f32 * unit, list_top - 44.0 - (y + 1) as f32 * unit, unit, unit);
        }
    }
    content.fill_nonzero();
    let content = Zeroizing::new(content.finish().into_vec());
    pdf.stream(stream, &content);
    Ok(Zeroizing::new(pdf.finish()))
}

fn write_recovery_words_pdf(mut destination: PathBuf, pdf: &[u8]) -> Result<(), String> {
    use std::io::Write;
    match destination.extension() {
        None => { destination.set_extension("pdf"); }
        Some(extension) if extension.eq_ignore_ascii_case("pdf") => {}
        Some(_) => return Err("Choose a file name ending in .pdf.".into()),
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&destination).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            "Choose an unused file name for the PDF.".to_owned()
        } else {
            format!("Could not save the Recovery Words PDF: {error}")
        }
    })?;
    if let Err(error) = file.write_all(pdf) {
        drop(file);
        let _ = std::fs::remove_file(destination);
        return Err(format!("Could not save the Recovery Words PDF: {error}"));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn pick_vault_file() -> Option<PathBuf> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn pick_import_file() -> Option<PathBuf> {
    None
}



#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pick_backup_file() -> Result<Option<PathBuf>, String> {
    Ok(rfd::FileDialog::new().add_filter("Sifra backup", &["sifrabackup"]).pick_file())
}

#[cfg(target_os = "linux")]
fn pick_backup_file() -> Result<Option<PathBuf>, String> {
    pick_linux_file("Choose Sifra backup", "Sifra backup | *.sifrabackup")
}

#[cfg(target_os = "linux")]
fn pick_linux_file(title: &str, filter: &str) -> Result<Option<PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt;

    match std::process::Command::new("zenity")
        .args(["--file-selection", "--title", title, "--file-filter", filter])
        .output()
    {
        Ok(output) if output.status.success() => {
            let path = output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout);
            Ok(Some(PathBuf::from(std::ffi::OsStr::from_bytes(path))))
        }
        Ok(output) if output.status.code() == Some(1) => Ok(None),
        _ => Err("Could not open the file picker. Make sure Zenity is installed and try again.".into()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn pick_backup_file() -> Result<Option<PathBuf>, String> {
    Err("The backup file picker is unavailable on this platform.".into())
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "sifra.vault".into())
}

fn cloud_vault_local_path(filename: &str) -> Result<PathBuf, String> {
    let path = Path::new(filename);
    if path.file_name().and_then(|name| name.to_str()) != Some(filename)
        || filename.chars().any(|ch| ch == '/' || ch == '\\' || ch.is_control())
        || !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
    {
        return Err("The selected cloud file has an invalid vault filename.".into());
    }
    Ok(storage::normalize_path(&storage::default_vault_path().with_file_name(filename)))
}

fn vault_display_name(path: &Path) -> String {
    path.file_stem()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sifra".into())
}

fn configured_vault_name(profile: &storage::VaultProfile) -> String {
    profile.display_name.clone()
        .unwrap_or_else(|| vault_display_name(Path::new(&profile.vault_path)))
}

fn validate_vault_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() || name == "." || name == ".."
        || name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err("Enter a vault name without folders.".into());
    }
    Ok(name)
}

/// The name used both on screen and for the vault file, without a repeated
/// `.vault` suffix.
fn vault_file_stem(name: &str) -> Result<&str, String> {
    let mut name = validate_vault_name(name)?;
    loop {
        match name.rsplit_once('.') {
            Some((stem, extension)) if extension.eq_ignore_ascii_case("vault") => {
                name = validate_vault_name(stem)?;
            }
            _ => return Ok(name),
        }
    }
}

fn import_vault_name(name: &str) -> Result<&str, String> {
    vault_file_stem(name)
}

fn relative_instant(t: Instant) -> String {
    let secs = t.elapsed().as_secs();
    if secs < 30 {
        "just now".into()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

fn paint_glow(ui: &egui::Ui, center: Pos2) {
    // A smooth soft wash made from a small vertex-coloured mesh (no hard rings).
    let radius = 620.0;
    let steps = 18;
    let glow = theme::glow_rgb();
    let mut mesh = egui::Mesh::default();
    for iy in 0..=steps {
        for ix in 0..=steps {
            let x = -radius + (2.0 * radius) * ix as f32 / steps as f32;
            let y = -radius + (2.0 * radius) * iy as f32 / steps as f32;
            let d = ((x * x + y * y).sqrt() / radius).clamp(0.0, 1.0);
            let a = ((1.0 - d).powi(2) * 38.0) as u8;
            mesh.colored_vertex(
                Pos2::new(center.x + x, center.y + y),
                Color32::from_rgba_unmultiplied(glow[0], glow[1], glow[2], a),
            );
        }
    }
    let stride = (steps + 1) as u32;
    for iy in 0..steps as u32 {
        for ix in 0..steps as u32 {
            let a = iy * stride + ix;
            let b = a + 1;
            let c = a + stride;
            let d = c + 1;
            mesh.add_triangle(a, b, c);
            mesh.add_triangle(b, d, c);
        }
    }
    ui.painter().add(egui::Shape::mesh(mesh));
}

#[cfg(target_os = "macos")]
fn capture_macos_window(frame: &eframe::Frame, path: &Path) -> Result<(), String> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let handle = frame.window_handle().map_err(|error| error.to_string())?;
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return Err("The macOS window is unavailable.".into());
    };
    let view = unsafe { handle.ns_view.cast::<objc2_app_kit::NSView>().as_ref() };
    let window = view.window().ok_or("The macOS window is unavailable.")?;
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let status = std::process::Command::new("/usr/sbin/screencapture")
        .args(["-x", "-o", "-l", &window.windowNumber().to_string()])
        .arg(path)
        .status()
        .map_err(|error| error.to_string())?;
    status.success().then_some(()).ok_or("Could not capture the macOS window. Check Screen Recording permissions.".into())
}

fn save_png(path: &Path, image: &egui::ColorImage) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let writer = std::io::BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, image.size[0] as u32, image.size[1] as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    let mut rgba = Vec::with_capacity(image.pixels.len() * 4);
    for pixel in &image.pixels {
        rgba.extend_from_slice(&[pixel.r(), pixel.g(), pixel.b(), pixel.a()]);
    }
    writer.write_image_data(&rgba).map_err(|e| e.to_string())
}
// ----------------------------------------------------------------------
// Detail panes
// ----------------------------------------------------------------------

impl SifraApp {
    fn empty_detail(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let rect = ui.available_rect_before_wrap();
        let cy = rect.center().y - 110.0;
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                Pos2::new(rect.center().x - 210.0, cy),
                Vec2::new(420.0, 300.0),
            )),
            |ui| {
                ui.vertical_centered(|ui| {
                    let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(72.0), Sense::hover());
                    ui.painter()
                        .rect_filled(icon_rect, CornerRadius::same(20), theme::c_card());
                    ui.painter().rect_stroke(
                        icon_rect,
                        CornerRadius::same(20),
                        Stroke::new(1.0_f32, theme::c_border()),
                        StrokeKind::Inside,
                    );
                    icons::paint(
                        ui.painter(),
                        icon_rect.shrink(22.0),
                        Icon::Key,
                        theme::c_accent(),
                        1.5,
                    );
                    ui.add_space(18.0);
                    let empty = self
                        .vault
                        .as_ref()
                        .map(|v| v.entries.is_empty())
                        .unwrap_or(true);
                    ui.label(theme::heading(
                        if empty { "Your vault is ready" } else { "Pick an item" },
                        20.0,
                    ));
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(if empty {
                            "Add your first login, note or Wi-Fi password.\nYou can shape every entry with your own fields."
                        } else {
                            "Choose something from the list, or search for it."
                        })
                        .size(13.0)
                        .color(theme::c_dim())
                        .line_height(Some(19.0)),
                    );
                    if empty {
                        ui.add_space(18.0);
                        if button_with_icon(
                            ui,
                            "Add your first item",
                            Some(Icon::Plus),
                            ButtonTone::Primary,
                        ) {
                            actions.push(Action::NewEntry);
                        }
                    }
                });
            },
        );
    }

    fn audited_fields(&self, entry: &Entry) -> &[String] {
        self.audited_detail.as_ref().filter(|item| {
            self.view == View::PasswordAudit && item.entry == entry.id &&
                self.vault.as_ref().is_some_and(|vault| vault.vault_id == item.vault)
        }).map_or(&[], |item| item.fields.as_slice())
    }

    fn detail_view(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(entry) = self.selected_entry().cloned() else {
            self.empty_detail(ui, actions);
            return;
        };
        let selected_id = entry.id.clone();
        let texture = self.website_icon(ui.ctx(), &entry);
        let revealed = &self.revealed;
        let audited = self.audited_fields(&entry);
        let pane_w = ui.available_width();

        egui::ScrollArea::vertical()
            .id_salt("detail-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let avail = pane_w;
                let width = (avail - 72.0).min(720.0).max(220.0);
                let pad = ((avail - width) / 2.0).max(24.0);
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add_space(24.0);

                        ui.horizontal(|ui| {
                            let (avatar, _) =
                                ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                            icon_cache::paint(ui, avatar, texture.as_ref(), &entry);
                            ui.add_space(13.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(if entry.title.trim().is_empty() {
                                        "Untitled"
                                    } else {
                                        entry.title.trim()
                                    })
                                    .font(theme::semibold(24.0))
                                    .color(theme::c_text()),
                                );
                                ui.label(RichText::new(self.vault_name(&self.vault_path)).size(12.5).color(theme::c_dim()));
                                entry_tags(ui, &entry.tags, actions);
                            });
                        });
                        ui.add_space(18.0);

                        if !entry.passkeys.is_empty() {
                            section_card(ui, "", None, |ui| {
                                for (index, passkey) in entry.passkeys.iter().enumerate() {
                                    if index > 0 {
                                        section_sep(ui);
                                    }
                                    ui.horizontal_top(|ui| {
                                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                        icons::paint(ui.painter(), rect, Icon::Key, theme::c_accent(), 1.5);
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new("Passkey").font(theme::semibold(13.0)));
                                            let account = [&passkey.relying_party[..], &passkey.user_name[..]]
                                                .into_iter().filter(|value| !value.is_empty()).collect::<Vec<_>>().join(" · ");
                                            ui.add(egui::Label::new(RichText::new(account).size(12.5).color(theme::c_dim())).wrap());
                                        });
                                    });
                                }
                            });
                            ui.add_space(12.0);
                        }

                        for (index, section) in entry.sections.iter().enumerate() {
                            let mut fields = section.fields.iter().filter(|field| audited.contains(&field.id) || !field.value.trim().is_empty()).peekable();
                            if fields.peek().is_none() {
                                continue;
                            }
                            section_card(
                                ui,
                                if index == 0 { "" } else { &section.title },
                                None,
                                |ui| {
                                    for (idx, field) in fields.enumerate() {
                                        if idx > 0 {
                                            section_sep(ui);
                                        }
                                        let key = format!("field-{}", field.id);
                                        let shown = revealed.contains(&key);
                                        let row = ui.vertical(|ui| detail_custom_field(ui, field, &key, shown, actions));
                                        if field.kind == FieldKind::Password && audited.contains(&field.id) {
                                            outline_audited_field(ui, row.response.rect);
                                        }
                                    }
                                },
                            );
                            ui.add_space(12.0);
                        }

                        if add_section_card(ui) {
                            actions.push(Action::AddSectionTo(selected_id.clone()));
                        }

                        ui.add_space(22.0);
                        ui.label(
                            RichText::new(format!(
                                "Created {}  ·  Updated {}",
                                date_label(entry.created_at),
                                date_label(entry.updated_at)
                            ))
                            .size(11.5)
                            .color(theme::c_faint()),
                        );
                        ui.add_space(30.0);
                    });
                });
            });
    }

    fn detail_edit(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let pane_w = ui.available_width();
        let revealed = self.revealed.clone();
        let drag = self.drag.clone();
        let known_tags = self.vault.as_ref().map(Vault::tags).unwrap_or_default();
        let Some(edit) = self.edit.as_mut() else {
            return;
        };
        let draft = &mut edit.draft;
        egui::ScrollArea::vertical()
            .id_salt("edit-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                scroll_during_drag(ui, &drag);
                let avail = pane_w;
                let width = (avail - 72.0).min(760.0).max(220.0);
                let pad = ((avail - width) / 2.0).max(24.0);
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add_space(22.0);
                        ui.label(
                            RichText::new(if edit.is_new {
                                "NEW ITEM"
                            } else {
                                "EDIT ITEM"
                            })
                            .size(10.5)
                            .font(theme::medium(9.5))
                            .color(theme::c_faint()),
                        );
                        ui.add_space(4.0);
                        editor_title_input(ui, &mut draft.title, &draft.id, 24.0);
                        edit_tags(ui, &draft.id, &mut draft.tags, &known_tags);
                        ui.add_space(10.0);

                        let mut remove_section: Option<String> = None;
                        let mut section_rows: Vec<(usize, Rect)> = Vec::new();
                        for (section_idx, section) in draft.sections.iter_mut().enumerate() {
                            let section_id = section.id.clone();
                            let group = DragGroup::Fields(section_id.clone());
                            let dragging_section = drag
                                .as_ref()
                                .map(|d| d.group == DragGroup::Section && d.id == section_id)
                                .unwrap_or(false);
                            let section_rect = card_at(ui, width, |ui| {
                                let field_area = ui.available_rect_before_wrap();
                                if section_idx > 0 {
                                    let header = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if theme::danger_icon_button(ui, Icon::Trash, "Remove section", 34.0).clicked() {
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
                                                    .font(theme::semibold(13.0))
                                                    .frame(egui::Frame::NONE),
                                            );
                                        });
                                    });
                                    ui.add_space(2.0);
                                    let line_y = header.response.rect.bottom() + 2.0;
                                    ui.painter().line_segment(
                                        [
                                            Pos2::new(header.response.rect.left(), line_y),
                                            Pos2::new(header.response.rect.right(), line_y),
                                        ],
                                        Stroke::new(1.0_f32, theme::c_border_soft()),
                                    );
                                    ui.add_space(4.0);
                                }

                                let mut remove_field: Option<String> = None;
                                let mut field_rows: Vec<(usize, Rect)> = Vec::new();
                                let has_totp = section.fields.iter().any(|field| field.kind == FieldKind::OneTimeCode);
                                for (field_idx, field) in section.fields.iter_mut().enumerate() {
                                    let field_id = field.id.clone();
                                    let dragging_field = drag
                                        .as_ref()
                                        .map(|d| d.group == group && d.id == field_id)
                                        .unwrap_or(false);
                                    let reveal_key = format!("edit-field-{field_id}");
                                    let shown = revealed.contains(&reveal_key);
                                    let row = ui.vertical(|ui| {
                                        let header = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if theme::danger_icon_button(ui, Icon::Trash, "Remove field", 34.0).clicked() {
                                                remove_field = Some(field_id.clone());
                                            }
                                            field_kind_menu(ui, field, 34.0, has_totp);
                                            if matches!(field.kind, FieldKind::Password | FieldKind::Secret) {
                                                if field.kind == FieldKind::Password && theme::icon_button(ui, Icon::Sparkle, "Generate a password", 32.0, theme::c_accent()).clicked() {
                                                    actions.push(Action::OpenGenerator(field_id.clone()));
                                                }
                                                if theme::icon_button(
                                                    ui,
                                                    if shown { Icon::EyeOff } else { Icon::Eye },
                                                    if shown { "Hide value" } else { "Show value" },
                                                    32.0,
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
                                                inline_label_input(ui, &mut field.label, "Label", ui.available_width());
                                                handle.rect.width() + ui.spacing().item_spacing.x
                                            }).inner
                                        });
                                        ui.horizontal(|ui| {
                                            ui.add_space(header.inner);
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 3.0;
                                                let width = (ui.available_width() - 2.0).max(1.0);
                                                edit_field_value(ui, field, width, shown, actions);
                                                if field.kind == FieldKind::Password {
                                                    password_strength_bar(ui, password_strength_level(&field.value), width);
                                                }
                                            });
                                        });
                                    });
                                    field_rows.push((field_idx, row.response.rect));
                                    ui.add_space(2.0);
                                }
                                if let Some(field_id) = remove_field {
                                    actions.push(Action::RemoveField(
                                        section_id.clone(),
                                        field_id,
                                    ));
                                }
                                ui.add_space(4.0);
                                if ghost_link(ui, "Add field", Icon::Plus) {
                                    actions.push(Action::AddField(section_id.clone()));
                                }
                                field_drop(ui, &drag, &section_id, &field_rows, field_area, actions);
                            });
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
                                if let Some(from) = dragged_from(&drag, &DragGroup::Section) {
                                    actions.push(Action::ReorderSection(from, target));
                                }
                            }
                        }

                        if button_with_icon(
                            ui,
                            "Add section",
                            Some(Icon::Plus),
                            ButtonTone::Secondary,
                        ) {
                            actions.push(Action::AddSection);
                        }
                        ui.add_space(12.0);
                        if button_with_icon(ui, "Save", Some(Icon::Check), ButtonTone::Primary) {
                            actions.push(Action::SaveEdit);
                        }
                        ui.add_space(24.0);
                    });
                });
            });
    }

    fn detail_nerd(&mut self, ui: &mut egui::Ui, _actions: &mut Vec<Action>) {
        let pane_w = ui.available_width();
        let Some(nerd) = self.nerd.as_mut() else {
            return;
        };
        let error = nerd.error.clone();
        egui::ScrollArea::vertical()
            .id_salt("nerd-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let avail = pane_w;
                let width = (avail - 72.0).min(800.0).max(220.0);
                let pad = ((avail - width) / 2.0).max(24.0);
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add_space(20.0);
                        egui::Frame::new()
                            .fill(theme::c_accent_soft())
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::symmetric(12, 9))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (r, _) = ui
                                        .allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                                    icons::paint(ui.painter(), r, Icon::Nerd, theme::c_accent(), 1.3);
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
                                .corner_radius(CornerRadius::same(8))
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
                        let height = (ui.available_height() - 244.0).max(220.0);
                        egui::Frame::new()
                            .fill(theme::c_input())
                            .stroke(Stroke::new(1.0_f32, theme::c_border()))
                            .corner_radius(CornerRadius::same(10))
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
                        ui.add_space(24.0);
                    });
                });
            });
    }

    // ------------------------------------------------------------------
    // Modals
    // ------------------------------------------------------------------

    fn update_vault_settings(&mut self, ctx: &egui::Context, render: bool) {
        let mut syncing = std::mem::take(&mut self.syncing_settings_vaults);
        syncing.retain(|path, worker| {
            if !self.config.remembers(path) {
                return false;
            }
            worker.exchange(self);
            self.poll_cloud(ctx);
            if self.all_vaults {
                if let Some(vault) = &self.vault {
                    self.other_entries.insert(self.vault_path.clone(), vault.entries.clone());
                }
            }
            worker.exchange(self);
            worker.cloud_busy || worker.pending_remote.is_some()
        });
        self.syncing_settings_vaults = syncing;
        if let Some(target) = self.settings_target.take() {
            if let Err(error) = self.select_settings_vault(target) {
                self.settings.vault_error = Some(error);
            }
        }
        if let Some(mut worker) = self.settings_vault.take() {
            let was_open = self.settings.open;
            let previous_path = worker.vault_path.clone();
            let previous_mtime = worker.known_mtime;
            worker.exchange(self);
            self.settings.open = was_open;
            self.poll_cloud(ctx);
            self.tick_cloud_sync(ctx);
            if was_open && render {
                self.draw_settings(ctx);
                if self.pending_remote.is_some() {
                    self.draw_cloud_choice(ctx);
                    if self.pairing_panel.as_ref().is_some_and(|panel| panel.recover_remote
                        && panel.receiving_path.as_ref() == Some(&self.vault_path)) {
                        self.draw_pairing(ctx);
                    }
                }
            }
            if !self.settings.open {
                self.settings.clear_vault_forms();
            }
            if self.all_vaults && (previous_path != self.vault_path || previous_mtime != self.known_mtime) {
                if previous_path != self.vault_path { self.other_entries.remove(&previous_path); }
                if let Some(vault) = &self.vault {
                    self.other_entries.insert(self.vault_path.clone(), vault.entries.clone());
                }
            }
            let is_open = self.settings.open;
            worker.exchange(self);
            self.settings.open = is_open;
            self.settings_vault = Some(worker);
        } else if self.settings.open && render {
            self.draw_settings(ctx);
        }

        if let Some(target) = self.settings_target.take() {
            if let Err(error) = self.select_settings_vault(target) {
                if let Some(worker) = self.settings_vault.as_mut() {
                    worker.settings.vault_error = Some(error);
                } else {
                    self.settings.vault_error = Some(error);
                }
            }
            ctx.request_repaint();
        }
    }

    fn select_settings_vault(&mut self, path: PathBuf) -> Result<(), String> {
        if self.settings_vault.as_ref().is_some_and(|worker| worker.vault_path == path) {
            self.settings_selection = Some(path);
            return Ok(());
        }
        if self.settings_vault.as_ref().is_some_and(|worker| worker.cloud_foreground || worker.pending_remote.is_some()) {
            return Err("Finish the current cloud operation before changing vault settings.".into());
        }
        if path == self.vault_path {
            self.keep_syncing_settings_vault();
            self.settings_selection = Some(path);
            self.settings.vault_error = None;
            self.sync_cloud_form();
            return Ok(());
        }
        let (_, id) = self.vault_profiles().into_iter().find(|(candidate, _)| candidate == &path)
            .ok_or("This vault is unavailable.")?;
        let worker = if let Some(worker) = self.syncing_settings_vaults.remove(&path) {
            worker
        } else {
            self.make_settings_vault(&path, &id)?
        };
        self.keep_syncing_settings_vault();
        self.settings_vault = Some(worker);
        self.settings_selection = Some(path);
        Ok(())
    }

    fn make_settings_vault(&mut self, path: &Path, id: &str) -> Result<SettingsVault, String> {
        let (vault, key, salt) = self.open_managed_vault(path, id)?;
        let mut worker = SettingsVault::new(path.to_path_buf(), vault, key, salt);
        worker.exchange(self);
        self.settings.cloud_warning = cloud::needs_manual_warning(&self.config.vault.cloud);
        self.sync_cloud_form();
        self.cloud_dirty = self.cloud_connected() && self.vault_fingerprint() != self.config.vault.remote_fingerprint;
        worker.exchange(self);
        Ok(worker)
    }

    fn keep_syncing_settings_vault(&mut self) {
        if let Some(mut worker) = self.settings_vault.take() {
            if worker.cloud_busy {
                worker.settings.clear_vault_forms();
                self.syncing_settings_vaults.insert(worker.vault_path.clone(), worker);
            }
        }
    }

    fn cloud_jobs_running(&self) -> bool {
        self.cloud_busy
            || self.settings_vault.as_ref().is_some_and(|worker| worker.cloud_busy)
            || self.syncing_settings_vaults.values().any(|worker| worker.cloud_busy)
    }

    fn draw_settings(&mut self, ctx: &egui::Context) {
        if self.mobile {
            self.draw_settings_mobile(ctx);
            return;
        }
        self.draw_settings_desktop(ctx);
    }

    fn draw_settings_desktop(&mut self, ctx: &egui::Context) {
        let mut flags = SettingsFlags::default();
        if Self::settings_page(ctx, "vault-settings-page", true, self.delete_auth.is_none(), |ui| {
            self.settings_sections(ui, &mut flags);
        }) {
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

    fn settings_page(
        ctx: &egui::Context,
        id: &'static str,
        show_version: bool,
        can_close: bool,
        content: impl FnOnce(&mut egui::Ui),
    ) -> bool {
        let mut close = false;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::c_bg()).inner_margin(Margin::same(24)))
            .show(ctx, |ui| {
                paint_glow(ui, ui.clip_rect().center() - Vec2::new(0.0, 80.0));
                theme::paint_crt(ui.painter(), ui.clip_rect());
                let width = ui.available_width().min(1200.0);
                let side = (ui.available_width() - width) * 0.5;
                let height = ui.available_height();
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.add_space(side);
                    ui.allocate_ui_with_layout(Vec2::new(width, height), Layout::top_down(Align::LEFT), |ui| {
                        ui.set_width(width);
                        ui.spacing_mut().item_spacing.x = 18.0;
                        ui.horizontal(|ui| {
                            if show_version { Self::settings_version_header(ui); }
                            else { ui.label(theme::heading("Settings", 24.0)); }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                close = ui.add_enabled_ui(can_close, |ui| {
                                    button_with_icon(ui, "Done", Some(Icon::Check), ButtonTone::Secondary)
                                }).inner;
                            });
                        });
                        ui.add_space(14.0);
                        ui.separator();
                        ui.add_space(14.0);
                        ui.push_id(id, content);
                    });
                });
            });
        close
    }

    fn settings_split(ui: &mut egui::Ui, id: &'static str, detail: impl std::hash::Hash, mut content: impl FnMut(&mut egui::Ui, bool)) {
        let width = ui.available_width();
        let height = ui.available_height();
        let sidebar = (width * 0.27).clamp(192.0, 264.0);
        let gap = 24.0;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.allocate_ui_with_layout(Vec2::new(sidebar, height), Layout::top_down(Align::LEFT), |ui| {
                let frame = egui::Frame::new().fill(theme::c_sidebar()).corner_radius(10).inner_margin(12);
                textured_frame(ui, frame, |ui| {
                    ui.set_width(sidebar - 24.0);
                    egui::ScrollArea::vertical().id_salt((id, "navigation"))
                        .auto_shrink([false, false]).max_height((height - 24.0).max(0.0))
                        .show(ui, |ui| content(ui, true));
                });
            });
            let detail_width = (width - sidebar - gap).clamp(0.0, 720.0);
            ui.allocate_ui_with_layout(Vec2::new(detail_width, height), Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(detail_width);
                egui::ScrollArea::vertical().id_salt((id, "detail", detail)).auto_shrink([false, false])
                    .show(ui, |ui| content(ui, false));
            });
        });
    }

    fn settings_nav_row(ui: &mut egui::Ui, label: &str, storage: Option<&str>, icon: Icon, selected: bool) -> egui::Response {
        let height = if storage.is_some() { 50.0 } else { NAV_ROW_HEIGHT };
        let (rect, response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
        response.widget_info(|| {
            let accessible_label = storage.map_or_else(|| label.to_owned(), |storage| format!("{label}, {storage}"));
            egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, ui.is_enabled(), selected, accessible_label)
        });
        let hovered = !selected && (response.hovered() || response.has_focus());
        let color = if hovered { theme::on_accent() } else { theme::c_accent() };
        if selected {
            theme::paint_selection(ui.painter(), rect, 7);
        } else if hovered {
            ui.painter().rect_filled(rect, 7, theme::c_accent_hover());
        }
        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if response.has_focus() {
            ui.painter().rect_stroke(rect, 7, Stroke::new(1.0_f32, theme::c_accent()), StrokeKind::Inside);
        }
        let icon_at = rect.left_center() + Vec2::new(18.0, 0.0);
        icons::paint(ui.painter(), Rect::from_center_size(icon_at, Vec2::splat(19.0)), icon, color, 1.65);
        let paint_line = |text: &str, font, color, offset: f32| {
            let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
            job.wrap.max_width = (rect.width() - 60.0).max(0.0);
            job.wrap.max_rows = 1;
            let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
            let pos = rect.left_center() + Vec2::new(34.0, offset - galley.size().y / 2.0);
            ui.painter().galley(pos, galley, color);
        };
        let label_color = if hovered { theme::on_accent() } else { theme::c_text() };
        let sub_color = if hovered { theme::on_accent() } else { theme::c_dim() };
        paint_line(label, theme::medium(13.5), label_color, if storage.is_some() { -8.0 } else { 0.0 });
        if let Some(storage) = storage {
            paint_line(storage, egui::FontId::proportional(12.0), sub_color, 9.0);
        }
        if selected {
            let check_at = rect.right_center() - Vec2::new(15.0, 0.0);
            icons::paint(ui.painter(), Rect::from_center_size(check_at, Vec2::splat(15.0)), Icon::Check, color, 1.7);
        }
        response
    }

    fn settings_storage_label(provider: cloud::Provider) -> &'static str {
        match provider {
            cloud::Provider::Local => "Device only",
            cloud::Provider::S3 => "S3-compatible storage",
            _ => provider.label(),
        }
    }

    fn settings_detail_title(ui: &mut egui::Ui, title: &str) {
        ui.add(egui::Label::new(theme::heading(title, 24.0)).wrap());
        ui.add_space(8.0);
    }

    fn settings_group(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) {
        let width = ui.available_width();
        let frame = egui::Frame::new().fill(theme::c_card()).corner_radius(10).inner_margin(10);
        textured_frame(ui, frame, |ui| {
            ui.set_min_width((width - 20.0).max(0.0));
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
            content(ui);
        });
        ui.add_space(8.0);
    }

    fn settings_sections(&mut self, ui: &mut egui::Ui, flags: &mut SettingsFlags) {
        let unlinked = self.unlinked_settings_vaults();
        let selected_vault = (self.settings_tab == SettingsTab::Vault)
            .then(|| (self.vault_path.clone(), self.settings.selected_unlinked.clone()));
        let detail = (self.settings_tab, selected_vault);
        Self::settings_split(ui, "unlocked-settings", detail, |ui, sidebar| {
            if sidebar {
                ui.add_enabled_ui(self.delete_auth.is_none(), |ui| {
                    for (tab, label, icon) in [
                        (SettingsTab::App, "App settings", Icon::Gear),
                        (SettingsTab::Vault, "Vault settings", Icon::Safe),
                        (SettingsTab::About, "About", Icon::Info),
                    ] {
                        if Self::settings_nav_row(ui, label, None, icon, self.settings_tab == tab).clicked() {
                            self.settings_tab = tab;
                            self.settings.clear_vault_forms();
                        }
                    }
                    ui.add_space(16.0);
                    ui.label(theme::heading("Vaults", 14.0));
                    self.settings_vault_navigation(ui, &unlinked);
                });
                return;
            }
            if self.settings_tab == SettingsTab::About {
                Self::settings_about(ui);
                return;
            }
            if self.settings_tab == SettingsTab::App {
                Self::settings_detail_title(ui, "App settings");
                self.settings_appearance_card(ui, flags);
                self.settings_general_security_card(ui, flags);
                Self::settings_group(ui, |ui| {
                    if ui.button("Create backup").clicked() {
                        self.backup_form = Some(BackupForm::default());
                    }
                    if ui.button("Restore backup").clicked() {
                        self.backup_form = Some(BackupForm { restore: true, ..Default::default() });
                    }
                    self.draw_pending_backup_cloud(ui);
                });
                if self.settings.cloud_import_form.as_ref().is_some_and(|form| form.pending_backup.is_some()) {
                    self.draw_cloud_open_form(ui, false);
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                if !self.demo && !self.mobile {
                    self.settings_browser_card(ui);
                }
                return;
            }
            let selected_unlinked = self.settings.selected_unlinked.as_ref()
                .and_then(|id| unlinked.iter().find(|vault| &vault.id == id));
            let unlinked_profile = selected_unlinked
                .and_then(|vault| self.settings_profile_by_identity(&vault.id)).cloned();
            let title = selected_unlinked.map_or_else(
                || self.vault_name(&self.vault_path),
                |vault| unlinked_profile.as_ref().map_or_else(|| vault.name.clone(), |profile| {
                    configured_vault_name(profile)
                }),
            );
            Self::settings_detail_title(ui, &title);
            self.settings_vault_forms(ui);
            if self.settings.selected_unlinked.is_none() {
                self.draw_rename_vault(ui);
                self.settings_vault_security_card(ui);
                self.settings_cloud_card(ui, flags);
            } else {
                Self::settings_group(ui, |ui| {
                    ui.label(RichText::new("Unlinked vault").color(theme::c_red()));
                });
            }
            self.settings_export_card(ui);
            if !self.demo && (selected_unlinked.is_some() || !self.config.vault.vault_id.is_empty()) {
                Self::settings_group(ui, |ui| {
                    ui.label(theme::heading("Danger Zone", 16.0));
                    self.draw_vault_deletion(ui, selected_unlinked);
                });
            }
        });
    }

    fn settings_about(ui: &mut egui::Ui) {
        Self::settings_detail_title(ui, "About");
        Self::settings_group(ui, |ui| {
            ui.label(theme::heading("Sifra Password Manager", 17.0));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label("by");
                ui.hyperlink_to("Emanuele Longo", "http://apps.0x7f.it/");
            });
            ui.label(concat!("Version ", env!("CARGO_PKG_VERSION"), " · Source-available"));
            ui.hyperlink_to("Sifra website", "https://sifra.0x7f.it/");
            ui.hyperlink_to("Licence", "https://github.com/emanuelelongo/sifra/blob/main/LICENSE");
            ui.hyperlink_to("Source code", "https://github.com/emanuelelongo/sifra");
        });
        Self::settings_group(ui, |ui| {
            Self::settings_section_title(ui, "Cryptography notes", None);
            for (index, algorithm) in crate::about::ALGORITHMS.iter().enumerate() {
                if index > 0 { ui.separator(); }
                ui.label(theme::heading(algorithm.title, 14.0));
                ui.add(egui::Label::new(RichText::new(algorithm.detail).color(theme::c_dim())).wrap());
            }
        });
    }

    fn settings_version_header(ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
            theme::logo(ui.painter(), rect, 8.0);
            ui.add_space(4.0);
            ui.label(theme::heading(concat!("Sifra ", env!("CARGO_PKG_VERSION")), 16.0));
        });
    }

    fn settings_section_title(
        ui: &mut egui::Ui,
        title: &str,
        right: Option<(&str, Color32, Color32)>,
    ) {
        ui.horizontal(|ui| {
            ui.label(theme::heading(title, 16.0));
            if let Some((text, fg, bg)) = right {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    theme::pill(ui, text, fg, bg);
                });
            }
        });
    }

    fn settings_cloud_card(&mut self, ui: &mut egui::Ui, flags: &mut SettingsFlags) {
        let connected = self.cloud_connected();
        let busy = self.cloud_foreground || self.pending_remote.is_some();
        let active = self.config.vault.cloud.clone();
        let provider = self.settings.cloud_provider;
        Self::settings_group(ui, |ui| {
            Self::settings_section_title(ui, "Storage & sync", None);
            if connected {
                Self::settings_cloud_value(ui, "Storage", &active.host_label());
                Self::settings_cloud_value(ui, "Cloud destination", &active.remote_label());
                if active.provider == cloud::Provider::S3 {
                    Self::settings_cloud_value(ui, "Endpoint", &active.s3.endpoint);
                }
                if active.read_only { Self::settings_cloud_value(ui, "Access", "Read-only"); }
                #[cfg(target_os = "macos")]
                if active.provider == cloud::Provider::ICloud && active.remote_file_id.ends_with(':')
                    && !active.remote_revision.is_empty()
                    && ui.add_enabled_ui(!busy, |ui| {
                        button_with_icon(ui, "Manage iCloud sharing", Some(Icon::External), ButtonTone::Secondary)
                    }).inner
                {
                    self.settings.cloud_error = None;
                    let title = self.vault_name(&self.vault_path);
                    self.queue_foreground_cloud_job(CloudJob::ManageICloudSharing(active.clone(), title));
                }
                let last_sync = if self.config.vault.last_sync > 0 {
                    date_time_label(self.config.vault.last_sync)
                } else {
                    "Never".to_owned()
                };
                Self::settings_cloud_value(ui, "Last sync", &last_sync);
                if button_with_icon(ui, "Disconnect", Some(Icon::X), ButtonTone::Danger) {
                    self.settings.disconnect_confirm = true;
                }
            } else {
                self.settings_cloud_setup(ui, provider, busy, flags);
            }

            if self.settings.cloud_import_form.is_none() && self.settings.dropbox_connect_picker.catalogs.is_empty() {
                self.draw_browser_cancel(ui);
            }
            if let Some(err) = &self.settings.cloud_error {
                error_line(ui, err);
            } else if let Some(warn) = &self.settings.cloud_warning {
                ui.label(
                    RichText::new(warn)
                        .size(11.2)
                        .color(theme::c_amber())
                        .line_height(Some(14.0)),
                );
            } else if let Some(ok) = self.settings.cloud_ok.as_ref().filter(|_| !connected) {
                ui.label(
                    RichText::new(ok)
                        .size(11.2)
                        .color(theme::c_green())
                        .line_height(Some(14.0)),
                );
            }
        });

        if !self.settings.dropbox_connect_picker.catalogs.is_empty() {
            let mut picker = std::mem::take(&mut self.settings.dropbox_connect_picker);
            let mut next = None;
            let mut choose = false;
            let mut cancel = false;
            let modal = form_modal(ui.ctx(), "connect-dropbox-folder").show(ui.ctx(), |ui| {
                set_form_width(ui, 650.0);
                cancel = form_header(ui, "Choose Dropbox folder", "Cancel", !self.cloud_foreground);
                self.draw_browser_cancel(ui);
                if let Some(error) = &self.settings.cloud_error { error_line(ui, error); }
                ui.add_enabled_ui(!self.cloud_foreground, |ui| {
                    next = picker.show(ui, false, None);
                    choose = form_actions(ui, |ui| ui.add_enabled_ui(picker.selected_catalog().is_some(), |ui| {
                        button_with_icon(ui, "Use this folder", Some(Icon::Check), ButtonTone::Primary)
                    }).inner);
                });
            });
            if modal_escape(&modal) {
                if self.cloud_foreground { self.cancel_browser_sign_in(); }
                else { cancel = true; }
            }
            if let Some(catalog) = choose.then(|| picker.take_selected()).flatten() {
                self.settings.cloud_error = None;
                self.connect_selected_vault(catalog.connection.clone(), catalog);
            } else if !cancel {
                if let (Some(next), Some(root)) = (next, picker.catalogs.get("")) {
                    self.settings.cloud_error = None;
                    self.queue_foreground_cloud_job(CloudJob::BrowseDropbox(root.connection.clone(), Some(next), true));
                    self.finish_cloud_requests();
                }
                self.settings.dropbox_connect_picker = picker;
            }
        }

        if self.settings.disconnect_confirm {
            let mut disconnect = false;
            let mut cancel = false;
            let modal = egui::Modal::new(Id::new("disconnect-cloud")).show(ui.ctx(), |ui| {
                ui.set_width(380.0);
                ui.label(theme::heading("Disconnect cloud storage?", 17.0));
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Sync with {} will stop. Both copies are kept.",
                        active.host_label()
                    ))
                    .size(13.0)
                    .color(theme::c_dim()),
                );
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if button_with_icon(ui, "Disconnect", Some(Icon::X), ButtonTone::Danger) {
                        disconnect = true;
                    }
                    if button_with_icon(ui, "Cancel", Some(Icon::X), ButtonTone::Secondary) {
                        cancel = true;
                    }
                });
            });
            if disconnect {
                self.settings.disconnect_confirm = false;
                self.cloud_disconnect_pending = true;
                self.finish_cloud_requests();
            } else if cancel || modal_escape(&modal) {
                self.settings.disconnect_confirm = false;
            }
        }
    }

    fn settings_cloud_value(ui: &mut egui::Ui, label: &str, value: &str) {
        Self::settings_preference(ui, label, |ui| {
            ui.add(egui::Label::new(value).wrap().selectable(true));
        });
    }

    fn settings_cloud_setup(
        &mut self,
        ui: &mut egui::Ui,
        provider: cloud::Provider,
        busy: bool,
        flags: &mut SettingsFlags,
    ) {
        Self::settings_preference(ui, "Storage", |ui| {
            ui.add_enabled_ui(!busy, |ui| {
                egui::ComboBox::from_id_salt("settings-storage-provider")
                    .selected_text(provider.label())
                    .width(170.0)
                    .show_ui(ui, |ui| {
                        for item in cloud::Provider::all() {
                            if ui
                                .selectable_value(
                                    &mut self.settings.cloud_provider,
                                    item,
                                    item.label(),
                                )
                                .changed()
                            {
                                self.settings.cloud_error = None;
                                self.settings.cloud_ok = None;
                                self.settings.cloud_warning = None;
                            }
                        }
                    });
            });
        });
        ui.add_space(4.0);

        if provider == cloud::Provider::Local {
            ui.label(
                RichText::new("This vault stays on this device.")
                    .size(12.0)
                    .color(theme::c_faint()),
            );
        } else {
            if provider == cloud::Provider::S3 {
                s3_provider_fields(ui, "sync-s3", &mut self.settings.s3_custom,
                                   &mut self.settings.s3_endpoint, &mut self.settings.s3_region);
                form_pair(ui,
                    |ui| settings_text(ui, "Private bucket", &mut self.settings.s3_bucket, "s3-bucket", false),
                    |ui| settings_text(ui, "Object or prefix", &mut self.settings.s3_key, "s3-key", false));
                form_pair(ui,
                    |ui| settings_text(ui, "Access key ID", &mut self.settings.s3_access, "s3-access", false),
                    |ui| settings_text(ui, "Secret key", &mut self.settings.s3_secret, "s3-secret", true));
                settings_text(
                    ui,
                    "SESSION TOKEN (OPTIONAL)",
                    &mut self.settings.s3_session,
                    "s3-session",
                    true,
                );
                ui.add_space(5.0);
                let mut path_style = self.settings.s3_path_style;
                if theme::checkbox(
                    ui,
                    &mut path_style,
                    RichText::new("Use path-style addressing (bucket in the path)")
                        .size(11.5)
                        .color(theme::c_dim()),
                ).changed()
                {
                    self.settings.s3_path_style = path_style;
                }
            } else if provider == cloud::Provider::Dropbox {
                form_setting_row(ui, "Dropbox access*", |ui|
                    dropbox_access_dropdown(ui, "sync-dropbox-access", &mut self.settings.dropbox_full));
                field_label(ui, "CLOUD FILE NAME");
                let default_name = file_name(&self.vault_path);
                text_input(ui, "remote-name", &mut self.settings.remote_name, &default_name, false);
            }

            if provider == cloud::Provider::Dropbox { dropbox_access_note(ui); }
            flags.connect_clicked |= form_actions(ui, |ui| ui.add_enabled_ui(!busy, |ui| {
                let title = if provider == cloud::Provider::Dropbox && self.settings.dropbox_full {
                    "Choose Dropbox folder"
                } else { "Connect & sync" };
                button_with_icon(ui, title, Some(Icon::Cloud), ButtonTone::Primary)
            }).inner);
        }
    }

    fn remove_saved_vault_password(&mut self, id: &str, _all_devices: bool) -> Result<(), String> {
        let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        crypto::remove_key_with_archive_key(id, key)
    }

    fn profile_file_available(profile: &storage::VaultProfile) -> bool {
        storage::read_bytes(Path::new(&profile.vault_path))
            .is_ok_and(|bytes| crypto::vault_id(&bytes) == Some(profile.vault_id.as_str()))
    }

    fn unlinked_settings_vaults(&self) -> Vec<UnlinkedVault> {
        let mut unlinked = std::collections::BTreeMap::new();
        let mut linked = HashSet::new();
        for profile in std::iter::once(&self.config.vault).chain(&self.config.recent_vaults) {
            if profile.vault_id.is_empty() { continue; }
            if Self::profile_file_available(profile) {
                linked.insert(profile.vault_id.clone());
            } else {
                unlinked.insert(profile.vault_id.clone(), UnlinkedVault {
                    id: profile.vault_id.clone(),
                    name: file_name(Path::new(&profile.vault_path)),
                    path: PathBuf::from(&profile.vault_path),
                });
            }
        }
        unlinked.retain(|id, _| !linked.contains(id));
        unlinked.into_values().collect()
    }

    fn process_vault_deletion(&mut self, ctx: &egui::Context) {
        if self.cloud_jobs_running() {
            return;
        }
        if let Some((target, password)) = self.delete_request.take() {
            if let Some(password) = password {
                let result = self.delete_settings_vault(target, Some(&password));
                self.finish_vault_deletion(result);
            } else {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    if let Err(error) = self.check_vault_deletion(&target) {
                        self.finish_vault_deletion(Err(error));
                        return;
                    }
                    let (sender, receiver) = std::sync::mpsc::channel();
                    let ctx = ctx.clone();
                    let keychain = crypto::device_archive_id().ok().flatten();
                    std::thread::spawn(move || {
                        let authorized = match keychain {
                            Some(id) => Some(secrets::load_keychain_archive(&id)
                                .and_then(|key| crypto::verify_archive_key(&key)).is_ok()),
                            #[cfg(target_os = "macos")]
                            None => secrets::confirm_vault_management("Permanently delete this vault"),
                            #[cfg(target_os = "linux")]
                            None => Some(false),
                        };
                        let _ = sender.send(authorized);
                        ctx.request_repaint();
                    });
                    self.delete_auth = Some((target, receiver));
                }
            }
        }
        if let Some((_, receiver)) = &self.delete_auth {
            use std::sync::mpsc::TryRecvError;
            match receiver.try_recv() {
                Ok(answer) => {
                    let (target, _) = self.delete_auth.take().expect("authentication was pending");
                    if !self.settings.open { return; }
                    match answer {
                        Some(true) => {
                            let result = self.delete_settings_vault(target, None);
                            self.finish_vault_deletion(result);
                        }
                        Some(false) if cfg!(target_os = "linux") => {
                            self.finish_vault_deletion(Err("Could not verify the key in the system keyring.".into()));
                        }
                        Some(false) => {}
                        None => {
                            self.delete_auth_unavailable = true;
                            let settings = self.settings_vault.as_mut().map_or(&mut self.settings, |worker| &mut worker.settings);
                            settings.delete_password = Some(String::new());
                            ctx.memory_mut(|memory| memory.request_focus(Id::new("delete-vault-password")));
                            self.finish_vault_deletion(Err("System authentication is unavailable. Enter the local master password.".into()));
                        }
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.delete_auth = None;
                    self.finish_vault_deletion(Err("System authentication did not complete.".into()));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
    }

    fn finish_vault_deletion(&mut self, result: Result<(), String>) {
        let settings = self.settings_vault.as_mut().map_or(&mut self.settings, |worker| &mut worker.settings);
        match result {
            Ok(()) => {
                settings.selected_unlinked = None;
                settings.delete_password = None;
                settings.delete_error = None;
            }
            Err(error) => settings.delete_error = Some(error),
        }
    }

    fn incompatible_vault_file(path: &Path) -> bool {
        path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
            && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
            && storage::read_bytes(path).is_ok_and(|bytes| !crypto::looks_like_vault(&bytes))
    }

    fn check_vault_deletion(&self, _target: &VaultDeletionTarget) -> Result<(), String> {
        if self.demo || self.screen != Screen::Unlocked || self.mode != Mode::View || self.cloud_jobs_running() {
            return Err("Unlock Sifra and finish editing and cloud sync before deleting.".into());
        }
        Ok(())
    }

    fn delete_settings_vault(&mut self, target: VaultDeletionTarget, password: Option<&str>) -> Result<(), String> {
        self.check_vault_deletion(&target)?;
        if let Some(password) = password { crypto::verify_password(password)?; }
        if let VaultDeletionTarget::Unlinked { path, identity } = &target {
            if password.is_none() && !self.uses_keychain() { return Err("Enter the local master password.".into()); }
            if !self.unlinked_settings_vaults().iter().any(|item| &item.id == identity && &item.path == path) {
                return Err("The selected vault changed. Reopen Settings before deleting.".into());
            }
            let mut profiles = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults);
            let profile = profiles.clone()
                .find(|profile| &profile.vault_id == identity && Path::new(&profile.vault_path) == path)
                .ok_or("The selected vault changed.")?.clone();
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    if !metadata.is_file()
                        || profiles.clone().any(|profile| &profile.vault_id != identity && Path::new(&profile.vault_path) == path)
                        || !std::fs::read(path).is_ok_and(|bytes| bytes.starts_with(b"SIFR1BOX"))
                    {
                        return Err("Sifra could not verify the vault at this path. Check the file before deleting it.".into());
                    }
                    std::fs::remove_file(path).map_err(|error| format!("Could not delete the vault file: {error}"))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("Could not check the vault file: {error}")),
            }
            if !profiles.any(|profile| &profile.vault_id == identity && Path::new(&profile.vault_path) != path) {
                self.remove_saved_vault_password(identity, true)?;
                let _ = crate::trash::clear_vault(identity);
            }
            self.forget_deleted_vault_profile(&profile, path);
            self.config.unlinked_vault_paths.retain(|candidate| Path::new(candidate) != path);
            if self.vault_path == *path && self.vault.is_some() {
                self.lock();
                self.select_locked_display_vault();
            }
            return storage::save_config(&self.config);
        }
        let VaultDeletionTarget::Linked { path, identity } = target else { unreachable!() };
        let profile = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .find(|profile| Path::new(&profile.vault_path) == path && profile.vault_id == identity)
            .ok_or("The selected vault changed.")?.clone();
        if self.open_managed_vault(&path, &profile.managed_id).is_err() {
            return Err("The selected file changed. Reopen Settings before deleting.".into());
        }
        std::fs::remove_file(&path).map_err(|error| format!("Could not delete the vault file: {error}"))?;
        self.forget_deleted_vault_profile(&profile, &path);
        let _ = crate::trash::clear_vault(&identity);
        let _ = self.remove_saved_vault_password(&identity, false);
        if self.vault_path == path {
            self.key = None;
            self.known_mtime = None;
            self.lock();
            self.select_locked_display_vault();
        }
        self.settings_vault = None;
        self.settings_selection = None;
        storage::save_config(&self.config)
    }

    fn forget_deleted_vault_profile(&mut self, profile: &storage::VaultProfile, path: &Path) {
        cloud::disconnect(&profile.cloud);
        let same_registration = |item: &storage::VaultProfile| {
            item.managed_id == profile.managed_id && item.vault_id == profile.vault_id
        };
        let another_uses_path = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .any(|item| Path::new(&item.vault_path) == path && !same_registration(item));
        if !another_uses_path {
            let _ = std::fs::remove_file(storage::sync_baseline_path(path));
            #[cfg(target_os = "macos")]
            let _ = secrets::biometric_delete(path);
        }
        if same_registration(&self.config.vault) {
            self.config.vault = storage::VaultProfile::default();
        }
        self.config.recent_vaults.retain(|item| !same_registration(item));
        if matches!(&self.config.vault_browser_selection, VaultBrowserSelection::Managed(id) if id == &profile.managed_id) {
            self.config.vault_browser_selection = VaultBrowserSelection::Last;
        }
        self.other_entries.remove(path);
    }

    fn check_unique_vault(&self, path: &Path, vault_id: &str) -> Result<(), String> {
        let duplicate = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .any(|profile| profile.vault_id == vault_id && Path::new(&profile.vault_path) != path);
        if duplicate { Err("This vault is already linked on this device.".into()) } else { Ok(()) }
    }

    fn open_linked_bytes(&self, bytes: &[u8], words: &str) -> Result<(Vault, [u8; 32], [u8; 16]), String> {
        let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        crypto::open_with_archive_key(bytes, key, Some(words))
    }

    fn switch_managed_vault(&mut self, path: PathBuf, id: &str) -> Result<(), String> {
        if self.cloud_foreground || self.pending_remote.is_some() {
            return Err("Finish the current cloud operation before switching vaults.".into());
        }
        if self.mode != Mode::View {
            return Err("Finish editing before switching vaults.".into());
        }
        let showing_target = self.settings_vault.as_ref().is_some_and(|worker| worker.vault_path == path);
        if showing_target && self.settings_vault.as_ref().is_some_and(|worker| worker.cloud_foreground) {
            return Err("Finish the current cloud operation for this vault first.".into());
        }
        let (vault, key, salt) = self.open_managed_vault(&path, id)?;
        let target_worker = if showing_target {
            self.settings_vault.take().filter(|worker| worker.cloud_busy || worker.pending_remote.is_some())
        } else {
            self.syncing_settings_vaults.remove(&path)
        };
        if self.cloud_busy {
            let current_path = self.vault_path.clone();
            let mut worker = SettingsVault::new(current_path.clone(), vault.clone(), key, salt);
            worker.exchange(self);
            worker.settings.clear_vault_forms();
            self.syncing_settings_vaults.insert(current_path, worker);
        }
        self.activate_vault_path(path);
        self.finish_unlock(vault, key, salt);
        if let Some(mut worker) = target_worker {
            worker.selected.clone_from(&self.selected);
            worker.exchange(self);
        } else {
            self.start_unlock_sync();
        }
        self.mobile_state.detail_open = false;
        Ok(())
    }

    fn open_managed_vault(&self, path: &Path, id: &str) -> Result<(Vault, [u8; 32], [u8; 16]), String> {
        let archive = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        self.open_managed_vault_with_key(path, id, archive)
    }

    fn open_managed_vault_with_key(&self, path: &Path, id: &str, archive: &[u8; 32]) -> Result<(Vault, [u8; 32], [u8; 16]), String> {
        let bytes = storage::read_bytes(path)
            .map_err(|error| format!("{error} ({})", storage::pretty_path(path)))?;
        let expected = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .find(|profile| profile.managed_id == id && Path::new(&profile.vault_path) == path)
            .map(|profile| profile.vault_id.as_str()).ok_or("This vault is unavailable.")?;
        if crypto::vault_id(&bytes) != Some(expected) {
            return Err("A different vault occupies this path. Link the file again from Settings.".into());
        }
        crypto::open_with_archive_key(&bytes, archive, None)
    }

    fn vault_profiles(&self) -> Vec<(PathBuf, String)> {
        let mut profiles: Vec<_> = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .filter(|profile| !profile.vault_path.is_empty())
            .map(|profile| (PathBuf::from(&profile.vault_path), profile.managed_id.clone()))
            .filter(|(path, _)| path.is_file())
            .collect();
        profiles.sort_by_cached_key(|(path, _)| self.vault_name(path).to_lowercase());
        profiles
    }

    fn open_browsing_vault(&mut self, path: PathBuf) -> Result<(), String> {
        if path == self.vault_path { return Ok(()); }
        let (_, id) = self.vault_profiles().into_iter().find(|(candidate, _)| candidate == &path)
            .ok_or("This vault is unavailable.")?;
        let previous_path = self.vault_path.clone();
        let keep_view = self.all_vaults || self.view == View::PasswordAudit;
        let previous_entries = keep_view.then(|| self.vault.as_ref().map(|vault| vault.entries.clone())).flatten();
        let view = self.view.clone();
        let search = self.search.clone();
        self.switch_managed_vault(path, &id)?;
        if keep_view {
            if let Some(entries) = previous_entries { self.other_entries.insert(previous_path, entries); }
            self.view = view;
            self.search = search;
        }
        Ok(())
    }

    fn choose_vault(&mut self, path: Option<PathBuf>) -> Result<(), String> {
        let show_trash = self.view == View::Trash;
        self.show_vault_selection(path)?;
        if show_trash { self.open_trash(); }
        self.audit_scope = None;
        self.audited_detail = None;
        self.config.vault_browser_selection = if self.all_vaults {
            VaultBrowserSelection::All
        } else {
            VaultBrowserSelection::Managed(self.config.vault.managed_id.clone())
        };
        self.save_config_quiet();
        Ok(())
    }

    fn restore_vault_selection(&mut self) -> Result<(), String> {
        match &self.config.vault_browser_selection {
            VaultBrowserSelection::Last => Ok(()),
            VaultBrowserSelection::All => self.show_vault_selection(None),
            VaultBrowserSelection::Managed(saved_id) => {
                if let Some((path, _)) = self.vault_profiles().into_iter().find(|(_, id)| id == saved_id) {
                    self.show_vault_selection(Some(path))?;
                }
                Ok(())
            }
        }
    }

    fn show_vault_selection(&mut self, path: Option<PathBuf>) -> Result<(), String> {
        if self.mode != Mode::View { return Err("Finish editing before switching vaults.".into()); }
        if let Some(path) = path {
            self.open_browsing_vault(path)?;
            self.all_vaults = false;
            self.other_entries.clear();
        } else {
            self.all_vaults = true;
            let mut entries = std::collections::BTreeMap::new();
            let mut unavailable = Vec::new();
            for (path, id) in self.vault_profiles() {
                if path == self.vault_path { continue; }
                match self.open_managed_vault(&path, &id) {
                    Ok((vault, _, _)) => { entries.insert(path, vault.entries); }
                    Err(_) => unavailable.push(file_name(&path)),
                }
            }
            self.other_entries = entries;
            self.selected = None;
            if !unavailable.is_empty() {
                self.toast(format!("Could not open {}", unavailable.join(", ")), ToastKind::Info);
            }
        }
        self.view = View::All;
        self.search.clear();
        self.mobile_state.detail_open = false;
        Ok(())
    }

    fn vault_name(&self, path: &Path) -> String {
        std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .find(|profile| Path::new(&profile.vault_path) == path)
            .map_or_else(|| vault_display_name(path), configured_vault_name)
    }

    fn rename_current_vault(&mut self, name: &str) -> Result<(), String> {
        let name = vault_file_stem(name)?;
        if self.demo || self.vault.is_none() || self.config.vault.vault_id.is_empty() {
            return Err("Unlock the selected vault first.".into());
        }
        if self.cloud_busy || self.cloud_foreground || self.pending_remote.is_some() {
            return Err("Finish the current cloud operation before renaming the vault.".into());
        }
        let old_path = self.vault_path.clone();
        let folder = old_path.parent().ok_or("The vault has no folder.")?;
        let new_path = folder.join(format!("{name}.vault"));
        if new_path == old_path {
            self.config.vault.display_name = Some(name.to_owned());
            storage::save_config(&self.config)?;
            return Ok(());
        }
        let same_file = new_path.exists()
            && std::fs::canonicalize(&new_path).ok() == std::fs::canonicalize(&old_path).ok();
        if (new_path.exists() && !same_file) || self.config.remembers(&new_path) {
            return Err("A vault with that name already exists.".into());
        }

        self.save_vault_local()?;
        let bytes = storage::read_bytes(&old_path)?;
        if crypto::vault_identity_token(&bytes) != self.salt {
            return Err("The local vault changed before it could be renamed. Reload it and try again.".into());
        }
        std::fs::rename(&old_path, &new_path)
            .map_err(|error| format!("Could not rename the vault file: {error}"))?;
        storage::move_sync_baseline(&old_path, &new_path);
        self.adopt_current_vault_path(&old_path, new_path, Some(name.to_owned()));
        storage::save_config(&self.config)?;
        self.toast("Vault renamed.", ToastKind::Good);
        Ok(())
    }

    /// Point the open vault and its profile at the renamed file.
    fn adopt_current_vault_path(&mut self, old_path: &Path, new_path: PathBuf, display_name: Option<String>) {
        let mut profile = self.config.vault.clone();
        profile.vault_path = new_path.to_string_lossy().into_owned();
        if let Some(display_name) = display_name {
            profile.display_name = Some(display_name);
        }
        self.config.recent_vaults.retain(|item| item.vault_path != old_path.to_string_lossy());
        self.config.vault = profile;
        if self.settings_selection.as_deref() == Some(old_path) {
            self.settings_selection = Some(new_path.clone());
        }
        self.vault_path = new_path.clone();
        self.other_entries.remove(old_path);
        self.known_mtime = storage::modified(&new_path);
        self.save_config_quiet();
    }

    fn draw_vault_picker(&self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let scoped = self.audit_scope.as_ref().filter(|_| self.view == View::PasswordAudit).unwrap_or(&self.vault_path);
        let label = if self.all_vaults { "All vaults".into() } else { self.vault_name(scoped) };
        let button = theme::icon_button(
            ui, Icon::Safe, &format!("Choose vault · {label}"), SIDEBAR_ACTION_SIZE, theme::c_dim(),
        );
        egui::Popup::menu(&button).show(|ui| {
            let vaults: Vec<_> = self.vault_profiles().into_iter().map(|(path, _)| {
                let name = self.vault_name(&path);
                (path, name)
            }).collect();
            let font = egui::TextStyle::Body.resolve(ui.style());
            let width = vaults.iter().map(|(_, name)| {
                ui.painter().layout_no_wrap(name.clone(), font.clone(), theme::c_text()).size().x
                    + 2.0 * ui.spacing().button_padding.x
            }).fold(112.0_f32, f32::max);
            ui.set_width(width.min((ui.ctx().content_rect().width() - 24.0).clamp(112.0, 360.0)));
            for (path, name) in vaults {
                if ui.add(egui::Button::selectable(!self.all_vaults && &path == scoped, name.as_str()).truncate())
                    .on_hover_text(format!("{name}\n{}", storage::pretty_path(&path))).clicked()
                {
                    actions.push(Action::ChooseVault(Some(path)));
                    ui.close();
                }
            }
            ui.separator();
            if ui.selectable_label(self.all_vaults, "All vaults").clicked() {
                actions.push(Action::ChooseVault(None));
                ui.close();
            }
            if self.mobile {
                ui.separator();
                if ui.button("Trash").clicked() {
                    actions.push(Action::OpenTrash);
                    ui.close();
                }
            }
        });
    }

    fn register_managed_vault(&mut self, form: &ManagedVaultForm) -> Result<Option<EntryImportResult>, String> {
        if self.local_archive_key.is_none() || self.demo {
            return Err("Unlock Sifra before linking another vault.".into());
        }
        let name_only = form.create && form.path.trim().is_empty();
        let vault_name = (name_only || form.import_source.is_some())
            .then(|| vault_file_stem(&form.name)).transpose()?;
        let path = if let Some(name) = vault_name.filter(|_| name_only) {
            let filename = format!("{name}.vault");
            storage::default_vault_path().with_file_name(filename)
        } else {
            if form.path.trim().is_empty() {
                return Err("Enter a vault path and password.".into());
            }
            storage::resolve_vault_path(&form.path)
        };
        let path = storage::normalize_path(&path);
        let profile = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .find(|profile| profile.vault_path == path.to_string_lossy());
        let (vault, import_notice) = if form.create {
            if path.exists() || (name_only && profile.is_some()) {
                return Err("A vault with this name already exists.".into());
            }
            let (vault, notice) = if let Some(source) = &form.import_source {
                let (vault, summary) = crate::entry_import::read(&storage::expand_tilde(source))?;
                (vault, Some(summary.report()))
            } else {
                (Vault::empty(), None)
            };
            let key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
            let recovery = form.recovery.secret()?;
            let bytes = crypto::create_protected_with_archive_key(&vault, key, Some(&recovery))?;
            if let Err(error) = storage::create_vault_file(&path, &bytes) {
                let _ = crypto::remove_key_with_archive_key(&vault.vault_id, key);
                return Err(error);
            }
            (vault, notice)
        } else {
            let (vault, _, _) = self.open_linked_bytes(&storage::read_bytes(&path)?, &form.password)?;
            (vault, None)
        };
        let id = profile.filter(|profile| profile.vault_id == vault.vault_id)
            .map(|profile| profile.managed_id.clone())
            .unwrap_or_else(crate::model::new_uuid);
        self.check_unique_vault(&path, &vault.vault_id)?;
        let profile = storage::VaultProfile {
            managed_id: id,
            vault_id: vault.vault_id.clone(),
            vault_path: path.to_string_lossy().into_owned(),
            display_name: vault_name.map(str::to_owned),
            ..Default::default()
        };
        let mut config = self.config.clone();
        if let Some(existing) = std::iter::once(&mut config.vault).chain(&mut config.recent_vaults)
            .find(|existing| existing.vault_path == profile.vault_path)
        {
            if form.create || existing.vault_id != profile.vault_id {
                *existing = profile;
            } else {
                existing.managed_id = profile.managed_id;
            }
        } else {
            config.recent_vaults.push(profile);
        }
        if let Err(error) = storage::save_config(&config) {
            if form.create && std::fs::remove_file(&path).is_ok() {
                if let Some(key) = &self.local_archive_key {
                    let _ = crypto::remove_key_with_archive_key(&vault.vault_id, key);
                }
            }
            return Err(error);
        }
        self.config = config;
        let imported = import_notice.map(|report| EntryImportResult {
            report,
            origins: Self::imported_website_origins(&vault),
        });
        if self.all_vaults {
            self.other_entries.insert(path, vault.entries);
        }
        Ok(imported)
    }

    fn imported_website_origins(vault: &Vault) -> Arc<[url::Url]> {
        Self::website_origins(vault)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter().collect()
    }

    fn website_origins(vault: &Vault) -> impl Iterator<Item = url::Url> + '_ {
        vault.entries.iter().filter_map(|entry| entry.main_website().and_then(crate::favicon::origin))
    }

    fn all_website_icon_origins(&self) -> Vec<url::Url> {
        let mut origins: std::collections::BTreeSet<_> = self.vault.iter()
            .flat_map(Self::website_origins).collect();
        for (path, id) in self.vault_profiles() {
            if path != self.vault_path {
                if let Ok((vault, _, _)) = self.open_managed_vault(&path, &id) {
                    origins.extend(Self::website_origins(&vault));
                }
            }
        }
        origins.into_iter().collect()
    }

    fn offer_cloud_vault_icons(&mut self, origins: Arc<[url::Url]>) {
        if origins.is_empty() { return; }
        if let Some(ConfirmDialog { action: ConfirmAction::DownloadImportedIcons { origins: pending, report }, .. }) = &mut self.confirm {
            if report.is_empty() {
                *pending = pending.iter().chain(origins.iter()).cloned()
                    .collect::<std::collections::BTreeSet<_>>().into_iter().collect();
                return;
            }
        }
        self.offer_imported_icons("Download website icons?", "This contacts the linked websites.", origins, Arc::default());
    }

    fn offer_imported_icons(&mut self, title: &str, question: &str, origins: Arc<[url::Url]>, report: Arc<[String]>) {
        let mut body = question.to_owned();
        if !self.config.website_icons {
            body.push_str(" This also enables website icons for future opens and saves.");
        }
        self.confirm = Some(ConfirmDialog {
            title: title.into(),
            body,
            action: ConfirmAction::DownloadImportedIcons { origins, report },
            target: String::new(),
        });
    }

    fn settings_profile_by_identity(&self, identity: &str) -> Option<&storage::VaultProfile> {
        std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
            .find(|profile| profile.vault_id == identity)
    }

    fn settings_vault_navigation(&mut self, ui: &mut egui::Ui, unlinked: &[UnlinkedVault]) {
        let busy = self.cloud_foreground;
        if self.settings.selected_unlinked.as_ref().is_some_and(|id| !unlinked.iter().any(|vault| &vault.id == id)) {
            self.settings.selected_unlinked = None;
            self.settings.delete_password = None;
        }
        ui.add_enabled_ui(!busy, |ui| {
            for (path, _) in self.vault_profiles() {
                let profile = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults)
                    .find(|profile| Path::new(&profile.vault_path) == path);
                if profile.is_some_and(|p| unlinked.iter().any(|vault| vault.id == p.vault_id)) { continue; }
                let selected = self.settings_tab == SettingsTab::Vault && self.settings.selected_unlinked.is_none() && path == self.vault_path;
                let name = self.vault_name(&path);
                let provider = profile.map_or(cloud::Provider::Local, |profile| profile.cloud.provider);
                if Self::settings_nav_row(ui, &name, Some(Self::settings_storage_label(provider)), Icon::Safe, selected)
                    .on_hover_text(&name).clicked()
                {
                    self.settings_tab = SettingsTab::Vault;
                    if !selected {
                        self.settings.clear_vault_forms();
                        self.settings.selected_unlinked = None;
                        self.settings.vault_error = None;
                        self.settings_target = Some(path);
                    }
                }
            }
            for vault in unlinked {
                let profile = self.settings_profile_by_identity(&vault.id);
                let (label, storage) = profile.map_or_else(
                    || (vault.name.clone(), "Unlinked".to_owned()),
                    |profile| (
                        configured_vault_name(profile),
                        format!("{} · Unlinked", Self::settings_storage_label(profile.cloud.provider)),
                    ),
                );
                let selected = self.settings_tab == SettingsTab::Vault && self.settings.selected_unlinked.as_ref() == Some(&vault.id);
                if Self::settings_nav_row(ui, &label, Some(&storage), Icon::Link, selected).on_hover_text(&label).clicked() && !selected {
                    self.settings_tab = SettingsTab::Vault;
                    self.settings.clear_vault_forms();
                    self.settings.selected_unlinked = Some(vault.id.clone());
                    self.settings.vault_error = None;
                }
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        ui.add_enabled_ui(!busy, |ui| {
            if button_with_icon(ui, "Create vault", Some(Icon::Plus), ButtonTone::Secondary) {
                self.settings_tab = SettingsTab::Vault;
                self.settings.cloud_import_form = None;
                self.settings.vault_error = None;
                self.settings.vault_notice = None;
                self.settings.vault_form = Some(ManagedVaultForm { create: true, ..Default::default() });
            }
            let can_rename = self.settings_tab == SettingsTab::Vault && self.settings.selected_unlinked.is_none()
                && self.vault.is_some() && self.settings_target.is_none();
            if can_rename && ui.add_enabled_ui(!self.cloud_busy && self.pending_remote.is_none(), |ui| {
                button_with_icon(ui, "Rename vault", Some(Icon::Edit), ButtonTone::Secondary)
            }).inner {
                self.settings.rename_vault = Some(self.vault_name(&self.vault_path));
                self.settings.rename_error = None;
                ui.memory_mut(|memory| memory.request_focus(Id::new("rename-vault-name")));
            }
            if button_with_icon(ui, "Open vault", Some(Icon::Folder), ButtonTone::Secondary) {
                self.settings_tab = SettingsTab::Vault;
                self.settings.vault_form = None;
                self.settings.vault_error = None;
                self.settings.vault_notice = None;
                self.settings.cloud_import_form = Some(CloudImportForm::new(cloud::Provider::Local));
            }
        });
        ui.add_enabled_ui(!busy, |ui| {
            if button_with_icon(ui, "Import from other apps", Some(Icon::ArrowRight), ButtonTone::Secondary) {
                self.settings_tab = SettingsTab::Vault;
                self.settings.clear_vault_forms();
                self.settings.vault_error = None;
                self.settings.vault_notice = None;
                self.settings.showing_import_formats = true;
            }
        });
    }

    fn draw_cloud_open_form(&mut self, ui: &mut egui::Ui, restoring_primary: bool) {
        if self.pairing_panel.as_ref().is_some_and(|panel| panel.cloud_import.is_some()) { return; }
        let Some(mut form) = self.settings.cloud_import_form.take() else { return; };
        if let Some(mut download) = form.download.take() {
            let batch_count = form.additional_downloads.len() + 1;
            let mut use_words = false;
            let mut pair = false;
            let mut go_back = false;
            let modal = form_modal(ui.ctx(), "downloaded-cloud-vault").show(ui.ctx(), |ui| {
                set_form_width(ui, 520.0);
                let heading = if batch_count > 1 { format!("Restore {batch_count} vaults") }
                    else { format!("Open {}", file_name(&download.path)) };
                go_back = form_header(ui, &heading, "Back", true);
                if go_back { return; }
                if form.recovering {
                    if batch_count > 1 {
                        ui.label("Restore vaults with different Recovery Words individually.");
                    }
                    recovery_words_input(ui, "Recovery Words", &mut form.password, "open-cloud-words");
                    if download.primary && !self.keychain_choice(ui) {
                        settings_text(ui, "Local master password", &mut self.onboarding.password, "cloud-local-password", true);
                        if !crypto::archive_exists().unwrap_or(true) {
                            settings_text(ui, "Confirm local master password", &mut self.onboarding.confirm, "cloud-local-password-confirm", true);
                        }
                    }
                    use_words = form_actions(ui, |ui| ui.add_enabled_ui(!form.password.trim().is_empty(), |ui| {
                        button_with_icon(ui, "Open with Recovery Words", Some(Icon::Lock), ButtonTone::Primary)
                    }).inner);
                } else {
                    form_actions(ui, |ui| {
                        if button_with_icon(ui, "Use Recovery Words", Some(Icon::Key), ButtonTone::Primary) {
                            self.onboarding.define_recovery_password = false;
                            form.recovering = true;
                        }
                        pair = button_with_icon(ui, "Get access from another device", Some(Icon::External), ButtonTone::Secondary);
                    });
                }
                if let Some(error) = &self.settings.vault_error { error_line(ui, error); }
            });
            let mut back = go_back || modal_escape(&modal);
            if back && form.recovering && batch_count == 1 {
                back = false;
                form.recovering = false;
                form.password.zeroize();
                self.onboarding.password.zeroize();
                self.onboarding.confirm.zeroize();
                self.settings.vault_error = None;
            }
            if use_words && batch_count > 1 {
                match self.restore_cloud_batch(&mut download, &mut form.additional_downloads, &form.password) {
                    Ok(()) => return,
                    Err((0, error)) => self.settings.vault_error = Some(error),
                    Err((count, error)) => {
                        self.toast(format!("Restored {count} of {batch_count} vaults. {error}"), ToastKind::Bad);
                        return;
                    }
                }
            } else if use_words {
                let result = if download.primary {
                    self.restore_cloud_with_words(&mut download, &form.password)
                } else {
                    self.open_linked_bytes(&download.remote.bytes, &form.password)
                        .and_then(|(vault, _, salt)| self.save_cloud_import(&mut download, vault, salt))
                };
                match result {
                    Ok(()) => return,
                    Err(error) => self.settings.vault_error = Some(error),
                }
            }
            if pair {
                match crate::pairing::Pairing::start_with_profile(&download.remote.bytes, 0, self.config.hybrid_pairing) {
                    Ok(receiver) => {
                        self.onboarding.password.zeroize();
                        self.onboarding.confirm.zeroize();
                        form.password.zeroize();
                        self.show_pairing(Some(receiver), None, None, Some(download));
                        self.settings.cloud_import_form = Some(form);
                        return;
                    }
                    Err(error) => self.settings.vault_error = Some(error),
                }
            }
            if !back {
                form.download = Some(download);
            } else {
                form.recovering = false;
                form.additional_downloads.clear();
                form.password.zeroize();
                self.onboarding.password.zeroize();
                self.onboarding.confirm.zeroize();
                self.settings.vault_error = None;
            }
            self.settings.cloud_import_form = Some(form);
            return;
        }
        let busy = self.cloud_foreground;
        let mut open = false;
        let mut pick_local = false;
        let mut browse = false;
        let mut dropbox_next = None;
        let mut join_icloud = None;
        let mut delete_icloud = None;
        let mut cancel_icloud_delete = false;
        let mut cancel = false;
        let mut go_back = false;
        let choosing_folder = form.choosing_dropbox_folder();
        let folder_list = form.catalog.as_ref().is_some_and(|catalog| {
            matches!(form.config.provider, cloud::Provider::S3 | cloud::Provider::ICloud)
                || catalog.connection.dropbox_folder.is_some()
        });
        let mut controls = |ui: &mut egui::Ui| {
            ui.spacing_mut().item_spacing.y = 9.0;
            if let Some(target) = &form.icloud_delete {
                cancel_icloud_delete = form_header(ui, "Delete vault from iCloud?", "Cancel", true);
                ui.label(format!("“{}” will be permanently deleted from iCloud and any sharing will end. Copies on devices are kept.", target.remote_name));
                if form_actions(ui, |ui| {
                    button_with_icon(ui, "Delete from iCloud", Some(Icon::Trash), ButtonTone::Danger)
                }) {
                    delete_icloud = Some(target.clone());
                }
                return;
            }
            let returning = folder_list || choosing_folder;
            go_back = form_header(ui, "Open vault", if returning { "Back" } else { "Cancel" }, !busy);
            if go_back { return; }
            if let Some(error) = &self.settings.vault_error { error_line(ui, error); }
            if busy && !self.draw_browser_cancel(ui) {
                ui.horizontal(|ui| {
                    ui.spinner();
                    if let Some(message) = &self.settings.vault_notice { ui.label(message); }
                });
            }
            ui.add_enabled_ui(!busy, |ui| {
                if choosing_folder {
                    dropbox_next = form.dropbox_picker.show(ui, restoring_primary, Some(&mut form.selection));
                    if form.dropbox_picker.selected_catalog().is_some_and(|catalog| !catalog.files.is_empty()) {
                        open = form_actions(ui, |ui| ui.add_enabled_ui(!form.selection.is_empty(), |ui| {
                            button_with_icon(ui, "Download", Some(Icon::Cloud), ButtonTone::Primary)
                        }).inner);
                    }
                    return;
                }
                let previous = form.config.provider;
                ui.add_enabled_ui(form.pending_backup.is_none(), |ui| {
                    form_setting_row(ui, "Location", |ui| {
                        egui::ComboBox::from_id_salt("open-vault-provider")
                            .width(ui.available_width())
                            .selected_text(if previous == cloud::Provider::Local { "This device" } else { previous.label() })
                            .show_ui(ui, |ui| {
                                for provider in cloud::Provider::all() {
                                    let title = if provider == cloud::Provider::Local { "This device" } else { provider.label() };
                                    ui.selectable_value(&mut form.config.provider, provider, title);
                                }
                            });
                    });
                });
                if form.config.provider != previous {
                    form.clear_catalog();
                    form.icloud_invite = None;
                    form.password.clear();
                    self.settings.vault_error = None;
                    self.settings.vault_notice = None;
                }
                if form.config.provider == cloud::Provider::Local {
                    if restoring_primary && !HAS_NATIVE_PICKER {
                        settings_text(ui, "Vault file", &mut self.onboarding.existing_path, "existing-path", false);
                    }
                    pick_local = form_actions(ui, |ui| button_with_icon(ui, "Choose file", Some(Icon::Folder), ButtonTone::Primary));
                } else if form.config.provider == cloud::Provider::S3 && form.catalog.is_none() {
                    let mut draw_fields = |ui: &mut egui::Ui| {
                        let s3 = &mut form.config.s3;
                        s3_provider_fields(ui, "open-s3", &mut form.s3_custom, &mut s3.endpoint, &mut s3.region);
                        form_pair(ui,
                            |ui| settings_text(ui, "Bucket", &mut s3.bucket, "open-s3-bucket", false),
                            |ui| settings_text(ui, "Folder (prefix)", &mut s3.key, "open-s3-prefix", false));
                        form_pair(ui,
                            |ui| settings_text(ui, "Access key ID", &mut form.keys.access_key, "open-s3-access", false),
                            |ui| settings_text(ui, "Secret key", &mut form.keys.secret_key, "open-s3-secret", true));
                        settings_text(ui, "Session token (optional)", &mut form.keys.session_token, "open-s3-session", true);
                        theme::checkbox(ui, &mut s3.path_style, "Use path-style addressing");
                    };
                    if restoring_primary {
                        draw_fields(ui);
                    } else {
                        egui::ScrollArea::vertical().id_salt("open-s3-fields")
                            .max_height((ui.ctx().content_rect().height() - 230.0).max(120.0))
                            .show(ui, draw_fields);
                    }
                    browse |= form_actions(ui, |ui| button_with_icon(ui, "List vaults", Some(Icon::Cloud), ButtonTone::Primary));
                } else if form.config.provider == cloud::Provider::Dropbox && form.catalog.is_none() {
                    if form.pending_backup.is_none() {
                        let mut full = form.config.dropbox_folder.is_some();
                        form_setting_row(ui, "Dropbox access*", |ui| dropbox_access_dropdown(ui, "open-dropbox-access", &mut full));
                        form.config.dropbox_folder = full.then(String::new);
                    }
                    let label = if form.config.dropbox_folder.is_some() && form.pending_backup.is_none() {
                        "Choose Dropbox folder"
                    } else { "List vaults" };
                    if form.pending_backup.is_none() {
                        ui.add_space(4.0);
                        dropbox_access_note(ui);
                    }
                    browse |= form_actions(ui, |ui| button_with_icon(ui, label, Some(Icon::Cloud), ButtonTone::Primary));
                }
                let icloud = form.config.provider == cloud::Provider::ICloud;
                if icloud && form.selection.is_empty() {
                    if let Some(url) = form.icloud_invite.as_mut() {
                        settings_text(ui, "iCloud invitation link", url, "icloud-invitation", false);
                    }
                }
                if let Some(catalog) = &form.catalog {
                    if catalog.files.is_empty() {
                        ui.label("No vault files found.");
                    } else {
                        Self::settings_group(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                                for (index, file) in catalog.files.iter().enumerate() {
                                    let mut selected = form.selection.contains(&index);
                                    if theme::checkbox(ui, &mut selected, &file.name).changed() {
                                        if selected {
                                            if catalog.connection.provider == cloud::Provider::ICloud { form.selection.clear(); }
                                            form.selection.insert(index);
                                        } else { form.selection.remove(&index); }
                                        form.password.clear();
                                        self.settings.vault_error = None;
                                    }
                                }
                            });
                        });
                    }
                }
                if icloud || form.catalog.is_some() {
                    let draw_actions = |ui: &mut egui::Ui| {
                        if let Some(catalog) = &form.catalog {
                            if !catalog.files.is_empty() {
                                open = ui.add_enabled_ui(!form.selection.is_empty(), |ui| {
                                    button_with_icon(ui, "Download", Some(Icon::Cloud), ButtonTone::Primary)
                                }).inner;
                            }
                            if form.config.provider != cloud::Provider::S3 && form.config.dropbox_folder.is_none() {
                                browse |= button_with_icon(ui, "Refresh list", Some(Icon::Cloud), ButtonTone::Secondary);
                            }
                        } else {
                            browse |= button_with_icon(ui, "List vaults", Some(Icon::Cloud), ButtonTone::Primary);
                        }
                    };
                    if icloud {
                        ui.separator();
                        ui.horizontal_wrapped(draw_actions);
                    } else {
                        form_actions(ui, draw_actions);
                    }
                }
                if icloud && form.pending_backup.is_none() {
                    ui.horizontal_wrapped(|ui| {
                        if ui.add_enabled_ui(form.selection.is_empty(), |ui| {
                            button_with_icon(ui, "Join shared vault", Some(Icon::External), ButtonTone::Ghost)
                        }).inner {
                            form.icloud_invite = form.icloud_invite.is_none().then(String::new);
                        }
                        if let Some(url) = form.icloud_invite.as_ref().filter(|_| form.selection.is_empty()) {
                            if ui.add_enabled_ui(!url.trim().is_empty(), |ui| {
                                button_with_icon(ui, "Accept invitation", Some(Icon::Check), ButtonTone::Secondary)
                            }).inner {
                                join_icloud = Some(url.trim().to_owned());
                            }
                        }
                    });
                }
                if icloud && form.pending_backup.is_none() && !restoring_primary {
                    let target = form.catalog.as_ref().filter(|_| form.selection.len() == 1).and_then(|catalog| {
                        let file = catalog.files.get(*form.selection.first()?)?;
                        if !file.id.ends_with(':') || catalog.connection.account_id.is_empty() {
                            return None;
                        }
                        let mut target = catalog.connection.clone();
                        target.remote_file_id.clone_from(&file.id);
                        target.remote_name.clone_from(&file.name);
                        Some(target)
                    });
                    if ui.add_enabled_ui(target.is_some(), |ui| {
                        button_with_icon(ui, "Delete vault", Some(Icon::Trash), ButtonTone::Danger)
                    }).inner {
                        form.icloud_delete = target;
                    }
                }
            });
        };
        let escape = if restoring_primary {
            ui.scope(controls);
            ui.ctx().memory(|memory| memory.top_modal_layer().is_none())
                && !egui::Popup::is_any_open(ui.ctx())
                && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        } else {
            let modal = form_modal(ui.ctx(), "open-vault-source").show(ui.ctx(), |ui| {
                set_form_width(ui, if choosing_folder { 650.0 } else { 560.0 });
                controls(ui);
            });
            modal_escape(&modal)
        };
        if form.icloud_delete.is_some() && (cancel_icloud_delete || escape) {
            form.icloud_delete = None;
        } else if escape && busy {
            self.cancel_browser_sign_in();
        } else if go_back || escape {
            if folder_list {
                if let Some(catalog) = form.catalog.take().filter(|catalog| {
                    form.pending_backup.is_none() && catalog.connection.dropbox_folder.is_some()
                }) { form.dropbox_picker.insert(catalog); }
                form.selection.clear();
            } else if choosing_folder {
                form.clear_catalog();
            } else {
                cancel = true;
            }
            form.password.zeroize();
            self.settings.vault_error = None;
            self.settings.vault_notice = None;
        }
        if pick_local && restoring_primary {
            if HAS_NATIVE_PICKER {
                if let Some(path) = pick_vault_file() {
                    self.onboarding.error = self.select_vault_file(path).err();
                    cancel = self.onboarding.error.is_none();
                }
            } else {
                self.open_existing();
                cancel = self.onboarding.error.is_none();
            }
            if self.onboarding.error.is_some() {
                self.settings.vault_error = self.onboarding.error.clone();
            }
        } else if pick_local {
            let path = if HAS_NATIVE_PICKER { pick_vault_file().map(|path| storage::pretty_path(&path)) } else { Some(String::new()) };
            if let Some(path) = path {
                self.settings.vault_form = Some(ManagedVaultForm { path, ..Default::default() });
                cancel = true;
            }
        }
        if let (Some(next), Some(catalog)) = (dropbox_next, form.dropbox_picker.catalogs.get("")) {
            self.settings.vault_error = None;
            self.settings.vault_notice = Some("Loading Dropbox folder".into());
            self.queue_foreground_cloud_job(CloudJob::BrowseDropbox(catalog.connection.clone(), Some(next), false));
        }
        if let Some(url) = join_icloud {
            if let Err(error) = self.check_cloud_open(restoring_primary) {
                self.settings.vault_error = Some(error);
            } else {
                form.clear_catalog();
                self.settings.vault_error = None;
                self.settings.vault_notice = Some("Accepting iCloud invitation".into());
                self.queue_foreground_cloud_job(CloudJob::JoinICloud(form.config.clone(), url));
            }
        }
        if let Some(target) = delete_icloud {
            form.icloud_delete = None;
            match self.check_cloud_open(false) {
                Ok(()) => {
                    self.settings.vault_error = None;
                    self.settings.vault_notice = Some("Deleting vault from iCloud".into());
                    self.queue_foreground_cloud_job(CloudJob::DeleteICloudVault(target));
                }
                Err(error) => self.settings.vault_error = Some(error),
            }
        }
        if browse {
            if let Err(error) = self.list_cloud_vaults(&mut form, restoring_primary) { self.settings.vault_error = Some(error); }
        }
        if open {
            if let Err(error) = self.begin_cloud_open(&form, restoring_primary) {
                self.settings.vault_notice = None;
                self.settings.vault_error = Some(error);
            }
        }
        if cancel {
            if restoring_primary {
                self.onboarding.existing_mode = false;
                self.onboarding.restore_cloud = false;
                self.onboarding.error = None;
            }
            self.settings.vault_notice = None;
            self.settings.vault_error = None;
        } else {
            self.settings.cloud_import_form = Some(form);
            self.finish_cloud_requests();
        }
    }

    fn settings_vault_forms(&mut self, ui: &mut egui::Ui) {
        if self.settings.showing_import_formats {
            let modal = form_modal(ui.ctx(), "entry-import-formats").show(ui.ctx(), |ui| {
                set_form_width(ui, 460.0);
                let cancel = form_header(ui, "Import passwords", "Cancel", true);
                ui.label("Export an unencrypted file from your password manager in one of these formats. Sifra will import its entries into a new vault.");
                ui.label(theme::heading("Supported formats", 16.0));
                for format in [
                    "1Password (.1pux)", "Bitwarden (JSON)", "Apple Passwords (CSV)",
                    "NordPass (CSV)", "Keeper (JSON)", "Proton Pass (ZIP or CSV)",
                    "LastPass (CSV)", "Enpass (JSON)", "Password Safe (CSV)", "Sifra (JSON export)",
                ] {
                    ui.label(format);
                }
                let label = if HAS_NATIVE_PICKER { "Choose export file" } else { "Continue" };
                let proceed = form_actions(ui, |ui| {
                    button_with_icon(ui, label, Some(Icon::Folder), ButtonTone::Primary)
                });
                (cancel, proceed)
            });
            let (cancel, proceed) = modal.inner;
            if cancel || modal.should_close() {
                self.settings.showing_import_formats = false;
            } else if proceed {
                let source = if HAS_NATIVE_PICKER { pick_import_file() } else { Some(PathBuf::new()) };
                if let Some(source) = source {
                    self.settings.showing_import_formats = false;
                    let name = source.file_stem().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                    self.settings.vault_form = Some(ManagedVaultForm {
                        create: true,
                        import_source: Some(storage::pretty_path(&source)),
                        name,
                        ..Default::default()
                    });
                }
            }
            return;
        }
        let mut submitted = false;
        self.draw_cloud_open_form(ui, false);
        if let Some(importing) = self.settings.vault_form.as_ref().filter(|form| form.create)
            .map(|form| form.import_source.is_some())
        {
            let mut cancel = false;
            let mut actions = Vec::new();
            let (id, title, icon) = if importing {
                ("import-local-vault", "Import vault", Icon::Folder)
            } else {
                ("create-local-vault", "Create vault", Icon::Plus)
            };
            let modal = form_modal(ui.ctx(), id).show(ui.ctx(), |ui| {
                set_form_width(ui, if importing { 520.0 } else { 440.0 });
                cancel = form_header(ui, title, "Cancel", true);
                let form = self.settings.vault_form.as_mut().unwrap();
                if let Some(source) = &mut form.import_source {
                    settings_text(ui, "Export file path", source, "import-source", false);
                }
                settings_text(ui, "Vault name", &mut form.name, "new-local-vault-name", false);
                let pending = form.recovery.words.is_empty();
                if let Err(error) = form.recovery.show(ui, &form.name, &mut actions) {
                    self.settings.vault_error = Some(error);
                }
                if let Some(error) = &self.settings.vault_error { error_line(ui, error); }
                let enabled = !form.name.trim().is_empty() && (pending || form.recovery.saved)
                    && form.import_source.as_ref().is_none_or(|source| !source.trim().is_empty());
                if form_actions(ui, |ui| ui.add_enabled_ui(enabled, |ui| {
                    let label = if pending { "Continue" } else { title };
                    button_with_icon(ui, label, Some(icon), ButtonTone::Primary)
                }).inner) {
                    if pending {
                        match crate::vault_file::RecoverySecret::generate() {
                            Ok(secret) => {
                                form.recovery.words = secret.words();
                                self.settings.vault_error = None;
                            }
                            Err(error) => self.settings.vault_error = Some(error),
                        }
                    } else {
                        submitted = true;
                    }
                }
            });
            for action in actions { self.apply_action(action, ui.ctx()); }
            if submitted {
                self.submit_managed_vault();
            } else if cancel || modal_escape(&modal) {
                self.settings.vault_form = None;
                self.settings.vault_error = None;
            }
            return;
        }
        ui.scope(|ui| {
            if self.settings.vault_form.is_some() {
                Self::settings_group(ui, |ui| {
                    ui.label(theme::heading("Open local vault", 16.0));
                    submitted = self.draw_open_local_vault_form(ui);
                });
            }
            if let Some(error) = &self.settings.vault_error {
                error_line(ui, error);
            } else if let Some(notice) = &self.settings.vault_notice {
                ui.label(RichText::new(notice).color(theme::c_text()));
            }
        });
        if submitted { self.submit_managed_vault(); }
    }

    fn draw_open_local_vault_form(&mut self, ui: &mut egui::Ui) -> bool {
        let mut submitted = false;
        let mut pairing_path = None;
        if let Some(form) = &mut self.settings.vault_form {
            settings_text(ui, "Vault file path", &mut form.path, "managed-vault-path", false);
            if HAS_NATIVE_PICKER && button_with_icon(ui, "Choose file", Some(Icon::Folder), ButtonTone::Secondary) {
                if let Some(path) = pick_vault_file() {
                    form.path = storage::pretty_path(&path);
                }
            }
            recovery_words_input(ui, "Recovery Words (for a vault from another device)", &mut form.password, "managed-vault-password");
            if ui.add_enabled(!form.path.trim().is_empty(), egui::Button::new("Pair via QR")).clicked() {
                pairing_path = Some(storage::resolve_vault_path(&form.path));
            }
            let cancel = ui.horizontal(|ui| {
                submitted = button_with_icon(ui, "Open", Some(Icon::Folder), ButtonTone::Secondary);
                button_with_icon(ui, "Cancel", Some(Icon::X), ButtonTone::Secondary)
            }).inner;
            if cancel {
                self.settings.vault_form = None;
                self.settings.vault_error = None;
            }
        }
        if let Some(path) = pairing_path {
            if let Err(error) = self.begin_pairing_with_path(true, path) { self.settings.vault_error = Some(error); }
        }
        submitted
    }

    fn submit_managed_vault(&mut self) {
        if let Some(form) = self.settings.vault_form.take() {
            match self.register_managed_vault(&form) {
                Ok(imported) => {
                    self.settings.vault_error = None;
                    self.settings.vault_notice = imported.as_ref().map(|result| result.report.join(" "));
                    if let Some(result) = imported.filter(|result| !result.origins.is_empty()) {
                        self.offer_imported_icons(
                            "Import complete",
                            "Download website icons for the imported entries in the background? This contacts the linked websites.",
                            result.origins, result.report.into(),
                        );
                    }
                    let message = if form.import_source.is_some() { "Vault imported." }
                        else if form.create { "Vault created." }
                        else { "Vault linked." };
                    self.toast(message, ToastKind::Good);
                }
                Err(error) => {
                    self.settings.vault_error = Some(error);
                    self.settings.vault_form = Some(form);
                }
            }
        }
    }

    fn settings_export_card(&mut self, ui: &mut egui::Ui) {
        let mut destination = None;
        Self::settings_group(ui, |ui| {
            ui.label(theme::heading("Export", 16.0));
            let can_export = self.vault.is_some() && self.settings.selected_unlinked.is_none();
            ui.horizontal_wrapped(|ui| {
                for format in [ExportFormat::Vault, ExportFormat::Json] {
                    let icon = match format {
                        ExportFormat::Vault => Icon::Lock,
                        ExportFormat::Json => Icon::External,
                    };
                    if ui.add_enabled_ui(can_export, |ui| {
                        button_with_icon(ui, format.title(), Some(icon), ButtonTone::Secondary)
                    }).inner {
                        if HAS_NATIVE_PICKER {
                            let name = self.vault_name(&self.vault_path);
                            let filename = match format {
                                ExportFormat::Vault => format!("{name} - copy.vault"),
                                ExportFormat::Json => format!("{name}.json"),
                            };
                            destination = pick_export_file(format.title(), &filename, format.extension()).map(|path| (format, path));
                        } else {
                            self.settings.export_path = Some((format, String::new()));
                        }
                    }
                }
            });
            if let Some((format, mut path)) = self.settings.export_path.take() {
                let label = format!("Save .{} as", format.extension());
                settings_text(ui, &label, &mut path, "export-path", false);
                let mut cancelled = false;
                ui.horizontal(|ui| {
                    if ui.add_enabled_ui(!path.trim().is_empty(), |ui| {
                        button_with_icon(ui, "Export", Some(Icon::External), ButtonTone::Secondary)
                    }).inner {
                        destination = Some((format, storage::expand_tilde(path.trim())));
                    }
                    cancelled = button_with_icon(ui, "Cancel", Some(Icon::X), ButtonTone::Secondary);
                });
                if !cancelled { self.settings.export_path = Some((format, path)); }
            }
        });
        if let Some((format, destination)) = destination {
            match self.export_vault(format, &destination) {
                Ok(()) => {
                    self.settings.export_path = None;
                    let message = match format {
                        ExportFormat::Vault => "Encrypted vault exported.",
                        ExportFormat::Json => "JSON backup exported.",
                    };
                    self.toast(message, ToastKind::Good);
                }
                Err(error) => self.toast(error, ToastKind::Bad),
            }
        }
    }

    fn export_vault(&self, format: ExportFormat, destination: &Path) -> Result<(), String> {
        if !destination.extension().is_some_and(|extension| extension.eq_ignore_ascii_case(format.extension())) {
            return Err(format!("Choose a file name ending in .{}.", format.extension()));
        }
        let destination = storage::normalize_path(destination);
        if self.config.remembers(&destination)
            || destination == storage::normalize_path(&storage::config_path()) {
            return Err("Choose a separate location for the backup.".into());
        }
        if !HAS_NATIVE_PICKER && destination.exists() {
            return Err("Choose an unused file name for the backup.".into());
        }
        let vault = self.vault.as_ref().ok_or("Unlock the selected vault first.")?;
        let bytes = if self.demo && matches!(format, ExportFormat::Json) {
            crate::entry_import::export_json(vault)?
        } else {
            let bytes = storage::read_bytes(&self.vault_path)?;
            if crypto::vault_id(&bytes) != Some(vault.vault_id.as_str()) {
                return Err("The selected vault file changed. Reopen the vault before exporting.".into());
            }
            match format {
                ExportFormat::Vault => bytes,
                ExportFormat::Json => {
                    let key = self.key.ok_or("Unlock the selected vault first.")?;
                    crate::entry_import::export_json(&crypto::open_with_key(&bytes, &key)?)?
                }
            }
        };
        storage::write_bytes_atomic(&destination, &bytes)
    }

    fn draw_vault_deletion(&mut self, ui: &mut egui::Ui, selected: Option<&UnlinkedVault>) {
        let busy = self.cloud_foreground || self.delete_auth.is_some();
        let use_system = self.uses_keychain()
            || (cfg!(target_os = "macos") && selected.is_none() && !self.delete_auth_unavailable);
        let confirm_keyring = use_system && (cfg!(target_os = "linux") || selected.is_some());
        let target = || selected.map_or_else(
            || VaultDeletionTarget::Linked {
                path: self.vault_path.clone(),
                identity: self.config.vault.vault_id.clone(),
            },
            |vault| VaultDeletionTarget::Unlinked { path: vault.path.clone(), identity: vault.id.clone() },
        );

        ui.add_enabled_ui(!busy, |ui| {
            if button_with_icon(ui, "Delete vault", Some(Icon::Trash), ButtonTone::Danger) {
                self.settings.delete_error = None;
                if use_system && !confirm_keyring {
                    self.delete_request = Some((target(), None));
                } else {
                    self.settings.delete_password = Some(String::new());
                    if !confirm_keyring {
                        ui.memory_mut(|memory| memory.request_focus(Id::new("delete-vault-password")));
                    }
                }
            }
        });
        let warning = selected.map_or_else(|| VAULT_DELETION_WARNING.to_owned(), |vault| {
            format!("Permanently delete {} from this device? Cloud copies are kept.", vault.path.display())
        });
        ui.label(RichText::new(&warning).color(theme::c_dim()));
        if self.delete_auth.is_some() {
            ui.horizontal(|ui| { ui.spinner(); ui.label("Waiting for system authentication"); });
        }

        if let Some(mut password) = self.settings.delete_password.take() {
            let mut cancel = false;
            let modal = egui::Modal::new(Id::new("authorize-vault-deletion")).show(ui.ctx(), |ui| {
                ui.set_width(360.0);
                ui.label(theme::heading("Delete vault", 18.0));
                if confirm_keyring || selected.is_some() {
                    ui.label(&warning);
                }
                if !confirm_keyring {
                    settings_text(ui, "Local master password", &mut password, "delete-vault-password", true);
                }
                if let Some(error) = &self.settings.delete_error { error_line(ui, error); }
                ui.horizontal(|ui| {
                    cancel = button_with_icon(ui, "Cancel", Some(Icon::X), ButtonTone::Secondary);
                    if ui.add_enabled_ui(!busy && (confirm_keyring || !password.is_empty()), |ui| {
                        button_with_icon(ui, "Delete", Some(Icon::Trash), ButtonTone::Danger)
                    }).inner {
                        self.delete_request = Some((target(), (!confirm_keyring).then(|| std::mem::take(&mut password))));
                    }
                });
            });
            if !cancel && !modal_escape(&modal) {
                self.settings.delete_password = Some(password);
            } else {
                self.settings.delete_error = None;
            }
        } else if let Some(error) = &self.settings.delete_error {
            error_line(ui, error);
        }
    }

    fn draw_rename_vault(&mut self, ui: &mut egui::Ui) {
        if let Some(mut name) = self.settings.rename_vault.take() {
            let mut keep_open = true;
            let modal = form_modal(ui.ctx(), "rename-vault").show(ui.ctx(), |ui| {
                set_form_width(ui, 440.0);
                if form_header(ui, "Rename vault", "Cancel", true) {
                    keep_open = false;
                    return;
                }
                settings_text(ui, "Vault name", &mut name, "rename-vault-name", false);
                if let Some(error) = &self.settings.rename_error { error_line(ui, error); }
                if form_actions(ui, |ui| ui.add_enabled_ui(!name.trim().is_empty(), |ui| {
                    button_with_icon(ui, "Save", Some(Icon::Check), ButtonTone::Primary)
                }).inner) {
                    match self.rename_current_vault(&name) {
                        Ok(()) => keep_open = false,
                        Err(error) => self.settings.rename_error = Some(error),
                    }
                }
            });
            if keep_open && !modal_escape(&modal) {
                self.settings.rename_vault = Some(name);
            } else {
                self.settings.rename_error = None;
            }
        }
    }

    fn queue_website_icon(&mut self, entry: &Entry) {
        if self.config.website_icons && !self.demo {
            self.website_icons.refresh(entry);
        }
    }

    fn website_icon(&mut self, ctx: &egui::Context, entry: &Entry) -> Option<egui::TextureHandle> {
        if self.config.website_icons && !self.demo {
            self.website_icons.texture(ctx, entry)
        } else {
            None
        }
    }

    fn settings_preference(ui: &mut egui::Ui, label: &str, controls: impl FnOnce(&mut egui::Ui)) {
        ui.horizontal_wrapped(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(180.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.set_min_width(180.0);
                ui.label(RichText::new(label).size(13.5).color(theme::c_dim()));
            });
            controls(ui);
        });
    }

    fn settings_appearance_card(&mut self, ui: &mut egui::Ui, flags: &mut SettingsFlags) {
        Self::settings_group(ui, |ui| {
            Self::settings_section_title(ui, "Appearance", None);
            Self::settings_preference(ui, "Theme", |ui| {
                ui.horizontal(|ui| {
                    let mut appearance = self.config.appearance();
                    let previous = appearance;
                    for (option, label) in [
                        (storage::CrtAppearance::Green, "Phosphor"),
                        (storage::CrtAppearance::Amber, "Amber"),
                        (storage::CrtAppearance::Paper, "Paper"),
                    ] {
                        ui.selectable_value(&mut appearance, option, label);
                    }
                    if appearance != previous {
                        self.config.set_appearance(appearance);
                        flags.config_changed = true;
                    }
                });
            });
            Self::settings_preference(ui, "Font", |ui| {
                ui.horizontal(|ui| {
                    flags.config_changed |= ui.selectable_value(&mut self.config.typography,
                        storage::Typography::Classic, "Classic").changed();
                    flags.config_changed |= ui.selectable_value(&mut self.config.typography,
                        storage::Typography::Mono, "Mono").changed();
                });
            });
            flags.config_changed |= theme::checkbox(ui, &mut self.config.crt_glitch, "CRT glitch").changed();
            if theme::checkbox(ui, &mut self.config.website_icons, "Download website icons")
                .on_hover_text("Downloads contact the websites linked in your items.")
                .changed()
            {
                flags.config_changed = true;
                if self.config.website_icons {
                    self.confirm = Some(ConfirmDialog {
                        title: "Download all website icons?".into(),
                        body: "Sifra will contact the websites linked in your vaults in the background.".into(),
                        action: ConfirmAction::DownloadAllWebsiteIcons,
                        target: String::new(),
                    });
                }
            }
            ui.label(RichText::new("Try to download icons from the link provided on each entry").color(theme::c_dim()));
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn settings_browser_card(&mut self, ui: &mut egui::Ui) {
        Self::settings_group(ui, |ui| {
            ui.label(theme::heading("Browser integration", 16.0));
            if self.browser.is_none() {
                ui.label(RichText::new("The local browser connection is unavailable.").color(theme::c_red()));
                return;
            }
            let enabled = crate::browser_bridge::installed();
            if enabled && !crate::browser_bridge::fully_installed()
                && button_with_icon(ui, "Enable all supported browsers", Some(Icon::Link), ButtonTone::Secondary)
            {
                match crate::browser_bridge::configure(true) {
                    Ok(()) => self.toast("Browser integration enabled.", ToastKind::Good),
                    Err(error) => self.toast(error, ToastKind::Bad),
                }
            }
            let text = if enabled { "Disable browser integration" } else { "Enable browser integration" };
            if button_with_icon(ui, text, Some(Icon::Link), ButtonTone::Secondary) {
                match crate::browser_bridge::configure(!enabled) {
                    Ok(()) => self.toast(if enabled { "Browser integration disabled." } else { "Browser integration enabled." }, ToastKind::Good),
                    Err(error) => self.toast(error, ToastKind::Bad),
                }
            }
        });
    }

    fn settings_general_security_card(&mut self, ui: &mut egui::Ui, flags: &mut SettingsFlags) {
        let busy = self.cloud_foreground || self.pending_remote.is_some();
        Self::settings_group(ui, |ui| {
            Self::settings_section_title(ui, "Security", None);
            Self::settings_preference(ui, "Auto-lock after", |ui| {
                let label = match self.config.auto_lock_minutes {
                    0 => "Never".to_string(),
                    m => format!("{m} minutes"),
                };
                egui::ComboBox::from_id_salt("auto-lock")
                    .selected_text(label)
                    .width(118.0)
                    .show_ui(ui, |ui| {
                        for (v, l) in [
                            (0u32, "Never"),
                            (1, "1 minute"),
                            (2, "2 minutes"),
                            (5, "5 minutes"),
                            (10, "10 minutes"),
                            (30, "30 minutes"),
                        ] {
                            if ui
                                .selectable_value(&mut self.config.auto_lock_minutes, v, l)
                                .changed()
                            {
                                flags.config_changed = true;
                            }
                        }
                    });
            });
            Self::settings_preference(ui, "Clear clipboard after", |ui| {
                let options = [
                    (30, "30 sec"),
                    (180, "3 min"),
                    (900, "15 min"),
                    (1800, "30 min"),
                    (3600, "1h"),
                    (0, "Never"),
                ];
                let seconds = self.config.clipboard_clear_seconds;
                let label = options.iter().find(|(value, _)| *value == seconds)
                    .map_or_else(|| format!("{seconds} sec"), |(_, label)| (*label).to_owned());
                egui::ComboBox::from_id_salt("clipboard-clear")
                    .selected_text(label)
                    .width(118.0)
                    .show_ui(ui, |ui| {
                        for (seconds, label) in options {
                            if ui
                                .selectable_value(
                                    &mut self.config.clipboard_clear_seconds,
                                    seconds,
                                    label,
                                )
                                .changed()
                            {
                                flags.config_changed = true;
                            }
                        }
                    });
            });
            if crate::pairing::XWING_AVAILABLE {
                flags.config_changed |= theme::checkbox(ui, &mut self.config.hybrid_pairing, "Use X-Wing for pairing")
                    .on_hover_text("Experimental. Denser QR codes may be harder to scan than with X25519 (default).").changed();
            }
            let defining = self.uses_keychain();
            ui.add_enabled_ui(!busy, |ui| {
                let action = if defining { "Define master password" } else { "Change master password" };
                if button_with_icon(ui, action, Some(Icon::Lock), ButtonTone::Secondary) {
                    self.settings.changing_master_password = true;
                    self.settings.master_ok = None;
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                if !defining && secrets::supports_device_archive() && ui.button("Remove master password").clicked() {
                    let biometrics = self.config.biometric_key_enabled;
                    let result = self.local_archive_key.as_deref().ok_or_else(|| "Unlock Sifra first.".to_owned())
                        .and_then(|current| secrets::use_keychain_archive(Some(current), biometrics));
                    match result {
                        Ok(key) => {
                            self.local_archive_key = Some(key);
                            #[cfg(target_os = "macos")]
                            { self.config.keychain_biometrics = Some(biometrics); }
                            self.settings.master_error = None;
                            self.settings.master_ok = Some(if cfg!(target_os = "linux") {
                                "Sifra now uses the system keyring.".into()
                            } else {
                                "Sifra now uses device authentication.".into()
                            });
                            self.save_config_quiet();
                        }
                        Err(error) => self.settings.master_error = Some(error),
                    }
                }
            });
            if !self.settings.changing_master_password {
                if let Some(error) = &self.settings.master_error { error_line(ui, error); }
            }
            if let Some(ok) = &self.settings.master_ok {
                ui.label(RichText::new(ok).color(theme::c_green()));
            }
            #[cfg(target_os = "macos")]
            if ui.button(if self.biometric_enabled() { "Disable Touch ID" } else { "Enable Touch ID" }).clicked() {
                if let Err(error) = self.set_biometric_enabled(!self.biometric_enabled()) {
                    self.toast(error, ToastKind::Bad);
                }
            }
        });
        self.settings_master_password_dialog(ui, flags, busy);
    }

    fn change_vault_protection(&mut self, form: &VaultProtectionForm) -> Result<(), String> {
        if self.config.vault.cloud.read_only || self.cloud_busy || self.pending_remote.is_some()
            || (self.cloud_config().is_some() && (self.cloud_dirty || !self.config.vault.cloud.conditional_writes))
        {
            return Err("Finish syncing the vault before changing its protection.".into());
        }
        let path = &self.vault_path;
        let before = storage::read_bytes(path)?;
        let key = zeroize::Zeroizing::new(self.key.ok_or("Unlock Sifra first.")?);
        let disk = crypto::open_with_key(&before, &key)?;
        if self.vault.as_ref() != Some(&disk) || disk.vault_id != form.vault_id {
            return Err("The vault changed. Reopen it before changing its protection.".into());
        }
        let words = if disk.recovery.is_some() {
            Some(zeroize::Zeroizing::new(form.words.split_whitespace().collect::<Vec<_>>().join(" ")))
        } else {
            None
        };
        let (after, new_key) =
            crate::vault_file::rotate(&before, &key, words.as_ref().map(|value| value.as_str()), form.reuse)?;
        let next = crypto::open_with_key(&after, &new_key)?;
        let replace = || {
            if storage::read_bytes(path)? != before {
                return Err("The vault changed. Try again.".into());
            }
            storage::write_bytes_atomic(path, &after)
        };
        let archive_key = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        crypto::replace_vault_key(&before, &key, &after, new_key.clone(), archive_key, replace)?;
        self.key = Some(*new_key);
        self.vault = Some(next);
        self.known_mtime = storage::modified(path);
        self.cloud_dirty = true;
        self.queue_cloud_push(0);
        Ok(())
    }

    fn draw_vault_protection(&mut self, ui: &mut egui::Ui) {
        let Some(vault) = self.vault.as_ref() else { return; };
        let recovery = vault.recovery.is_some();
        let cloud_linked = self.cloud_config().is_some();
        let available = !self.demo && !self.config.vault.cloud.read_only;
        if ui.add_enabled(available, egui::Button::new("Rotate vault key")).clicked() {
            self.settings.vault_protection = Some(VaultProtectionForm { vault_id: vault.vault_id.clone(), reuse: recovery, ..Default::default() });
        }
        let Some(mut form) = self.settings.vault_protection.take() else { return; };
        if form.vault_id != vault.vault_id { return; }
        let title = "Rotate vault key";
        let mut close = false;
        let mut apply = form.checking_cloud && !self.cloud_busy;
        if apply {
            form.checking_cloud = false;
            if self.pending_remote.is_some() || self.settings.cloud_error.is_some() || self.settings.cloud_ok.is_none() {
                form.error = Some(self.settings.cloud_error.clone().unwrap_or_else(|| "Finish syncing before retrying.".into()));
                apply = false;
            }
        }
        let mut export_pdf = false;
        let mut copy_words = false;
        let mut pdf_destination = None;
        let mut go_back = false;
        let generated = recovery && !form.reuse;
        let can_go_back = !generated || (!form.checking_cloud && !apply);
        let modal = form_modal(ui.ctx(), "vault-protection").show(ui.ctx(), |ui| {
            set_form_width(ui, 520.0);
            ui.label(theme::heading(title, 18.0));
            ui.label(format!("Vault: {}", self.vault_name(&self.vault_path)));
            ui.label("Rotating the key re-encrypts this vault with a new key.\nDo this if you think the current key may have been exposed. Other devices will need to recover the vault or pair again.");
            if recovery {
                if form.reuse {
                    recovery_words_input(ui, "Current Recovery Words", &mut form.words, "rotate-vault-recovery-words");
                    ui.label("The words you already saved will still recover the updated vault.");
                    ui.add_space(6.0);
                    ui.vertical_centered(|ui| {
                        ui.label("OR");
                        if ui.button("Generate 24 new Recovery Words").clicked() {
                            match crate::vault_file::RecoverySecret::generate() {
                                Ok(words) => {
                                    form.reuse = false;
                                    form.previous_words = std::mem::replace(&mut form.words, words.words());
                                    form.error = None;
                                }
                                Err(error) => form.error = Some(error),
                            }
                        }
                        ui.label("Save the new words. You’ll need them to recover the updated vault.");
                    });
                } else {
                    recovery_words_box(ui, &form.words, &mut form.revealed);
                    if let Some(path) = form.pdf_path.as_mut() {
                        settings_text(ui, "Save .pdf as", path, "rotate-vault-pdf-path", false);
                    }
                    ui.horizontal(|ui| {
                        copy_words = ui.button("Copy").clicked();
                        if let Some(path) = form.pdf_path.as_ref() {
                            if ui.add_enabled(!path.trim().is_empty(), egui::Button::new("Save PDF")).clicked() {
                                pdf_destination = Some(storage::expand_tilde(path.trim()));
                            }
                        } else {
                            export_pdf = ui.button("Save PDF").clicked();
                        }
                    });
                    theme::checkbox(ui, &mut form.confirmed, "I saved the new Recovery Words");
                }
            }
            if cloud_linked { ui.label("Sync the vault on your other devices before continuing."); }
            if let Some(error) = &form.error { error_line(ui, error); }
            ui.horizontal(|ui| {
                go_back = ui.add_enabled(can_go_back,
                    egui::Button::new(if generated { "Back" } else { "Cancel" })).clicked();
                let ready = !recovery
                    || (!form.words.trim().is_empty() && (form.reuse || form.confirmed));
                let label = if form.checking_cloud { "Checking cloud vault" } else { title };
                if ui.add_enabled(ready && !form.checking_cloud, egui::Button::new(label)).clicked() {
                    if cloud_linked && !self.cloud_busy && !self.cloud_dirty && self.pending_remote.is_none() {
                        self.settings.cloud_error = None;
                        self.settings.cloud_ok = None;
                        self.start_cloud_check(0);
                        form.checking_cloud = self.cloud_busy;
                        if !form.checking_cloud {
                            form.error = Some(self.settings.cloud_error.clone().unwrap_or_else(|| "Could not check the cloud vault.".into()));
                        }
                    } else {
                        apply = true;
                    }
                }
            });
        });
        if go_back || (can_go_back && modal_escape(&modal)) {
            if recovery && !form.reuse {
                form.reuse = true;
                form.words = std::mem::take(&mut form.previous_words);
                form.revealed = false;
                form.confirmed = false;
                form.error = None;
                form.pdf_path = None;
            } else {
                close = true;
            }
        }
        if copy_words {
            self.apply_action(Action::Copy(form.words.to_string(), "Recovery Words".into()), ui.ctx());
        }
        if apply && !close {
            match self.change_vault_protection(&form) {
                Ok(()) => {
                    self.toast("Vault key rotated.", ToastKind::Good);
                    close = true;
                }
                Err(error) => form.error = Some(error),
            }
        }
        if export_pdf {
            if HAS_NATIVE_PICKER {
                pdf_destination = pick_export_file("Save Recovery Words PDF", "Sifra Recovery Words.pdf", "pdf");
            } else {
                form.pdf_path = Some(String::new());
            }
        }
        if let Some(path) = pdf_destination {
            let name = self.vault_name(&self.vault_path);
            let result = recovery_words_pdf(&form.words, &[("Vault", &name)])
                .and_then(|pdf| write_recovery_words_pdf(path, &pdf));
            if let Err(error) = result { form.error = Some(error); }
        }
        if !close { self.settings.vault_protection = Some(form); }
    }

    fn settings_vault_security_card(&mut self, ui: &mut egui::Ui) {
        Self::settings_group(ui, |ui| {
            ui.label(theme::heading("Vault security", 16.0));
            if theme::checkbox(ui, &mut self.config.vault.check_compromised_passwords, "Check compromised passwords").changed() {
                self.save_config_quiet();
                self.audit_updated = None;
                self.update_password_audit(ui.ctx(), self.config.vault.check_compromised_passwords);
            }
            ui.label(RichText::new("Check whether any password appeared in a data leak. Only a short part of its hash is sent.").size(12.0).color(theme::c_dim()));
            if ui.button("Share vault access").clicked() {
                if let Err(error) = self.begin_pairing(false) { self.toast(error, ToastKind::Bad); }
            }
            if ui.add_enabled(self.vault.is_some(), egui::Button::new("Test Recovery Words")).clicked() {
                self.settings.verify_recovery_words = Some(VerifyRecoveryWords::default());
            }
        });
        self.draw_vault_protection(ui);
        let Some(mut form) = self.settings.verify_recovery_words.take() else { return; };
        let mut close = false;
        let mut export_pdf = false;
        let mut pdf_destination = None;
        let modal = form_modal(ui.ctx(), "verify-recovery-words").show(ui.ctx(), |ui| {
            set_form_width(ui, 520.0);
            ui.label(theme::heading("Test Recovery Words", 18.0));
            ui.label(format!("Vault · {}", self.vault_name(&self.vault_path)));
            if !matches!(form.result, Some(Ok(()))) {
                recovery_words_input(ui, "Recovery Words", &mut form.words, "verify-recovery-words-input");
                if ui.add_enabled(!form.words.trim().is_empty(), egui::Button::new("Test Recovery Words")).clicked() {
                    let phrase = zeroize::Zeroizing::new(form.words.split_whitespace().collect::<Vec<_>>().join(" "));
                    form.result = Some(storage::read_bytes(&self.vault_path).and_then(|bytes| {
                        if let Some(vault) = self.vault.as_ref() {
                            if crypto::vault_id(&bytes) == Some(vault.vault_id.as_str()) {
                                return crate::vault_file::RecoverySecret::verify(&bytes, &phrase);
                            }
                        }
                        Err("The vault file changed. Reopen the vault and try again.".into())
                    }));
                    if matches!(form.result, Some(Ok(()))) { form.words = phrase; }
                }
            }
            let label = match &form.result {
                Some(Ok(())) => {
                    ui.colored_label(theme::c_green(), "Recovery Words match this vault.");
                    export_pdf = button_with_icon(ui, "Save PDF", Some(Icon::Folder), ButtonTone::Secondary);
                    ui.label("The PDF is unencrypted. Store it somewhere safe.");
                    if let Some(path) = form.pdf_path.as_mut() {
                        settings_text(ui, "Save .pdf as", path, "verified-recovery-pdf-path", false);
                        if ui.add_enabled(!path.trim().is_empty(), egui::Button::new("Save PDF")).clicked() {
                            pdf_destination = Some(storage::expand_tilde(path.trim()));
                        }
                    }
                    "Done"
                }
                Some(Err(error)) => {
                    error_line(ui, error);
                    "Cancel"
                }
                None => "Cancel",
            };
            close = ui.button(label).clicked();
        });
        if export_pdf {
            if HAS_NATIVE_PICKER {
                pdf_destination = pick_export_file("Save Recovery Words PDF", "Sifra Recovery Words.pdf", "pdf");
            } else if form.pdf_path.is_none() {
                form.pdf_path = Some(String::new());
            }
        }
        if let Some(destination) = pdf_destination {
            let vault = self.vault_name(&self.vault_path);
            let location = recovery_pdf_location(&self.config.vault.cloud);
            let mut details = vec![("Vault", vault.as_str())];
            if let Some(location) = &location { details.push(("Cloud location", location.as_str())); }
            let result = recovery_words_pdf(&form.words, &details)
                .and_then(|pdf| write_recovery_words_pdf(destination, &pdf));
            match result {
                Ok(()) => form.pdf_path = None,
                Err(error) => self.toast(error, ToastKind::Bad),
            }
        }
        if !close && !modal_escape(&modal) { self.settings.verify_recovery_words = Some(form); }
    }

    fn settings_master_password_dialog(&mut self, ui: &mut egui::Ui, flags: &mut SettingsFlags, busy: bool) {
        if self.settings.changing_master_password {
            let mut cancel = false;
            let defining = self.uses_keychain();
            let modal = egui::Modal::new(Id::new("settings-change-master-password")).show(ui.ctx(), |ui| {
                ui.set_width(360.0);
                ui.label(theme::heading(if defining { "Define master password" } else { "Change master password" }, 18.0));
                if !defining { settings_text(ui, "Current password", &mut self.settings.master_old, "master-old", true); }
                settings_text(ui, "New password", &mut self.settings.master_new, "master-new", true);
                settings_text(ui, "Confirm new password", &mut self.settings.master_confirm, "master-confirm", true);
                if let Some(error) = &self.settings.master_error { error_line(ui, error); }
                ui.horizontal(|ui| {
                    cancel = button_with_icon(ui, "Cancel", Some(Icon::X), ButtonTone::Secondary);
                    let ready = !busy && (defining || !self.settings.master_old.is_empty()) && !self.settings.master_new.is_empty()
                        && !self.settings.master_confirm.is_empty();
                    if ui.add_enabled_ui(ready, |ui| {
                        button_with_icon(ui, "Save", Some(Icon::Check), ButtonTone::Secondary)
                    }).inner {
                        self.settings.master_save_pending = true;
                    }
                });
            });
            if cancel || modal_escape(&modal) { self.settings.clear_master_password_form(); }
            if !self.cloud_busy && std::mem::take(&mut self.settings.master_save_pending) {
                flags.password_clicked = true;
            }
        }
    }

    fn adopt_rotated_vault(&mut self, new_key: crate::vault_file::VaultKey) -> Result<(), String> {
        let remote = self.pending_remote.as_ref().ok_or("Download the cloud vault again.")?;
        let path = &self.vault_path;
        let old_key = zeroize::Zeroizing::new(self.key.ok_or("Unlock Sifra first.")?);
        let archive = self.local_archive_key.as_deref().ok_or("Unlock Sifra first.")?;
        let before = storage::read_bytes(path)?;
        let baseline = storage::read_sync_baseline(path);
        let updated = crate::vault_file::merge_rekeyed(baseline.as_deref(), &before, &remote.bytes,
            &old_key, &new_key, self.config.vault.cloud.read_only)?;
        let next = crypto::open_with_key(&updated, &new_key)?;
        let remote_fingerprint = vault_fingerprint(&crypto::open_with_key(&remote.bytes, &new_key)?);
        crypto::replace_vault_key(&before, &old_key, &updated, new_key.clone(), archive, || {
            if storage::read_bytes(path)? != before { return Err("The vault changed. Try again.".into()); }
            storage::write_bytes_atomic(path, &updated)
        })?;
        self.key = Some(*new_key);
        self.vault = Some(next);
        self.known_mtime = storage::modified(path);
        self.cloud_dirty = updated != remote.bytes;
        self.config.vault.cloud.remote_revision = remote.revision.clone();
        self.config.vault.cloud.remote_file_id = remote.file_id.clone();
        self.config.vault.remote_fingerprint = remote_fingerprint;
        self.config.vault.last_sync = now_secs();
        self.settings.cloud_error = storage::save_sync_baseline(path, &remote.bytes).err();
        self.settings.remote_words.clear();
        self.pending_remote = None;
        self.save_config_quiet();
        if self.cloud_dirty { self.queue_cloud_push(0); }
        Ok(())
    }

    fn draw_cloud_choice(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending_remote.as_ref() else {
            return;
        };
        if pending.choice == CloudChoice::NewKey {
            if self.pairing_panel.as_ref().is_some_and(|panel| panel.recover_remote
                && panel.receiving_path.as_ref() == Some(&self.vault_path)) { return; }
            let mut action = None;
            let modal = form_modal(ctx, "recover-rotated-vault").show(ctx, |ui| {
                set_form_width(ui, 460.0);
                ui.label(theme::heading("Vault key changed", 18.0));
                recovery_words_input(ui, "Recovery Words", &mut self.settings.remote_words, "remote-recovery");
                ui.horizontal(|ui| {
                    if ui.button("Recover vault").clicked() { action = Some("words"); }
                    if ui.button("Pair another device").clicked() { action = Some("pair"); }
                    if ui.button("Decide later").clicked() { action = Some("later"); }
                });
                if let Some(error) = &self.settings.cloud_error { error_line(ui, error); }
            });
            if modal_escape(&modal) { action = Some("later"); }
            let result = match action {
                Some("words") => crate::vault_file::RecoverySecret::parse(&self.settings.remote_words)
                    .and_then(|words| words.recover(&pending.bytes))
                    .and_then(|key| self.adopt_rotated_vault(key)),
                Some("pair") => crate::pairing::Pairing::start_with_profile(&pending.bytes, 0, self.config.hybrid_pairing)
                    .map(|pair| {
                        self.show_pairing(Some(pair), Some(self.vault_path.clone()), None, None);
                        if let Some(panel) = &mut self.pairing_panel { panel.recover_remote = true; }
                    }),
                Some("later") => {
                    self.settings.remote_words.clear();
                    self.pending_remote = None;
                    self.cloud_push_pending = false;
                    Ok(())
                }
                _ => Ok(()),
            };
            if let Err(error) = result { self.settings.cloud_error = Some(error); }
            return;
        }
        let choice = pending.choice;
        let host = self
            .pending_cloud
            .as_ref()
            .map(|c| c.host_label())
            .or_else(|| self.cloud_config().map(|c| c.host_label()))
            .unwrap_or_else(|| "the cloud".into());
        let (title, body) = match choice {
            CloudChoice::NewKey => return,
            CloudChoice::Connect => (
                "A vault is already there".to_string(),
                format!(
                    "“{host}” already holds a vault, and its entries differ from this one. Both open with the same vault key. Which copy should Sifra keep?"
                ),
            ),
            CloudChoice::Conflict if self.config.vault.cloud.read_only => (
                "iCloud vault is read-only".into(),
                "Use the cloud copy or decide later to keep your local edits.".into(),
            ),
            CloudChoice::Conflict => (
                "Two copies changed".to_string(),
                "The local and cloud copies both changed since the last sync. Choose which copy to keep. The next sync replaces the other copy.".to_string(),
            ),

        };

        let mut use_remote = false;
        let mut keep_local = false;
        let mut later = false;
        let modal = egui::Modal::new(Id::new("cloud-choice-modal"))
            .frame(
                egui::Frame::new()
                    .fill(theme::c_card())
                    .stroke(Stroke::new(1.0_f32, theme::c_border()))
                    .corner_radius(CornerRadius::same(15))
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(if self.mobile {
                    (ctx.content_rect().width() - 96.0).max(240.0)
                } else {
                    420.0
                });
                ui.label(theme::heading(title, 17.0));
                ui.add_space(8.0);
                ui.label(RichText::new(body).size(13.0).color(theme::c_dim()));
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if button_with_icon(
                        ui,
                        "Use the cloud copy",
                        Some(Icon::Cloud),
                        ButtonTone::Primary,
                    ) {
                        use_remote = true;
                    }
                    if !self.config.vault.cloud.read_only && button_with_icon(
                        ui,
                        "Keep this vault",
                        Some(Icon::Lock),
                        ButtonTone::Secondary,
                    ) {
                        keep_local = true;
                    }
                });
                ui.add_space(6.0);
                if button_with_icon(ui, "Decide later", None, ButtonTone::Ghost) {
                    later = true;
                }
            });
        if use_remote {
            self.use_cloud_copy();
        } else if keep_local {
            self.keep_local_copy();
        } else if later || modal_escape(&modal) {
            self.pending_remote = None;
            self.discard_pending_cloud();
            self.cloud_push_pending = false;
            self.settings.cloud_ok = None;
        }
    }

    fn draw_confirm(&mut self, ctx: &egui::Context) {
        let Some(mut confirm) = self.confirm.clone() else {
            return;
        };
        let mut choice = None;
        let mut cancel = false;
        let modal = egui::Modal::new(Id::new("confirm-modal"))
            .frame(
                egui::Frame::new()
                    .fill(theme::c_card())
                    .stroke(Stroke::new(1.0_f32, theme::c_border()))
                    .corner_radius(CornerRadius::same(15))
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(if self.mobile {
                    (ctx.content_rect().width() - 100.0).max(240.0)
                } else {
                    380.0
                });
                ui.label(theme::heading(confirm.title.clone(), 17.0));
                ui.add_space(8.0);
                if let ConfirmAction::MoveEntry { source, destination } = &mut confirm.action {
                    egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                        for (path, _) in self.vault_profiles() {
                            let name = self.vault_name(&path);
                            if &path == source {
                                ui.add_enabled(false, egui::Button::selectable(false, format!("{name} (source)")));
                            } else if ui.selectable_label(destination.as_ref() == Some(&path), name).clicked() {
                                *destination = Some(path);
                            }
                        }
                    });
                } else {
                    if let ConfirmAction::DownloadImportedIcons { report, .. } = &confirm.action {
                        for line in report.iter() {
                            ui.horizontal_top(|ui| {
                                ui.label(RichText::new("•").size(13.0).color(theme::c_dim()));
                                ui.add(egui::Label::new(RichText::new(line).size(13.0).color(theme::c_dim())).wrap());
                            });
                        }
                        if !report.is_empty() {
                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(8.0);
                        }
                    }
                    ui.label(
                        RichText::new(confirm.body.clone())
                            .size(13.0)
                            .color(theme::c_dim()),
                    );
                }
                ui.add_space(18.0);
                ui.horizontal_wrapped(|ui| {
                    match &confirm.action {
                        ConfirmAction::DiscardEditor(_) => {
                            if button_with_icon(ui, "Discard", None, ButtonTone::Danger) {
                                choice = Some(false);
                            }
                        }
                        ConfirmAction::DeleteEntry => {
                            if button_with_icon(ui, "Move to Trash", None, ButtonTone::Danger) {
                                choice = Some(false);
                            }
                        }
                        ConfirmAction::MoveEntry { destination, .. } => {
                            if ui.add_enabled_ui(destination.is_some(), |ui| {
                                button_with_icon(ui, "Move", None, ButtonTone::Primary)
                            }).inner {
                                choice = Some(true);
                            }
                        }
                        ConfirmAction::DuplicateEntry => {
                            if button_with_icon(ui, "Fields only", None, ButtonTone::Secondary) {
                                choice = Some(false);
                            }
                            if button_with_icon(ui, "Fields and values", None, ButtonTone::Primary) {
                                choice = Some(true);
                            }
                        }
                        ConfirmAction::DownloadImportedIcons { .. } => {
                            let label = if self.config.website_icons { "Download" } else { "Enable and download" };
                            if button_with_icon(ui, label, None, ButtonTone::Primary) {
                                choice = Some(true);
                            }
                        }
                        ConfirmAction::DownloadAllWebsiteIcons => {
                            if button_with_icon(ui, "Download", None, ButtonTone::Primary) {
                                choice = Some(true);
                            }
                        }
                    }
                    let cancel_label = match confirm.action {
                        ConfirmAction::DiscardEditor(_) => "Keep editing",
                        ConfirmAction::DownloadImportedIcons { .. } | ConfirmAction::DownloadAllWebsiteIcons => "Skip",
                        _ => "Cancel",
                    };
                    if button_with_icon(ui, cancel_label, None, ButtonTone::Ghost) {
                        cancel = true;
                    }
                });
            });
        cancel |= modal_escape(&modal);
        if cancel {
            self.confirm = None;
        }
        if let Some(include_values) = choice {
            let action = confirm.action;
            self.confirm = None;
            match action {
                ConfirmAction::DiscardEditor(destination) => {
                    self.close_editor();
                    match destination {
                        EditorClose::Entry => {}
                        EditorClose::Window => ctx.send_viewport_cmd(ViewportCommand::Close),
                        EditorClose::Quit => self.quit_window(ctx),
                    }
                }
                ConfirmAction::MoveEntry { source, destination: Some(destination) } => {
                    if let Err(error) = self.move_entry_to(&confirm.target, &source, &destination) {
                        self.toast(error, ToastKind::Bad);
                    }
                }
                ConfirmAction::MoveEntry { destination: None, .. } => {}
                ConfirmAction::DuplicateEntry => self.duplicate_entry(&confirm.target, include_values),
                ConfirmAction::DeleteEntry => {
                    self.apply_action(Action::DeleteEntry(confirm.target), ctx)
                }
                ConfirmAction::DownloadImportedIcons { origins, .. } => {
                    if !self.config.website_icons {
                        self.config.website_icons = true;
                        self.save_config_quiet();
                    }
                    self.website_icons.download_import(&origins);
                }
                ConfirmAction::DownloadAllWebsiteIcons => {
                    if self.config.website_icons && !self.demo {
                        let origins = self.all_website_icon_origins();
                        self.website_icons.download_import(&origins);
                    }
                }
            }
        } else if !cancel {
            self.confirm = Some(confirm);
        }
    }

    fn draw_totp_editor(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.totp_editor.take() else { return };
        let config = &mut editor.config;
        let mut save = false;
        let mut cancel = false;
        let mut copy_key = false;
        let modal = egui::Modal::new(Id::new("totp-configure")).show(ctx, |ui| {
            ui.set_width(310.0);
            ui.label(theme::heading("Configure one-time code", 17.0));
            ui.label(RichText::new("Base32 key").size(10.5).color(theme::c_faint()));
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let button_size = 32.0;
                let field_width = ui.available_width() - 2.0 * (button_size + ui.spacing().item_spacing.x);
                ui.allocate_ui_with_layout(
                    Vec2::new(field_width.max(0.0), 34.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        let input = settings_text_input(ui, &mut config.secret, "totp-key", !editor.show_secret);
                        if editor.focus_key && ui.is_visible() {
                            input.request_focus();
                            editor.focus_key = false;
                        }
                        input.context_menu(|ui| {
                            if ui.button("Paste").clicked() {
                                input.request_focus();
                                ctx.send_viewport_cmd(ViewportCommand::RequestPaste);
                                ui.close();
                            }
                        });
                    },
                );
                if theme::icon_button(
                    ui,
                    if editor.show_secret { Icon::EyeOff } else { Icon::Eye },
                    if editor.show_secret { "Hide Base32 key" } else { "Show Base32 key" },
                    button_size,
                    theme::c_accent(),
                ).clicked() {
                    editor.show_secret = !editor.show_secret;
                }
                copy_key = ui.add_enabled_ui(!config.secret.is_empty(), |ui| {
                    theme::icon_button(ui, Icon::Copy, "Copy Base32 key", button_size, theme::c_accent()).clicked()
                }).inner;
            });
            ui.horizontal(|ui| {
                ui.label("Algorithm");
                egui::ComboBox::from_id_salt("totp-algorithm")
                    .selected_text(format!("{:?}", config.algorithm))
                    .show_ui(ui, |ui| {
                        for (algorithm, label) in [(TotpAlgorithm::SHA1, "SHA-1"), (TotpAlgorithm::SHA256, "SHA-256"), (TotpAlgorithm::SHA512, "SHA-512")] {
                            ui.selectable_value(&mut config.algorithm, algorithm, label);
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.label("Digits");
                for digits in 6..=8 {
                    ui.selectable_value(&mut config.digits, digits, digits.to_string());
                }
            });
            ui.horizontal(|ui| {
                ui.label("Period (seconds)");
                ui.add(egui::DragValue::new(&mut config.period).range(1..=u32::MAX));
            });
            ui.horizontal(|ui| {
                ui.label("Start time (Unix seconds)");
                ui.add(egui::DragValue::new(&mut config.epoch).range(0..=253_402_300_799_u64));
            });
            let valid = config.is_valid();
            if !config.secret.is_empty() && !valid {
                ui.label("Check the Base32 key and code parameters.");
            }
            ui.horizontal(|ui| {
                cancel = ui.button("Cancel").clicked();
                save = ui.add_enabled(valid, egui::Button::new("Save")).clicked();
            });
        });
        if copy_key {
            self.apply_action(Action::Copy(config.secret.clone(), "Base32 key".into()), ctx);
        }
        if save {
            if let Some(field) = self.edit.as_mut()
                .and_then(|edit| edit.draft.sections.iter_mut().flat_map(|section| &mut section.fields)
                    .find(|field| field.id == editor.field_id && field.kind == FieldKind::OneTimeCode))
            {
                field.value = config.encode();
            }
        } else if !cancel && !modal_escape(&modal) {
            self.totp_editor = Some(editor);
        }
    }

    fn code_rows(&self, filtered: bool) -> Vec<(String, PathBuf, String, String, TotpConfig)> {
        let mut rows = Vec::new();
        let terms = self.search_terms();
        for (path, entry) in self.scoped_entries() {
            if filtered && !self.matches_search(entry, &terms) { continue; }
            for (index, section) in entry.sections.iter().enumerate() {
                let title = if index == 0 { entry.title.clone() } else { format!("{} · {}", entry.title, section.title) };
                for field in &section.fields {
                    if field.kind == FieldKind::OneTimeCode {
                        if let Some(config) = TotpConfig::decode(&field.value).filter(TotpConfig::is_valid) {
                            rows.push((title.clone(), path.to_owned(), entry.id.clone(), field.id.clone(), config));
                        }
                    }
                }
            }
        }
        if self.sort_az {
            rows.sort_by_key(|row| row.0.to_lowercase());
        }
        rows
    }

    fn draw_code_rows(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let rows = self.code_rows(true);
        if rows.is_empty() {
            ui.label(if self.search.trim().is_empty() { "No one-time codes yet" } else { "No matches" });
        }
        let mobile = self.mobile;
        let draw_rows = |ui: &mut egui::Ui| {
            for (title, path, entry_id, field_id, config) in rows {
                let entry = if path == self.vault_path {
                    self.vault.as_ref().and_then(|vault| vault.find(&entry_id))
                } else {
                    self.other_entries.get(&path)
                        .and_then(|entries| entries.iter().find(|entry| entry.id == entry_id))
                };
                let Some(entry) = entry else { continue };
                let texture = if self.config.website_icons && !self.demo {
                    self.website_icons.texture(ui.ctx(), entry)
                } else {
                    None
                };
                let selected = !mobile && path == self.vault_path && self.selected.as_deref() == Some(entry_id.as_str());
                ui.push_id((&path, field_id), |ui| {
                    let response = code_list_row(ui, &title, entry, texture.as_ref(), &config, selected, actions);
                    if response.clicked() {
                        actions.push(Action::SelectFrom(path.clone(), entry_id, Vec::new()));
                    }
                    theme::divider(ui);
                });
            }
        };
        if mobile {
            ui.vertical(draw_rows);
        } else {
            egui::ScrollArea::vertical().id_salt("one-time-codes").show(ui, draw_rows);
        }
    }

    fn draw_generator(&mut self, ctx: &egui::Context) {
        let mut use_it = false;
        let mut close = false;
        let mut changed = false;
        let modal = egui::Modal::new(Id::new("generator-modal"))
            .frame(
                egui::Frame::new()
                    .fill(theme::c_card())
                    .stroke(Stroke::new(1.0_f32, theme::c_border()))
                    .corner_radius(CornerRadius::same(15))
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(if self.mobile {
                    (ctx.content_rect().width() - 96.0).max(240.0)
                } else {
                    390.0
                });
                ui.horizontal(|ui| {
                    ui.label(theme::heading("Password generator", 17.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(ui, Icon::X, "Close", 24.0, theme::c_faint())
                            .clicked()
                        {
                            close = true;
                        }
                    });
                });
                ui.add_space(12.0);
                egui::Frame::new()
                    .fill(theme::c_input())
                    .stroke(Stroke::new(1.0_f32, theme::c_border()))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.add_sized(
                            Vec2::new(ui.available_width(), 22.0),
                            egui::Label::new(
                                RichText::new(&self.generator.preview)
                                    .font(theme::mono(13.0))
                                    .color(theme::c_text()),
                            ),
                        );
                    });
                password_strength_bar(ui, self.generator.preview_level, ui.available_width());
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Length").size(12.0).color(theme::c_dim()));
                    changed |= ui.scope(|ui| {
                        ui.spacing_mut().slider_width = (ui.available_width() - 54.0).max(64.0);
                        ui.spacing_mut().slider_rail_height = 6.0;
                        let visuals = ui.visuals_mut();
                        visuals.widgets.inactive.bg_fill = theme::c_border();
                        visuals.widgets.inactive.fg_stroke = Stroke::new(1.5_f32, theme::c_accent());
                        visuals.selection.bg_fill = theme::c_accent();
                        ui.add(egui::Slider::new(&mut self.generator.length, 10..=48)
                            .trailing_fill(true)
                            .handle_shape(egui::style::HandleShape::Circle))
                            .changed()
                    }).inner;
                });
                ui.add_space(6.0);
                ui.columns(2, |columns| {
                    let [left, right] = columns else { unreachable!("two generator option columns") };
                    left.spacing_mut().item_spacing.y = 10.0;
                    right.spacing_mut().item_spacing.y = 10.0;
                    changed |= theme::checkbox(left, &mut self.generator.upper, "Uppercase (A–Z)").changed();
                    changed |= theme::checkbox(left, &mut self.generator.digits, "Digits").changed();
                    changed |= theme::checkbox(right, &mut self.generator.lower, "Lowercase (a–z)").changed();
                    changed |= theme::checkbox(right, &mut self.generator.pronounceable, "Pronounceable").changed();
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    changed |= theme::checkbox(ui, &mut self.generator.symbols, "Symbols").changed();
                    ui.add_space(8.0);
                    ui.add_enabled_ui(self.generator.symbols, |ui| {
                        text_input(ui, "generator-symbols", &mut self.generator.allowed_symbols, "No symbols", false);
                    });
                });
                if self.generator.symbols && self.generator.allowed_symbols != self.generator.applied_symbols {
                    ui.label(RichText::new("Select Refresh to apply your changes.").size(12.0).color(theme::c_dim()));
                }
                if changed {
                    self.generator.regenerate(false);
                }
                if let Some(error) = self.generator.error {
                    error_line(ui, error);
                }
                form_actions(ui, |ui| {
                    use_it = ui.add_enabled_ui(!self.generator.preview.is_empty(), |ui| {
                        button_with_icon(ui, "Use this password", Some(Icon::Check), ButtonTone::Primary)
                    }).inner;
                    if button_with_icon(ui, "Refresh", Some(Icon::Sparkle), ButtonTone::Secondary) {
                        self.generator.regenerate(true);
                    }
                });
            });
        if close || modal_escape(&modal) {
            self.generator.close();
        }
        if use_it {
            self.apply_action(Action::UseGenerated, ctx);
        }
    }

    fn draw_toast(&mut self, ctx: &egui::Context) {
        let Some(toast) = &self.toast else {
            return;
        };
        let elapsed = toast.at.elapsed().as_secs_f32();
        if elapsed > 4.0 {
            self.toast = None;
            return;
        }
        let alpha = if elapsed > 3.2 {
            ((4.0 - elapsed) / 0.8).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let text = toast.text.clone();
        let kind = toast.kind;
        let (fg, icon) = match kind {
            ToastKind::Good => (theme::c_green(), Icon::Check),
            ToastKind::Bad => (theme::c_red(), Icon::X),
            ToastKind::Info => (theme::c_accent(), Icon::Sparkle),
        };
        egui::Area::new(Id::new("toast"))
            .anchor(
                if self.mobile {
                    Align2::CENTER_BOTTOM
                } else {
                    Align2::RIGHT_BOTTOM
                },
                if self.mobile {
                    Vec2::new(0.0, -104.0)
                } else {
                    Vec2::new(-22.0, -20.0)
                },
            )
            .order(egui::Order::Foreground)
            .interactable(true)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(
                        theme::c_card().r(),
                        theme::c_card().g(),
                        theme::c_card().b(),
                        (250.0 * alpha) as u8,
                    ))
                    .stroke(Stroke::new(
                        1.0_f32,
                        Color32::from_rgba_unmultiplied(
                            theme::c_border().r(),
                            theme::c_border().g(),
                            theme::c_border().b(),
                            (255.0 * alpha) as u8,
                        ),
                    ))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(13, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                            icons::paint(ui.painter(), rect, icon, fg, 1.5);
                            ui.add_space(3.0);
                            ui.label(RichText::new(&text).size(12.5).color(
                                Color32::from_rgba_unmultiplied(
                                    theme::c_text().r(),
                                    theme::c_text().g(),
                                    theme::c_text().b(),
                                    (255.0 * alpha) as u8,
                                ),
                            ));
                        });
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(60));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl SifraApp {
    fn poll_browser(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        use std::sync::atomic::Ordering;
        let Some(inbox) = self.browser.as_ref() else { return };
        let screen_locked = inbox.screen_locked.swap(false, Ordering::AcqRel);
        let messages: Vec<_> = inbox.messages.try_iter().collect();
        if screen_locked {
            self.browser_session = None;
            #[cfg(target_os = "macos")]
            { self.browser_passkey = None; }
            self.device_unlock = None;
            if self.screen == Screen::Unlocked {
                self.lock();
            }
        }
        for message in messages {
            if Instant::now() < message.deadline {
                let reply = self.handle_browser(ctx, frame, message.request);
                let _ = message.respond.try_send(reply);
            }
        }
        self.expire_browser_session(ctx);
    }

    fn browser_unlock_method(&self) -> Option<&'static str> {
        if self.local_link.is_some() || self.locked_settings.open { return None; }
        if self.uses_keychain() { return Some("device"); }
        #[cfg(target_os = "macos")]
        if self.config.biometric_key_enabled { return Some("touch-id"); }
        Some("password")
    }

    fn browser_vault(&self, id: &str, search_all: bool) -> Result<std::borrow::Cow<'_, Vault>, String> {
        let current = self.vault.as_ref().ok_or("Unlock Sifra first.")?;
        if current.vault_id == id { return Ok(std::borrow::Cow::Borrowed(current)); }
        if self.all_vaults || search_all {
            if let Some(profile) = self.config.recent_vaults.iter().find(|profile| {
                profile.vault_id == id && (search_all || self.other_entries.contains_key(Path::new(&profile.vault_path)))
            }) {
                let (vault, _, _) = self.open_managed_vault(Path::new(&profile.vault_path), &profile.managed_id)?;
                if vault.vault_id != id { return Err("This vault is unavailable.".into()); }
                return Ok(std::borrow::Cow::Owned(vault));
            }
        }
        Err("The selected vault changed. Reopen the Sifra extension.".into())
    }

    fn browser_other_logins(&self, site: &str, limit: usize) -> Vec<serde_json::Value> {
        if !self.all_vaults { return Vec::new(); }
        let mut matches = Vec::new();
        for profile in &self.config.recent_vaults {
            let Some(entries) = self.other_entries.get(Path::new(&profile.vault_path)) else { continue; };
            let name = configured_vault_name(profile);
            for login in crate::browser_login::list_entries(entries, site).take(limit - matches.len()) {
                let mut row = serde_json::json!(login);
                row["vault"] = serde_json::json!(profile.vault_id);
                row["vaultName"] = serde_json::json!(name);
                matches.push(row);
            }
            if matches.len() == limit { break; }
        }
        matches
    }

    fn browser_review_login(&self, site: &str, username: &str, password: &str) -> serde_json::Value {
        use serde_json::json;
        let current = self.vault.as_ref().expect("unlocked vault");
        let mut updates = Vec::new();
        let mut new_logins = Vec::new();
        for profile in std::iter::once(&self.config.vault).chain(&self.config.recent_vaults) {
            let path = Path::new(&profile.vault_path);
            let opened;
            let vault = if path == self.vault_path {
                current
            } else {
                let Ok((vault, _, _)) = self.open_managed_vault(path, &profile.managed_id) else { continue };
                opened = vault;
                &opened
            };
            let (identical, candidates) = crate::browser_login::review(vault, site, username, password);
            if identical { return json!({"state":"ready", "updates":[]}); }
            if !profile.cloud.read_only {
                let name = self.vault_name(path);
                new_logins.push(json!({"vault":vault.vault_id, "vaultName":name}));
                for candidate in candidates.into_iter().take(100 - updates.len()) {
                    let mut row = json!(candidate);
                    row["vault"] = json!(vault.vault_id);
                    row["vaultName"] = json!(name);
                    updates.push(row);
                }
            }
        }
        json!({"state":"ready", "updates":updates, "newLogins":new_logins})
    }

    fn browser_search_entries(&self, query: &str) -> serde_json::Value {
        use serde_json::json;
        let terms: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
        let mut results = Vec::new();
        if !terms.is_empty() {
            for profile in std::iter::once(&self.config.vault).chain(&self.config.recent_vaults) {
                let path = Path::new(&profile.vault_path);
                let opened;
                let vault = if path == self.vault_path {
                    let Some(vault) = self.vault.as_ref() else { break };
                    vault
                } else {
                    let Ok((vault, _, _)) = self.open_managed_vault(path, &profile.managed_id) else { continue };
                    opened = vault;
                    &opened
                };
                let name = self.vault_name(path);
                results.extend(crate::browser_login::search_entries(&vault.entries, &name, &terms)
                    .take(51 - results.len()).map(|result| {
                        let mut row = json!(result);
                        row["vault"] = json!(vault.vault_id);
                        row
                    }));
                if results.len() == 51 { break; }
            }
        }
        let more = results.len() > 50;
        results.truncate(50);
        json!({"state":"ready", "entries":results, "more":more})
    }

    fn browser_save_reviewed(&mut self, site: &str, id: Option<&str>, revision: Option<i64>, username: &str, password: &str) -> Result<(), String> {
        if self.config.vault.cloud.read_only || self.mode != Mode::View || self.pending_remote.is_some()
            || self.cloud_busy || self.cloud_foreground || self.delete_auth.is_some() || self.delete_request.is_some()
        {
            return Err("Finish the open vault operation in Sifra and sign in again.".into());
        }
        let vault = self.vault.as_ref().ok_or("Unlock Sifra first.")?;
        if !self.demo {
            let key = self.key.as_ref().ok_or("Unlock Sifra first.")?;
            let disk = crypto::open_with_key(&storage::read_bytes(&self.vault_path)?, key)?;
            if disk != *vault { return Err("The vault changed. Sign in again to review this login.".into()); }
        }
        let (identical, candidates) = crate::browser_login::review(vault, site, username, password);
        if identical { return Err("This login is already saved.".into()); }
        if let Some(id) = id {
            if !candidates.iter().any(|row| row.id == id && Some(row.revision) == revision) {
                return Err("The login changed. Sign in again to review it.".into());
            }
        }
        let backup = vault.clone();
        crate::browser_login::save(self.vault.as_mut().unwrap(), site, id, if id.is_some() { "" } else { username }, password)?;
        self.save_browser_vault().map_err(|error| {
            self.vault = Some(backup);
            error
        })
    }

    fn browser_save_to_vault(&mut self, vault_id: &str, site: &str, id: Option<&str>, revision: Option<i64>, username: &str, password: &str) -> Result<(), String> {
        self.with_browser_save_target(vault_id, |app| app.browser_save_reviewed(site, id, revision, username, password))
    }

    fn with_browser_save_target<T>(&mut self, vault_id: &str, save: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        if self.vault.as_ref().is_some_and(|vault| vault.vault_id == vault_id) {
            return save(self);
        }
        if self.mode != Mode::View || self.pending_remote.is_some() || self.delete_auth.is_some() || self.delete_request.is_some() {
            return Err("Finish the open vault operation in Sifra and sign in again.".into());
        }
        let profile = self.config.recent_vaults.iter().find(|profile| profile.vault_id == vault_id)
            .ok_or("This vault is unavailable.")?;
        let path = PathBuf::from(&profile.vault_path);
        let managed_id = profile.managed_id.clone();
        if self.settings_vault.as_ref().is_some_and(|worker| worker.vault_path == path)
            || self.syncing_settings_vaults.contains_key(&path) {
            return Err("Finish the open vault operation in Sifra and sign in again.".into());
        }
        let mut worker = self.make_settings_vault(&path, &managed_id)?;
        worker.exchange(self);
        let saved = save(self);
        if saved.is_ok() && self.all_vaults {
            self.other_entries.insert(path.clone(), self.vault.as_ref().unwrap().entries.clone());
        }
        worker.exchange(self);
        if worker.cloud_busy { self.syncing_settings_vaults.insert(path, worker); }
        if self.screen == Screen::Unlocked { self.save_config_quiet(); }
        saved
    }

    fn save_browser_vault(&mut self) -> Result<(), String> {
        if self.screen == Screen::Locked { self.write_local_vault() } else { self.save_vault() }
    }

    fn browser_set_entry_website(&mut self, vault_id: &str, id: &str, section: &str, site: &str, revision: i64) -> Result<(), String> {
        self.with_browser_save_target(vault_id, |app| {
            if app.config.vault.cloud.read_only { return Err("This vault is read-only.".into()); }
            if app.mode != Mode::View || app.pending_remote.is_some() || app.cloud_busy || app.cloud_foreground
                || app.delete_auth.is_some() || app.delete_request.is_some()
            {
                return Err("Finish the open edit or vault operation in Sifra, then try again.".into());
            }
            let vault = app.vault.as_mut().filter(|vault| vault.vault_id == vault_id).ok_or("This vault is unavailable.")?;
            let backup = vault.clone();
            let entry = vault.entries.iter_mut().find(|entry| entry.id == id).ok_or("This entry is no longer available.")?;
            crate::browser_login::set_website(entry, section, site, revision)?;
            app.save_browser_vault().map_err(|error| {
                app.vault = Some(backup);
                error
            })
        })
    }

    fn handle_browser(&mut self, ctx: &egui::Context, frame: &eframe::Frame, request: crate::browser_bridge::Request) -> serde_json::Value {
        use crate::browser_bridge::{self, failure, success, Request};
        use serde_json::json;

        let appearance = self.config.appearance();
        let crt_glitch = self.config.crt_glitch;
        let typography = self.config.typography;
        if browser_bridge::device_locked() {
            self.browser_session = None;
            if self.screen == Screen::Unlocked {
                self.lock();
            }
            return success(json!({"state":"locked", "appearance":appearance,"crtGlitch":crt_glitch,"typography":typography}));
        }
        let request = match request {
            Request::Session { id, request } => {
                if matches!(*request, Request::Session { .. } | Request::Unlock { .. } | Request::Open) {
                    return failure("request", "Unsupported browser authorization request.");
                }
                if self.screen != Screen::Unlocked {
                    return self.authorized_browser_request(&id, *request);
                }
                *request
            }
            Request::Unlock { session_id, password } if self.screen == Screen::Locked => {
                return self.begin_browser_session(session_id, password);
            }
            request => request,
        };
        if matches!(request, Request::Status | Request::Open | Request::Unlock { .. } | Request::ChooseVault { .. }) {
            let switch_to_desktop = matches!(request, Request::Open) && crate::tray::show_window(ctx, frame);
            if let Request::ChooseVault { vault } = request {
                if self.screen == Screen::Unlocked {
                    if !browser_bridge::installed() {
                        return failure("disabled", "Enable browser integration in Sifra Desktop.");
                    }
                    let path = match vault {
                        None => None,
                        Some(id) => match self.vault_profiles().into_iter().find(|(_, candidate)| *candidate == id) {
                            Some((path, _)) => Some(path),
                            None => return failure("vault-changed", "This vault is unavailable."),
                        },
                    };
                    if let Err(error) = self.choose_vault(path) {
                        return failure("vault", error);
                    }
                    self.last_activity = TimeoutStart::now();
                }
            }
            let mut status = match self.screen {
                Screen::Onboarding => json!({"state":"setup", "appearance":appearance,"typography":typography}),
                Screen::Locked => json!({
                    "state":"locked", "appearance":appearance, "typography":typography,
                    "unlockMethod":self.browser_unlock_method(), "unlockPending":self.device_unlock.is_some()
                }),
                Screen::Unlocked => self.browser_ready_status(),
            };
            status["crtGlitch"] = json!(crt_glitch);
            status["supportsPasskeys"] = json!(cfg!(target_os = "macos"));
            if switch_to_desktop { status["switchToDesktop"] = json!(true); }
            return success(status);
        }
        if self.screen != Screen::Unlocked {
            return success(json!({"state": if self.screen == Screen::Onboarding { "setup" } else { "locked" }}));
        }
        if !browser_bridge::installed() {
            return failure("disabled", "Enable browser integration in Sifra Desktop.");
        }
        self.handle_open_browser(request)
    }

    fn browser_ready_status(&self) -> serde_json::Value {
        use serde_json::json;
        let vaults: Vec<_> = self.vault_profiles().into_iter()
            .map(|(path, id)| json!({"id":id, "name":self.vault_name(&path)})).collect();
        json!({"state":"ready", "name":self.vault_name(&self.vault_path), "appearance":self.config.appearance(),
            "typography":self.config.typography, "allVaults":self.all_vaults, "vaults":vaults,
            "selectedVault":self.config.vault.managed_id, "crtGlitch":self.config.crt_glitch,
            "supportsPasskeys":cfg!(target_os = "macos")})
    }

    fn handle_open_browser(&mut self, request: crate::browser_bridge::Request) -> serde_json::Value {
        use crate::browser_bridge::{failure, success, Request};
        use crate::browser_login;
        use serde_json::json;
        #[cfg(target_os = "macos")]
        let request = match request {
            Request::StartPasskey { origin, rp_id, challenge, allowed } => {
                return self.start_browser_passkey(origin, rp_id, challenge, allowed);
            }
            Request::StartPasskeyRegistration { origin, rp_id, challenge, excluded, user_name, user_handle } => {
                return self.start_browser_passkey_registration(origin, rp_id, challenge, excluded, user_name, user_handle);
            }
            Request::SearchPasskeyEntries { origin, id, vault, query, offset } => {
                return self.search_browser_passkey_entries(&origin, &id, &vault, &query, offset);
            }
            Request::ApprovePasskey { origin, id, choice } => {
                return self.approve_browser_passkey(&origin, &id, choice);
            }
            Request::PasskeyStatus { origin, id } => return self.browser_passkey_status(&origin, &id),
            Request::CancelPasskey { origin, id } => {
                self.cancel_browser_passkey(&origin, &id);
                return success(json!({}));
            }
            other => other,
        };
        if let Request::SearchEntries { query } = request {
            if query.len() > 1024 { return failure("search", "Enter a shorter search."); }
            self.last_activity = TimeoutStart::now();
            return success(self.browser_search_entries(&query));
        }
        if let Request::ManualEntry { vault: id, id: entry_id } = request {
            let result = self.browser_vault(&id, true).and_then(|vault| {
                let entry = vault.entries.iter().find(|entry| entry.id == entry_id).ok_or("This entry is no longer available.")?;
                let sections: Vec<_> = browser_login::manual_sections(entry).collect();
                let profile = std::iter::once(&self.config.vault).chain(&self.config.recent_vaults).find(|profile| profile.vault_id == id);
                Ok(json!({"state":"ready", "sections":sections, "revision":entry.updated_at,
                    "readOnly":profile.is_some_and(|profile| profile.cloud.read_only)}))
            });
            return match result {
                Ok(data) => {
                    self.last_activity = TimeoutStart::now();
                    success(data)
                }
                Err(error) => failure("vault", error),
            };
        }
        let origin = match &request {
            Request::List { origin } | Request::Fill { origin, .. } | Request::Code { origin, .. }
            | Request::ManualFill { origin, .. } | Request::SetEntryWebsite { origin, .. }
            | Request::Save { origin, .. } | Request::ReviewLogin { origin, .. } | Request::SaveReviewedLogin { origin, .. } => origin,
            _ => unreachable!(),
        };
        let site = match browser_login::origin(origin).and_then(|value| if &value == origin { Ok(value) } else { Err("Invalid origin.".into()) }) {
            Ok(site) => site,
            Err(_) => return failure("site", "Open a website using HTTPS."),
        };
        let Some(vault) = self.vault.as_ref() else {
            return success(json!({"state":"locked"}));
        };
        let vault_id = vault.vault_id.clone();
        let name = self.vault_name(&self.vault_path);
        let result = match request {
            Request::List { .. } => {
                let logins = browser_login::list(vault, &site);
                let other_logins = self.browser_other_logins(&site, 100 - logins.len());
                Ok(json!({
                    "state":"ready", "name":name, "vault":vault_id, "canSaveUsername":!self.config.vault.cloud.read_only,
                    "logins":logins, "otherLogins":other_logins, "allVaults":self.all_vaults,
                    "selectedVault":self.config.vault.managed_id,
                }))
            }
            Request::Fill { vault: required, id, .. } => self.browser_vault(&required, false).and_then(|vault| {
                browser_login::fill(&vault, &site, &id)
                    .map(|credential| json!({"state":"ready", "credential":credential}))
            }),
            Request::ManualFill { vault: required, id, section, revision, fields, .. } => self.browser_vault(&required, true).and_then(|vault| {
                let entry = vault.entries.iter().find(|entry| entry.id == id && entry.updated_at == revision)
                    .ok_or("The entry changed. Open it again before filling.")?;
                browser_login::manual_fill(entry, &section, fields)
                    .map(|credential| json!({"state":"ready", "credential":credential}))
            }),
            Request::SetEntryWebsite { vault: required, id, section, revision, .. } =>
                self.browser_set_entry_website(&required, &id, &section, &site, revision)
                    .map(|()| json!({"state":"ready"})),
            Request::Code { vault: required, id, .. } => self.browser_vault(&required, false).and_then(|vault| {
                browser_login::code(&vault, &site, &id, now_secs().max(0) as u64)
                    .map(|code| json!({"state":"ready", "code":code}))
            }),
            Request::ReviewLogin { username, password, .. } => {
                let password = zeroize::Zeroizing::new(password);
                if username.trim().is_empty() || username.len() > 4096 || password.is_empty() || password.len() > 65536 {
                    return failure("vault", "Enter a valid username and password.");
                }
                return success(self.browser_review_login(&site, &username, &password));
            }
            Request::SaveReviewedLogin { vault: required, id, revision, username, password, .. } => {
                let password = zeroize::Zeroizing::new(password);
                if username.trim().is_empty() || username.len() > 4096 || password.is_empty() || password.len() > 65536 {
                    return failure("vault", "Enter a valid username and password.");
                }
                self.browser_save_to_vault(&required, &site, id.as_deref(), revision, &username, &password)
                    .map(|()| json!({"state":"ready"}))
            }
            Request::Save { vault: required, id, username, password, username_only, .. } if required == vault_id => {
                if self.config.vault.cloud.read_only {
                    return failure("read-only", "This iCloud vault is read-only.");
                }
                let password = zeroize::Zeroizing::new(password);
                if self.mode != Mode::View || self.pending_remote.is_some() || self.delete_auth.is_some()
                    || self.delete_request.is_some() {
                    return failure("busy", "Finish the open edit or vault operation in Sifra, then try again.");
                }
                let backup = vault.clone();
                let vault = self.vault.as_mut().expect("unlocked vault");
                let outcome = if username_only {
                    if !password.is_empty() {
                        return failure("vault", "Only the username can be saved at this step.");
                    }
                    browser_login::save_username(vault, &site, id.as_deref(), &username)
                } else {
                    browser_login::save(vault, &site, id.as_deref(), &username, &password)
                };
                outcome.and_then(|()| self.save_browser_vault().map_err(|error| {
                        self.vault = Some(backup);
                        error
                    }))
                    .map(|()| json!({"state":"ready"}))
            }
            _ => return failure("vault-changed", "The selected vault changed. Reopen the Sifra extension."),
        };
        match result {
            Ok(value) => {
                self.last_activity = TimeoutStart::now();
                success(value)
            }
            Err(error) => failure("vault", error),
        }
    }
}

impl SifraApp {
    fn quit_window(&mut self, ctx: &egui::Context) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(tray) = &mut self.tray {
            tray.quitting = true;
        }
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn handle_tray(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        use crate::tray::{self, Action};

        let Some(tray) = &self.tray else { return };
        let action = tray.actions.try_recv().ok();
        if tray.quitting {
            return;
        }
        if ctx.input(|input| input.viewport().close_requested()) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if self.needs_discard_confirmation() {
                egui::Popup::close_all(ctx);
                self.request_editor_close(EditorClose::Window);
            } else {
                tray.hide_window(ctx, frame);
            }
        }
        let quit_shortcut = ctx.input_mut(|input| {
            input.consume_key(egui::Modifiers::COMMAND, egui::Key::Q)
        });
        match if quit_shortcut { Some(Action::Quit) } else { action } {
            Some(Action::Open) => { tray::show_window(ctx, frame); }
            Some(Action::Sync) if self.screen != Screen::Unlocked || self.pending_remote.is_some() => {
                tray::show_window(ctx, frame);
            }
            Some(Action::Sync) if self.mode != Mode::View => {
                tray::show_window(ctx, frame);
                self.toast("Finish editing to sync.", ToastKind::Info);
            }
            Some(Action::Sync) => self.check_cloud(ctx),
            Some(Action::Quit) if self.needs_discard_confirmation() => {
                tray::show_window(ctx, frame);
                egui::Popup::close_all(ctx);
                self.request_editor_close(EditorClose::Quit);
            }
            Some(Action::Quit) => self.quit_window(ctx),
            Some(Action::ToggleAutostart) => {
                if let Some(Err(error)) = self.tray.as_ref().map(tray::Tray::toggle_autostart) {
                    tray::show_window(ctx, frame);
                    self.toast(format!("Could not change Launch at login: {error}"), ToastKind::Bad);
                }
            }
            #[cfg(target_os = "linux")]
            Some(Action::Unavailable) => ctx.send_viewport_cmd(ViewportCommand::Visible(true)),
            None => {}
        }
    }
}

impl eframe::App for SifraApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(key) = self.local_archive_key.as_deref() {
            let _ = self.password_audit.pause(key, now_secs());
        }
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.auto_lock_check(ctx);
        self.clear_clipboard(ctx);
        self.poll_cloud(ctx);
        self.tick_cloud_sync(ctx);
        if self.screen == Screen::Unlocked
            && ctx.input(|input| input.viewport().visible() == Some(false))
            && (!self.syncing_settings_vaults.is_empty()
                || self.settings_vault.as_ref().is_some_and(|worker| worker.cloud_busy))
        {
            self.update_vault_settings(ctx, false);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.poll_browser(ctx, _frame);
            self.poll_device_unlock();
            if self.device_unlock.is_some() {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.handle_tray(ctx, _frame);
            if self.tray.is_some() {
                return;
            }
        }
        if ctx.input(|input| input.viewport().close_requested()) && self.needs_discard_confirmation() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            egui::Popup::close_all(ctx);
            self.request_editor_close(EditorClose::Window);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx();
        theme::set_appearance(ctx, self.config.appearance());
        theme::set_crt_glitch(self.config.crt_glitch);
        theme::set_typography(ctx, self.config.typography);
        self.frame_count += 1;
        if self.view != View::PasswordAudit {
            self.audited_detail = None;
            if self.mode == Mode::View && !self.cloud_foreground && self.pending_remote.is_none() {
                if let Some(origin) = self.audit_scope.take() {
                    let view = self.view.clone();
                    let search = self.search.clone();
                    if let Err(error) = self.open_browsing_vault(origin) { self.toast(error, ToastKind::Bad); }
                    self.view = view;
                    self.search = search;
                }
            }
        }
        #[cfg(target_os = "macos")]
        self.poll_password_panel(ctx);
        self.update_password_audit(ctx, false);
        #[cfg(target_os = "macos")]
        {
            if !self.demo && self.screen != Screen::Locked && self.mode == Mode::View
                && self.settings.cloud_import_form.is_none() && !self.cloud_foreground && self.pairing_panel.is_none()
            {
                match cloud::icloud::take_invite() {
                    Some(Ok(())) => {
                        let primary = self.screen == Screen::Onboarding;
                        let mut form = CloudImportForm::new(cloud::Provider::ICloud);
                        if primary {
                            self.onboarding.existing_mode = true;
                            self.onboarding.restore_cloud = true;
                        } else {
                            self.settings.open = true;
                        }
                        if let Err(error) = self.list_cloud_vaults(&mut form, primary) {
                            self.settings.vault_error = Some(error);
                        }
                        self.settings.cloud_import_form = Some(form);
                    }
                    Some(Err(error)) => self.toast(error, ToastKind::Bad),
                    None => {}
                }
            }
        }
        self.handle_shortcuts(ctx);
        self.handle_editor_tab(ctx);
        self.handle_screenshot(ctx, _frame);
        self.draw(ctx, _frame);
        self.draw_backup(ctx);
        self.website_icons.update(ctx, self.config.website_icons && !self.demo);
        if ctx.input(|i| i.pointer.any_released()) {
            self.drag = None;
        }
    }
}
// ----------------------------------------------------------------------
// Free-standing widgets
// ----------------------------------------------------------------------

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq)]
enum ButtonTone {
    Primary,
    Secondary,
    Ghost,
    AccentSoft,
    Danger,
    DangerGhost,
}

fn button_with_icon(ui: &mut egui::Ui, label: &str, icon: Option<Icon>, tone: ButtonTone) -> bool {
    let (fg, bg, border, pad, height) = match tone {
        ButtonTone::Primary => (theme::on_accent(), theme::c_accent(), None, 15.0, 32.0),
        ButtonTone::Secondary => (
            theme::c_text(),
            theme::c_card(),
            Some(theme::c_border()),
            14.0,
            32.0,
        ),
        ButtonTone::Ghost => (theme::c_dim(), Color32::TRANSPARENT, None, 10.0, 30.0),
        ButtonTone::AccentSoft => (
            theme::c_accent(),
            theme::c_accent_soft(),
            Some(theme::accent_border()),
            13.0,
            30.0,
        ),
        ButtonTone::Danger => (
            theme::c_red(),
            theme::danger_bg(),
            Some(theme::danger_border()),
            14.0,
            32.0,
        ),
        ButtonTone::DangerGhost => (theme::c_red(), Color32::TRANSPARENT, None, 12.0, 32.0),
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), theme::medium(12.5), fg);
    let icon_w = if icon.is_some() { 21.0 } else { 0.0 };
    let width = galley.size().x + pad * 2.0 + icon_w + if icon.is_some() { 6.0 } else { 0.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label));
    let hovered = resp.hovered();
    let bg = if hovered {
        match tone {
            ButtonTone::Primary => theme::c_accent_hover(),
            ButtonTone::Secondary => theme::c_card_hover(),
            ButtonTone::Ghost => theme::subtle_bg(),
            ButtonTone::AccentSoft => theme::c_accent_soft(),
            ButtonTone::Danger => theme::danger_bg_hover(),
            ButtonTone::DangerGhost => theme::danger_bg_hover(),
        }
    } else {
        bg
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    if let Some(stroke_color) = border {
        let stroke_color = if resp.has_focus() { theme::c_accent() } else { stroke_color };
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, stroke_color),
            StrokeKind::Inside,
        );
    }
    let content_w = icon_w + galley.size().x + if icon.is_some() { 6.0 } else { 0.0 };
    let start = rect.center().x - content_w / 2.0;
    if let Some(icon) = icon {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(Pos2::new(start + icon_w / 2.0, rect.center().y), Vec2::splat(19.0)),
            icon,
            if tone == ButtonTone::Secondary { theme::c_accent() } else { fg },
            1.5,
        );
    }
    ui.painter().galley(
        Pos2::new(
            start + icon_w + if icon.is_some() { 6.0 } else { 0.0 },
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        fg,
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn wide_button(ui: &mut egui::Ui, label: &str, icon: Option<Icon>, tone: ButtonTone) -> bool {
    wide_button_with_size(ui, label, icon, tone, 34.0, 12.5)
}

fn large_onboarding_button(ui: &mut egui::Ui, label: &str, icon: Icon) -> bool {
    wide_button_with_size(ui, label, Some(icon), ButtonTone::Ghost, 44.0, 18.0)
}

fn wide_button_with_size(
    ui: &mut egui::Ui, label: &str, icon: Option<Icon>, tone: ButtonTone, height: f32, font_size: f32,
) -> bool {
    let full = ui.available_width();
    let (fg, bg) = match tone {
        ButtonTone::Primary => (theme::on_accent(), theme::c_accent()),
        ButtonTone::Secondary => (theme::c_text(), theme::c_card()),
        ButtonTone::Ghost => (theme::c_accent(), Color32::TRANSPARENT),
        _ => (theme::c_text(), theme::c_card()),
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), theme::medium(font_size), fg);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(full, height), Sense::click());
    let hovered = resp.hovered();
    let bg = if hovered {
        if tone == ButtonTone::Primary {
            theme::c_accent_hover()
        } else {
            theme::c_card_hover()
        }
    } else {
        bg
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    if tone == ButtonTone::Secondary {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, theme::c_border()),
            StrokeKind::Inside,
        );
    }
    let icon_w = if icon.is_some() { 21.0 } else { 0.0 };
    let content_w = icon_w + if icon.is_some() { 8.0 } else { 0.0 } + galley.size().x;
    let start = if tone == ButtonTone::Ghost { rect.left() + 8.0 } else { rect.center().x - content_w / 2.0 };
    if let Some(icon) = icon {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(Pos2::new(start + icon_w / 2.0, rect.center().y), Vec2::splat(19.0)),
            icon,
            fg,
            1.5,
        );
    }
    ui.painter().galley(
        Pos2::new(
            start + icon_w + if icon.is_some() { 8.0 } else { 0.0 },
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        fg,
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

#[allow(dead_code)]
fn small_wide_button(ui: &mut egui::Ui, label: &str, icon: Option<Icon>) -> bool {
    let full = ui.available_width();
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_string(), theme::medium(11.5), theme::c_dim());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(full, 27.0), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), theme::c_card());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let icon_w = if icon.is_some() { 15.0 } else { 0.0 };
    let content_w = icon_w + if icon.is_some() { 7.0 } else { 0.0 } + galley.size().x;
    let start = rect.center().x - content_w / 2.0;
    if let Some(icon) = icon {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(Pos2::new(start + 7.0, rect.center().y), Vec2::splat(13.0)),
            icon,
            if hovered {
                theme::c_text()
            } else {
                theme::c_faint()
            },
            1.4,
        );
    }
    ui.painter().galley(
        Pos2::new(
            start + icon_w + if icon.is_some() { 7.0 } else { 0.0 },
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        if hovered {
            theme::c_text()
        } else {
            theme::c_dim()
        },
    );
    resp.clicked()
}

#[allow(dead_code)]
fn primary_small(ui: &mut egui::Ui, label: &str, icon: Icon) -> bool {
    button_with_icon(ui, label, Some(icon), ButtonTone::Primary)
}

/// A six-dot grip that starts a mouse drag. It is deliberately larger than a
/// tiny chevron so the whole row is easy to grab.
fn drag_handle(ui: &mut egui::Ui, dragging: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(26.0, 30.0), Sense::click_and_drag());
    let hovered = resp.hovered();
    if hovered || dragging {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(6),
            if dragging {
                theme::c_accent_soft()
            } else {
                theme::c_card_hover()
            },
        );
    }
    icons::paint(
        ui.painter(),
        rect.shrink(2.0),
        Icon::Grip,
        if dragging {
            theme::c_accent()
        } else if hovered {
            theme::c_text()
        } else {
            theme::c_dim()
        },
        1.6,
    );
    if hovered || dragging {
        ui.ctx().set_cursor_icon(if dragging {
            egui::CursorIcon::Grabbing
        } else {
            egui::CursorIcon::Grab
        });
    }
    resp.on_hover_text("Drag to reorder")
}

fn dragged_from(drag: &Option<DragState>, group: &DragGroup) -> Option<usize> {
    drag.as_ref().filter(|d| &d.group == group).map(|d| d.from)
}

/// The insertion point under the mouse, in the range 0..=rows.len().
fn drop_target(
    drag: &Option<DragState>,
    group: &DragGroup,
    ui: &egui::Ui,
    rows: &[(usize, Rect)],
) -> Option<usize> {
    let active = drag.as_ref()?;
    if &active.group != group || rows.is_empty() {
        return None;
    }
    let pointer = ui.ctx().input(|i| i.pointer.latest_pos())?;
    let mut target = rows.len();
    for (idx, rect) in rows {
        if pointer.y < rect.center().y {
            target = *idx;
            break;
        }
    }
    Some(target)
}

fn field_drop(
    ui: &egui::Ui,
    drag: &Option<DragState>,
    section_id: &str,
    rows: &[(usize, Rect)],
    area: Rect,
    actions: &mut Vec<Action>,
) {
    let Some(drag) = drag.as_ref().filter(|drag| matches!(drag.group, DragGroup::Fields(_))) else {
        return;
    };
    let bounds = Rect::from_min_max(area.min, Pos2::new(area.right(), ui.cursor().top()));
    let Some(pointer) = ui.ctx().input(|input| input.pointer.latest_pos())
        .filter(|pointer| bounds.intersect(ui.clip_rect()).contains(*pointer))
    else {
        return;
    };
    let target = rows.iter().position(|(_, row)| pointer.y < row.center().y).unwrap_or(rows.len());
    if rows.is_empty() {
        let y = bounds.bottom() - 22.0;
        ui.painter().hline(bounds.x_range(), y, Stroke::new(2.0_f32, theme::c_accent()));
    } else {
        paint_drop_line(ui, rows, target);
    }
    if ui.ctx().input(|input| input.pointer.any_released()) {
        actions.push(Action::MoveField(drag.id.clone(), section_id.to_string(), target));
    }
}

fn scroll_during_drag(ui: &egui::Ui, drag: &Option<DragState>) {
    if drag.is_none() {
        return;
    }
    let viewport = ui.clip_rect();
    let Some(pointer) = ui.ctx().input(|input| {
        input.pointer.primary_down().then(|| input.pointer.latest_pos()).flatten()
    }).filter(|pointer| viewport.contains(*pointer)) else {
        return;
    };
    let edge = 36.0;
    let speed = (edge - (pointer.y - viewport.top())).max(0.0)
        - (edge - (viewport.bottom() - pointer.y)).max(0.0);
    if speed != 0.0 {
        ui.scroll_with_delta(Vec2::new(0.0, speed * 0.3));
        ui.ctx().request_repaint();
    }
}

fn paint_drop_line(ui: &egui::Ui, rows: &[(usize, Rect)], target: usize) {
    if rows.is_empty() {
        return;
    }
    let y = if target == 0 {
        rows[0].1.top() - 3.0
    } else {
        rows[target.min(rows.len()) - 1].1.bottom() + 3.0
    };
    let left = rows[0].1.left();
    let right = rows[0].1.right();
    let painter = ui.painter();
    painter.line_segment(
        [Pos2::new(left, y), Pos2::new(right, y)],
        Stroke::new(2.0_f32, theme::c_accent()),
    );
    painter.circle_filled(Pos2::new(left, y), 3.0, theme::c_accent());
    painter.circle_filled(Pos2::new(right, y), 3.0, theme::c_accent());
}

fn inline_label_input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
    inline_input(ui, egui::TextEdit::singleline(value).font(FontId::proportional(13.0))
        .hint_text(theme::placeholder(hint)), width);
}

fn inline_input(ui: &mut egui::Ui, editor: egui::TextEdit<'_>, width: f32) -> egui::Response {
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.add_sized(Vec2::new((width - 18.0).max(1.0), 20.0), editor.frame(egui::Frame::NONE))
        })
        .inner
}

fn nerd_guide(ui: &mut egui::Ui) {
    let width = (ui.available_width() - 24.0).max(120.0);
    egui::Frame::new()
        .fill(theme::c_card())
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(width);
            ui.label(theme::heading("Guide", 13.0));
            ui.add_space(5.0);
            ui.label(RichText::new("Field suffixes").size(11.5).color(theme::c_dim()));
            egui::Grid::new("nerd-suffixes").spacing(Vec2::new(6.0, 4.0)).show(ui, |ui| {
                nerd_mark_chip(ui, "!", "password");
                nerd_mark_chip(ui, "%", "secret");
                nerd_mark_chip(ui, "#", "paragraph");
                ui.end_row();
                nerd_mark_chip(ui, ">", "link");
                nerd_mark_chip(ui, "@", "email");
                nerd_mark_chip(ui, "~", "one-time code");
                ui.end_row();
                nerd_mark_chip(ui, "^", "passkey");
                ui.end_row();
            });
            ui.add_space(5.0);
            ui.label(RichText::new("Example").size(11.5).color(theme::c_dim()));
            ui.label(
                RichText::new(r#"# Account
#work #cloud

Username: alex
Password!: example-password
PIN%: 0123
Authenticator code~: {"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30,"epoch":0}
Passkey^: {"credential_id":"c2lmcmEtZGVtby1jcmVkZW50aWFsLWlkLTAwMDAwMDE=","relying_party":"example.com","user_name":"alex","user_handle":"c2lmcmEtZGVtby1hbGV4","private_key":"c2lmcmEtZGVtby1wcml2YXRlLWtleS0wMDAwMDAwMDA="}
Notes#:
  First line.
  Second line."#)
                .font(theme::mono(10.5))
                .color(theme::c_faint()),
            );
        });
}

fn nerd_mark_chip(ui: &mut egui::Ui, mark: &str, name: &str) {
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(mark)
                        .font(theme::mono(11.0))
                        .color(theme::c_accent()),
                );
                ui.label(RichText::new(name).size(11.5).color(theme::c_dim()));
            });
        });
}

fn field_label(ui: &mut egui::Ui, label: &str) {
    ui.label(
        RichText::new(label)
            .size(10.5)
            .font(theme::medium(9.5))
            .color(theme::c_faint()),
    );
}

fn password_strength_bar(ui: &mut egui::Ui, level: u8, width: f32) {
    let (color, label) = match level {
        1 => (theme::c_red(), "Weak password"),
        2 => (theme::c_amber(), "Medium password strength"),
        3 => (theme::c_green(), "Strong password"),
        _ => return,
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 3.0), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, label));
    let bar = Rect::from_min_size(rect.min, Vec2::new(width * f32::from(level) / 3.0, rect.height()));
    ui.painter().rect_filled(bar, 2.0, color);
}

fn strength_line(ui: &mut egui::Ui, password: &str) {
    let (score, label) = strength(password);
    if password.is_empty() {
        return;
    }
    let color = match score {
        0 | 1 => theme::c_red(),
        2 => theme::c_amber(),
        3 => theme::c_green(),
        _ => theme::c_teal(),
    };
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(146.0, 4.0), Sense::hover());
        let gap = 3.0;
        let seg_w = (rect.width() - gap * 3.0) / 4.0;
        for i in 0..4 {
            let seg = Rect::from_min_size(
                Pos2::new(rect.left() + i as f32 * (seg_w + gap), rect.top()),
                Vec2::new(seg_w, 4.0),
            );
            ui.painter().rect_filled(
                seg,
                CornerRadius::same(2),
                if i < score { color } else { theme::c_border() },
            );
        }
        ui.add_space(4.0);
        ui.label(RichText::new(label).size(11.0).color(if score >= 3 {
            theme::c_green()
        } else {
            color
        }));
    });
}

fn error_line(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(theme::danger_bg())
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(9, 7))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(12.0).color(theme::c_red()));
        });
}

fn appearance_chip(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let fg = if selected {
        theme::c_accent()
    } else {
        theme::c_dim()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(84.0, 30.0), Sense::click());
    let bg = if selected {
        theme::c_accent_soft()
    } else if resp.hovered() {
        theme::c_card_hover()
    } else {
        theme::c_input()
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(
            1.0_f32,
            if selected {
                theme::c_accent()
            } else {
                theme::c_border()
            },
        ),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::medium(12.0),
        fg,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn nav_row(ui: &mut egui::Ui, icon: Icon, label: &str, count: impl ToString, active: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
    let hovered = resp.hovered();
    let accent_hover = hovered && !active;
    if active {
        theme::paint_selection(ui.painter(), rect, 8);
    } else if hovered {
        ui.painter().rect_filled(rect, 8, theme::c_accent_hover());
    }
    icons::paint(
        ui.painter(),
        Rect::from_center_size(
            Pos2::new(rect.left() + 17.0, rect.center().y),
            Vec2::splat(15.0),
        ),
        icon,
        if accent_hover {
            theme::on_accent()
        } else if active {
            theme::c_accent()
        } else {
            theme::c_dim()
        },
        1.45,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 32.0, rect.center().y),
        Align2::LEFT_CENTER,
        elide(
            ui,
            label,
            theme::mono(12.5),
            (rect.width() - 54.0).max(20.0),
        ),
        theme::mono(12.5),
        if accent_hover {
            theme::on_accent()
        } else if active {
            theme::c_text()
        } else {
            theme::c_dim()
        },
    );
    ui.painter().text(
        Pos2::new(rect.right() - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        count.to_string(),
        FontId::proportional(10.5),
        if accent_hover {
            theme::on_accent()
        } else {
            theme::c_faint()
        },
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn sort_control(ui: &mut egui::Ui, az: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), theme::c_card());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let label = if az { "A to Z" } else { "Recently updated" };
    ui.painter().text(
        Pos2::new(rect.left() + 3.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(10.5),
        theme::c_faint(),
    );
    icons::paint(
        ui.painter(),
        Rect::from_center_size(
            Pos2::new(rect.right() - 10.0, rect.center().y),
            Vec2::splat(12.0),
        ),
        Icon::ChevronDown,
        theme::c_faint(),
        1.2,
    );
    resp.on_hover_text(if az {
        "Switch to recently updated"
    } else {
        "Switch to A to Z"
    })
    .clicked()
}

fn tag_row(ui: &mut egui::Ui, tag: &str, count: usize, active: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::click());
    let hovered = resp.hovered();
    let accent_hover = hovered && !active;
    if active {
        theme::paint_selection(ui.painter(), rect, 7);
    } else if hovered {
        ui.painter().rect_filled(rect, 7, theme::c_accent_hover());
    }
    ui.painter().text(
        Pos2::new(rect.left() + 17.0, rect.center().y),
        Align2::LEFT_CENTER,
        "#",
        theme::medium(11.5),
        if accent_hover {
            theme::on_accent()
        } else if active {
            theme::c_accent()
        } else {
            theme::c_faint()
        },
    );
    ui.painter().text(
        Pos2::new(rect.left() + 32.0, rect.center().y),
        Align2::LEFT_CENTER,
        elide(
            ui,
            tag,
            FontId::proportional(12.0),
            (rect.width() - 54.0).max(20.0),
        ),
        FontId::proportional(12.0),
        if accent_hover {
            theme::on_accent()
        } else if active {
            theme::c_text()
        } else {
            theme::c_dim()
        },
    );
    ui.painter().text(
        Pos2::new(rect.right() - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        count.to_string(),
        FontId::proportional(10.5),
        if accent_hover {
            theme::on_accent()
        } else {
            theme::c_faint()
        },
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn item_row_frame(ui: &mut egui::Ui, height: f32, selected: bool) -> (Rect, egui::Response) {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    if selected {
        theme::paint_selection(ui.painter(), rect, 9);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, 9, theme::c_card());
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    (rect, resp)
}

fn entry_row(ui: &mut egui::Ui, entry: &Entry, selected: bool, texture: Option<&egui::TextureHandle>, vault_name: Option<&str>) -> egui::Response {
    let other_vault = vault_name.is_some();
    let height = if other_vault { 70.0 } else { 56.0 };
    let (rect, resp) = item_row_frame(ui, height, selected);
    let avatar = Rect::from_center_size(
        Pos2::new(rect.left() + 25.0, rect.center().y),
        Vec2::splat(34.0),
    );
    icon_cache::paint(ui, avatar, texture, entry);

    let right_pad = if entry.favorite { 30.0 } else { 12.0 };
    let text_w = (rect.width() - 52.0 - right_pad).max(40.0);
    let title = if entry.title.trim().is_empty() {
        "Untitled"
    } else {
        entry.title.trim()
    };
    let text_y = rect.center().y - if other_vault { 8.0 } else { 0.0 };
    ui.painter().text(
        Pos2::new(rect.left() + 50.0, text_y - 8.5),
        Align2::LEFT_CENTER,
        elide(ui, title, theme::medium(12.8), text_w),
        theme::medium(12.8),
        if other_vault { theme::c_dim().gamma_multiply(0.93) } else { theme::c_text() },
    );
    ui.painter().text(
        Pos2::new(rect.left() + 50.0, text_y + 9.5),
        Align2::LEFT_CENTER,
        elide(ui, &entry.subtitle(), FontId::proportional(11.2), text_w),
        FontId::proportional(11.2),
        theme::c_faint(),
    );
    if let Some(name) = vault_name {
        ui.painter().text(
            Pos2::new(rect.left() + 50.0, text_y + 25.0),
            Align2::LEFT_CENTER,
            elide(ui, name, FontId::proportional(11.2), text_w),
            FontId::proportional(11.2),
            theme::c_dim().gamma_multiply(0.93),
        );
    }
    if entry.favorite {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(rect.right() - 15.0, rect.center().y),
                Vec2::splat(12.0),
            ),
            Icon::StarFilled,
            if other_vault { theme::c_faint() } else { theme::c_amber() },
            1.2,
        );
    }
    resp
}

fn elide(ui: &egui::Ui, text: &str, font: FontId, max_width: f32) -> String {
    let text = text.trim();
    if max_width <= 12.0 {
        return String::new();
    }
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), theme::c_text());
    if galley.size().x <= max_width {
        return text.to_string();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let test = format!("{out}{ch}…");
        let width = ui
            .painter()
            .layout_no_wrap(test, font.clone(), theme::c_text())
            .size()
            .x;
        if width > max_width {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

fn clean_url_for_display(url: &str) -> String {
    crate::model::clean_url(url)
}

fn section_sep(ui: &mut egui::Ui) {
    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0, theme::c_border_soft());
    ui.add_space(2.0);
}

fn section_card(
    ui: &mut egui::Ui,
    title: &str,
    meta: Option<&str>,
    content: impl FnOnce(&mut egui::Ui),
) {
    let width = ui.available_width();
    data_card(ui, |ui| {
        ui.set_width((width - 34.0).max(120.0));
        if !title.is_empty() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(title)
                        .font(theme::semibold(13.0))
                        .color(theme::c_text()),
                );
                if let Some(meta) = meta {
                    ui.add_space(4.0);
                    ui.label(RichText::new(meta).size(11.0).color(theme::c_faint()));
                }
            });
            ui.add_space(7.0);
            section_sep(ui);
        }
        content(ui);
    });
}

fn card_at(ui: &mut egui::Ui, width: f32, content: impl FnOnce(&mut egui::Ui)) -> Rect {
    data_card(ui, |ui| {
        ui.set_width((width - 34.0).max(140.0));
        ui.spacing_mut().item_spacing.y = 5.0;
        content(ui);
    })
}

fn data_card(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) -> Rect {
    let frame = egui::Frame::new()
        .fill(theme::c_card())
        .stroke(Stroke::new(1.0_f32, theme::c_border_soft()))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16));
    textured_frame(ui, frame, content)
}

fn textured_frame(ui: &mut egui::Ui, frame: egui::Frame, content: impl FnOnce(&mut egui::Ui)) -> Rect {
    let mut frame = frame.begin(ui);
    let grain = frame.content_ui.painter().add(egui::Shape::Noop);
    content(&mut frame.content_ui);
    let rect = frame.frame.fill_rect(frame.content_ui.min_rect());
    if ui.is_rect_visible(rect) {
        let radius = frame.frame.corner_radius;
        frame.content_ui.painter().set(grain, egui::Shape::Vec(vec![
            theme::crt_grain(ui.ctx(), rect, radius, 0.55),
            theme::crt_border(rect, radius),
        ]));
    }
    frame.end(ui).rect
}

#[allow(dead_code)]
fn card_title(ui: &mut egui::Ui, title: &str, meta: Option<&str>) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(title)
                .font(theme::semibold(12.5))
                .color(theme::c_text()),
        );
        if let Some(meta) = meta {
            ui.add_space(4.0);
            ui.label(RichText::new(meta).size(10.5).color(theme::c_faint()));
        }
    });
    ui.add_space(6.0);
    section_sep(ui);
}

fn entry_tags(ui: &mut egui::Ui, tags: &[String], actions: &mut Vec<Action>) {
    if tags.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        for tag in tags {
            if ui.link(RichText::new(format!("#{tag}")).color(theme::c_accent())).clicked() {
                actions.push(Action::FilterTag(tag.clone()));
            }
        }
    });
}

fn edit_tags(ui: &mut egui::Ui, entry_id: &str, tags: &mut Vec<String>, known_tags: &[(String, usize)]) {
    let mut remove = None;
    let mut add = None;
    ui.horizontal_wrapped(|ui| {
        for (index, tag) in tags.iter().enumerate() {
            if ui.small_button(format!("#{tag} ×")).on_hover_text("Remove tag").clicked() {
                remove = Some(index);
            }
        }
        if let Some(index) = remove {
            tags.remove(index);
        }

        let button = ui.link(RichText::new("Add tag").color(theme::c_accent()));
        let popup_id = Id::new(("entry-tag-picker", entry_id));
        let input_id = popup_id.with("name");
        egui::Popup::menu(&button)
            .id(popup_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                let mut name =
                    ui.data_mut(|data| data.get_temp::<String>(input_id).unwrap_or_default());
                ui.horizontal(|ui| {
                    let input = ui.add(
                        egui::TextEdit::singleline(&mut name)
                            .id(input_id)
                            .desired_width(150.0)
                            .hint_text(theme::placeholder("Search or create a tag")),
                    );
                    if button.clicked() {
                        input.request_focus();
                    }
                    let query = name.trim().trim_start_matches('#');
                    let already_applied = tags.iter().any(|old| old.eq_ignore_ascii_case(query));
                    let existing = known_tags.iter().find(|(tag, _)| tag.eq_ignore_ascii_case(query));
                    let can_create = valid_tag(query)
                        && !already_applied
                        && !known_tags.iter().any(|(tag, _)| tag.eq_ignore_ascii_case(query));
                    let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if enter {
                        if let Some((tag, _)) = existing {
                            add = Some(tag.clone());
                            ui.close();
                        } else if can_create {
                            add = Some(query.to_string());
                            ui.close();
                        }
                    }
                    if can_create && ui.button(format!("Create and apply #{query}")).clicked() {
                        add = Some(query.to_string());
                        ui.close();
                    }
                });
                ui.data_mut(|data| data.insert_temp(input_id, name));
                egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                    for (tag, _) in known_tags {
                        let query = ui.data(|data| data.get_temp::<String>(input_id).unwrap_or_default());
                        let query = query.trim().trim_start_matches('#');
                        if !tags.iter().any(|old| old.eq_ignore_ascii_case(tag))
                            && (query.is_empty() || tag.to_lowercase().contains(&query.to_lowercase()))
                            && ui.button(format!("#{tag}")).clicked()
                        {
                            add = Some(tag.clone());
                            ui.close();
                        }
                    }
                });
            });
        if add.is_some() {
            ui.data_mut(|data| data.insert_temp(input_id, String::new()));
        }
    });
    if let Some(tag) = add {
        if !tags.iter().any(|old| old.eq_ignore_ascii_case(&tag)) {
            tags.push(tag);
        }
    }
}

fn focus_editor_input(ctx: &egui::Context, draft: &Entry) {
    let modifiers = ctx.input(|input| input.modifiers);
    if modifiers.command || modifiers.alt || modifiers.ctrl
        || !ctx.input(|input| input.key_pressed(egui::Key::Tab))
    {
        return;
    }
    let fields: Vec<_> = std::iter::once(editor_title_id(&draft.id))
        .chain(draft.all_fields().filter(|field| field.kind != FieldKind::OneTimeCode).map(|field| editor_value_id(&field.id)))
        .collect();
    let focused = ctx.memory(|memory| memory.focused());
    let index = match focused {
        Some(id) => {
            let Some(current) = fields.iter().position(|field| *field == id) else {
                return;
            };
            let offset = if modifiers.shift { fields.len() - 1 } else { 1 };
            (current + offset) % fields.len()
        }
        None if modifiers.shift => fields.len() - 1,
        None => 0,
    };
    ctx.input_mut(|input| { input.consume_key(modifiers, egui::Key::Tab); });
    ctx.memory_mut(|memory| {
        memory.move_focus(egui::FocusDirection::None);
        memory.request_focus(fields[index]);
    });
}

fn editor_title_id(entry_id: &str) -> Id {
    Id::new(("entry-editor-title", entry_id))
}

fn editor_value_id(field_id: &str) -> Id {
    Id::new(("entry-editor-value", field_id))
}

fn editor_title_input(ui: &mut egui::Ui, title: &mut String, entry_id: &str, size: f32) {
    let editor = egui::TextEdit::singleline(title)
        .id(editor_title_id(entry_id))
        .font(theme::semibold(size))
        .hint_text(theme::placeholder("Name this item"));
    let response = input_box_widget(ui, editor, size + 5.0);
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
}

fn edit_field_value(ui: &mut egui::Ui, field: &mut Field, width: f32, show: bool, actions: &mut Vec<Action>) {
    if field.kind == FieldKind::OneTimeCode {
        if button_with_icon(ui, "Configure", Some(Icon::Totp), ButtonTone::Secondary) {
            actions.push(Action::ConfigureTotp(field.id.clone()));
        }
        return;
    }
    let id = editor_value_id(&field.id);
    let response = if field.kind == FieldKind::Multiline {
        ui.add_sized(
            Vec2::new(width, 60.0),
            egui::TextEdit::multiline(&mut field.value)
                .id(id)
                .hint_text(theme::placeholder("Value"))
                .desired_rows(3),
        )
    } else {
        let secret = field.kind.is_secret();
        let editor = egui::TextEdit::singleline(&mut field.value)
            .id(id)
            .font(FontId::proportional(14.0))
            .password(secret && !show)
            .hint_text(theme::placeholder(if secret { "Secret value" } else { "Value" }));
        inline_input(ui, editor, width)
    };
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
}

fn totp_reading(ui: &egui::Ui, config: &TotpConfig) -> Option<(String, u64)> {
    let now = now_secs().max(0) as u64;
    ui.ctx().request_repaint_after(Duration::from_millis(250));
    totp_code(config, now).zip(config.remaining(now))
}

fn code_list_row(
    ui: &mut egui::Ui,
    title: &str,
    entry: &Entry,
    texture: Option<&egui::TextureHandle>,
    config: &TotpConfig,
    selected: bool,
    actions: &mut Vec<Action>,
) -> egui::Response {
    let reading = totp_reading(ui, config);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 56.0), Sense::hover());
    let copy_width = if reading.is_some() { 40.0 } else { 0.0 };
    let split = rect.right() - copy_width;
    let open_rect = Rect::from_min_max(rect.min, Pos2::new(split, rect.bottom()));
    let response = ui.interact(open_rect, ui.make_persistent_id("open-entry"), Sense::click());
    if selected {
        theme::paint_selection(ui.painter(), rect, 9);
    } else if response.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(9), theme::c_card());
    }
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let avatar = Rect::from_center_size(
        Pos2::new(rect.left() + 25.0, rect.center().y),
        Vec2::splat(34.0),
    );
    icon_cache::paint(ui, avatar, texture, entry);
    let text_left = rect.left() + 50.0;
    let text_width = (split - text_left - 6.0).max(0.0);
    let title_font = theme::medium(12.8);
    ui.painter().text(
        Pos2::new(text_left, rect.center().y - 9.0),
        Align2::LEFT_CENTER,
        elide(ui, title, title_font.clone(), text_width),
        title_font,
        theme::c_text(),
    );
    let code_pos = Pos2::new(text_left, rect.center().y + 10.0);
    if let Some((code, remaining)) = reading {
        let code_rect = ui.painter().text(
            code_pos, Align2::LEFT_CENTER, &code, theme::mono(15.0), theme::c_text(),
        );
        ui.painter().text(
            Pos2::new(code_rect.right() + 8.0, code_pos.y),
            Align2::LEFT_CENTER,
            format!("{remaining}s"),
            FontId::proportional(11.2),
            theme::c_dim(),
        );

        let copy_rect = Rect::from_min_max(Pos2::new(split, rect.top()), rect.max);
        let copy = ui.interact(copy_rect, ui.make_persistent_id("copy-code"), Sense::click());
        if copy.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        icons::paint(
            ui.painter(),
            Rect::from_center_size(copy_rect.center(), Vec2::splat(16.0)),
            Icon::Copy,
            if copy.hovered() { theme::c_text() } else { theme::c_accent() },
            1.75,
        );
        if copy.on_hover_text("Copy one-time code").clicked() {
            actions.push(Action::Copy(code, "One-time code".into()));
        }
    } else {
        ui.painter().text(
            code_pos, Align2::LEFT_CENTER, "Code unavailable", FontId::proportional(11.2), theme::c_dim(),
        );
    }
    response
}

fn draw_totp_code(ui: &mut egui::Ui, config: &TotpConfig, actions: &mut Vec<Action>) {
    if let Some((code, remaining)) = totp_reading(ui, config) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::icon_button(ui, Icon::Copy, "Copy one-time code", 24.0, theme::c_accent()).clicked() {
                actions.push(Action::Copy(code.clone(), "One-time code".into()));
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(code).font(theme::mono(17.0)));
                ui.label(RichText::new(format!("{remaining}s")).color(theme::c_dim()));
            });
        });
    } else {
        ui.label("Code unavailable");
    }
}

fn outline_audited_field(ui: &egui::Ui, rect: Rect) {
    ui.painter().rect_stroke(
        rect.expand2(Vec2::new(4.0, 1.0)),
        CornerRadius::same(7),
        Stroke::new(1.5_f32, theme::c_red()),
        StrokeKind::Inside,
    );
}

fn detail_custom_field(
    ui: &mut egui::Ui,
    field: &Field,
    key: &str,
    shown: bool,
    actions: &mut Vec<Action>,
) {
    if field.kind == FieldKind::OneTimeCode {
        if let Some(config) = TotpConfig::decode(&field.value) {
            let label = if field.label.is_empty() { "One-time code" } else { &field.label };
            ui.label(RichText::new(label).size(12.5).color(theme::c_faint()));
            draw_totp_code(ui, &config, actions);
        }
        return;
    }

    let has_value = !field.value.is_empty();
    let text_value = match (has_value, field.kind.is_secret() && !shown) {
        (false, _) => "—",
        (true, true) => "••••••••••••",
        (true, false) => &field.value,
    };
    let font = if field.kind.is_secret() {
        theme::mono(13.0)
    } else {
        FontId::proportional(13.0)
    };

    ui.label(RichText::new(&field.label).font(theme::mono(12.5)).color(theme::c_faint()));
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        if has_value && theme::icon_button(ui, Icon::Copy, "Copy", 24.0, theme::c_accent()).clicked() {
            actions.push(Action::Copy(field.value.clone(), field.label.clone()));
        }
        if has_value && field.kind == FieldKind::Url
            && theme::icon_button(ui, Icon::External, "Open link", 24.0, theme::c_faint()).clicked()
        {
            actions.push(Action::OpenUrl(field.value.clone()));
        }
        if has_value && field.kind.is_secret()
            && theme::icon_button(
                ui,
                if shown { Icon::EyeOff } else { Icon::Eye },
                if shown { "Hide" } else { "Reveal" },
                24.0,
                theme::c_faint(),
            )
            .clicked()
        {
            actions.push(Action::ToggleReveal(key.to_string()));
        }
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.add_space(3.0);
            ui.add(egui::Label::new(RichText::new(text_value).font(font).color(theme::c_text())).wrap());
        });
    });
}

fn add_section_card(ui: &mut egui::Ui) -> bool {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 58.0), Sense::click());
    let hovered = resp.hovered();
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(11),
        if hovered {
            theme::c_card()
        } else {
            theme::c_input()
        },
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(
            1.0_f32,
            if hovered {
                theme::c_border()
            } else {
                theme::c_border_soft()
            },
        ),
        StrokeKind::Inside,
    );
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 24.0, rect.center().y),
        Vec2::splat(24.0),
    );
    ui.painter()
        .rect_filled(icon_rect, CornerRadius::same(7), theme::c_accent_soft());
    icons::paint(
        ui.painter(),
        icon_rect.shrink(6.0),
        Icon::Plus,
        theme::c_accent(),
        1.4,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 44.0, rect.center().y - 8.0),
        Align2::LEFT_CENTER,
        "Add a section",
        theme::medium(11.5),
        theme::c_text(),
    );
    ui.painter().text(
        Pos2::new(rect.left() + 44.0, rect.center().y + 8.0),
        Align2::LEFT_CENTER,
        "Your own fields, like recovery codes or bank details",
        FontId::proportional(10.0),
        theme::c_faint(),
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

#[allow(dead_code)]
fn input_box(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    password: bool,
    rows: usize,
    size: f32,
    semibold: bool,
) -> bool {
    let font = if semibold { theme::semibold(size) } else { FontId::proportional(size) };
    let (editor, height) = if rows <= 1 {
        (egui::TextEdit::singleline(value).password(password), (size + 5.0).max(20.0))
    } else {
        (egui::TextEdit::multiline(value).desired_rows(rows), rows as f32 * 19.0 + 6.0)
    };
    input_box_widget(ui, editor.font(font).hint_text(theme::placeholder(hint)), height).changed()
}

fn input_box_widget(ui: &mut egui::Ui, editor: egui::TextEdit<'_>, height: f32) -> egui::Response {
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(11, 8))
        .show(ui, |ui| {
            ui.add_sized(Vec2::new(ui.available_width(), height), editor.frame(egui::Frame::NONE))
        })
        .inner
}

#[allow(dead_code)]
fn input_box_flex(ui: &mut egui::Ui, value: &mut String, hint: &str, password: bool, size: f32) {
    let width = (ui.available_width() - 64.0).max(100.0);
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(11, 8))
        .show(ui, |ui| {
            ui.add_sized(
                Vec2::new(width, 20.0),
                egui::TextEdit::singleline(value)
                    .font(FontId::proportional(size))
                    .password(password)
                    .hint_text(theme::placeholder(hint))
                    .frame(egui::Frame::NONE),
            );
        });
}

fn aws_s3_endpoint(region: &str) -> String {
    format!("s3.{region}.amazonaws.com")
}

fn set_form_width(ui: &mut egui::Ui, preferred: f32) {
    ui.set_width((ui.ctx().content_rect().width() - 64.0).clamp(240.0, preferred));
    ui.spacing_mut().item_spacing.y = 9.0;
}

fn modal_escape(modal: &egui::ModalResponse<impl Sized>) -> bool {
    modal.is_top_modal && !modal.any_popup_open
        && modal.response.ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
}

fn form_modal(ctx: &egui::Context, id: &str) -> egui::Modal {
    egui::Modal::new(Id::new(id))
        .frame(egui::Frame::popup(&ctx.style()).inner_margin(20))
}

fn form_header(ui: &mut egui::Ui, title: &str, action: &str, enabled: bool) -> bool {
    let clicked = ui.horizontal(|ui| {
        ui.label(theme::heading(title, 21.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_enabled_ui(enabled, |ui| {
                let icon = if action == "Cancel" { Icon::X } else { Icon::ChevronLeft };
                button_with_icon(ui, action, Some(icon), ButtonTone::Ghost)
            }).inner
        }).inner
    }).inner;
    ui.separator();
    clicked
}

fn form_actions<R>(ui: &mut egui::Ui, draw: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.add_space(4.0);
    ui.separator();
    ui.with_layout(Layout::right_to_left(Align::Center), draw).inner
}

fn form_setting_row(ui: &mut egui::Ui, title: &str, control: impl FnOnce(&mut egui::Ui)) {
    if ui.available_width() < 350.0 {
        ui.label(title);
        control(ui);
    } else {
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(144.0, 30.0), Layout::left_to_right(Align::Center), |ui| {
                ui.set_min_width(144.0);
                ui.label(title);
            });
            control(ui);
        });
    }
}

fn form_pair(
    ui: &mut egui::Ui,
    left: impl FnOnce(&mut egui::Ui),
    right: impl FnOnce(&mut egui::Ui),
) {
    if ui.available_width() < 420.0 {
        left(ui);
        right(ui);
    } else {
        ui.columns(2, |columns| {
            left(&mut columns[0]);
            right(&mut columns[1]);
        });
    }
}

fn dropbox_access_dropdown(ui: &mut egui::Ui, id: &str, full: &mut bool) {
    egui::ComboBox::from_id_salt(id)
        .width(ui.available_width())
        .selected_text(if *full { "Full Dropbox" } else { "App folder" })
        .show_ui(ui, |ui| {
            ui.selectable_value(full, false, "App folder");
            ui.selectable_value(full, true, "Full Dropbox");
        });
}

fn dropbox_access_note(ui: &mut egui::Ui) {
    ui.add_space(3.0);
    ui.label(RichText::new(
        "* App folder limits Sifra’s access to its own Dropbox folder.",
    ).color(theme::c_dim()));
    ui.label(RichText::new(
        "Full Dropbox grants access to your entire Dropbox so you can sync a vault in any folder, including one you share with someone.",
    ).color(theme::c_dim()));
}

fn password_switch(ui: &mut egui::Ui, value: &mut bool, label: &str) -> bool {
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *value, label));
    let track = Rect::from_center_size(Pos2::new(rect.right() - 18.0, rect.center().y), Vec2::new(36.0, 19.0));
    let fill = if *value { theme::c_accent() } else { theme::c_border() };
    ui.painter().rect_filled(track, 10.0, fill);
    let thumb_x = if *value { track.right() - 10.0 } else { track.left() + 10.0 };
    ui.painter().circle_filled(Pos2::new(thumb_x, track.center().y), 7.0, if *value { theme::on_accent() } else { theme::c_text() });
    ui.painter().text(rect.left_center(), Align2::LEFT_CENTER, label, theme::medium(13.0), theme::c_text());
    response.changed()
}

fn s3_provider_fields(ui: &mut egui::Ui, id: &str, custom: &mut bool, endpoint: &mut String, region: &mut String) {
    const REGIONS: &[&str] = &[
        "us-east-1", "us-east-2", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-east-2",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2",
        "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5",
        "ap-southeast-6", "ap-southeast-7", "ca-central-1", "ca-west-1", "eu-central-1",
        "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2",
        "eu-west-3", "il-central-1", "me-central-1", "me-south-1", "mx-central-1", "sa-east-1",
    ];

    let was_custom = *custom;
    form_setting_row(ui, "Provider", |ui| {
        egui::ComboBox::from_id_salt((id, "provider"))
            .width(ui.available_width())
            .selected_text(if *custom { "Custom" } else { "AWS" })
            .show_ui(ui, |ui| {
                ui.selectable_value(custom, false, "AWS");
                ui.selectable_value(custom, true, "Custom");
            });
    });
    if *custom {
        if !was_custom { endpoint.clear(); }
        form_pair(ui,
            |ui| settings_text(ui, "Endpoint", endpoint, &format!("{id}-endpoint"), false),
            |ui| settings_text(ui, "Region", region, &format!("{id}-region"), false));
    } else {
        if !REGIONS.contains(&region.as_str()) { *region = "us-east-1".into(); }
        form_setting_row(ui, "Region", |ui| {
            egui::ComboBox::from_id_salt((id, "aws-region"))
                .width(ui.available_width())
                .selected_text(region.as_str())
                .show_ui(ui, |ui| {
                    for &option in REGIONS {
                        ui.selectable_value(region, option.to_owned(), option);
                    }
                });
        });
        *endpoint = aws_s3_endpoint(region);
    }
}

fn settings_text(ui: &mut egui::Ui, label: &str, value: &mut String, id: &str, password: bool) {
    ui.label(RichText::new(label).size(10.5).color(theme::c_faint()));
    ui.add_space(3.0);
    if password { revealable_password_box(ui, id, value, ""); }
    else { settings_text_input(ui, value, id, false); }
}

fn settings_text_input(ui: &mut egui::Ui, value: &mut String, id: &str, password: bool) -> egui::Response {
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.add_sized(
                Vec2::new(ui.available_width(), 24.0),
                egui::TextEdit::singleline(value)
                    .id(Id::new(id))
                    .password(password)
                    .frame(egui::Frame::NONE),
            )
        }).inner
}

fn field_kind_icon(kind: FieldKind) -> Icon {
    match kind {
        FieldKind::Text => Icon::Text,
        FieldKind::Password => Icon::Key,
        FieldKind::Secret => Icon::Lock,
        FieldKind::Multiline => Icon::Paragraph,
        FieldKind::Url => Icon::Link,
        FieldKind::Email => Icon::At,
        FieldKind::OneTimeCode => Icon::Totp,
    }
}

fn field_kind_menu(ui: &mut egui::Ui, field: &mut Field, size: f32, has_totp: bool) {
    ui.push_id(("field-kind", field.id.clone()), |ui| {
        let kind = field.kind;
        let button = theme::icon_button(
            ui, field_kind_icon(kind), kind.label(), size, theme::c_dim(),
        );
        egui::Popup::menu(&button).show(|ui| {
            ui.set_min_width(150.0);
            for option in [
                FieldKind::Text,
                FieldKind::Password,
                FieldKind::Secret,
                FieldKind::Multiline,
                FieldKind::Url,
                FieldKind::Email,
                FieldKind::OneTimeCode,
            ] {
                if option == FieldKind::OneTimeCode && has_totp && kind != option {
                    continue;
                }
                let selected = kind == option;
                let icon_id = Id::new("field-kind-menu-icon");
                let row = egui::Button::selectable(
                    selected,
                    (egui::Atom::custom(icon_id, Vec2::splat(19.0)), option.label()),
                )
                .min_size(Vec2::new(150.0, 26.0))
                .atom_ui(ui);
                if let Some(rect) = row.rect(icon_id) {
                    let tint = ui.style().interact_selectable(&row.response, selected).text_color();
                    icons::paint(ui.painter(), rect, field_kind_icon(option), tint, 1.6);
                }
                if selected {
                    let rect = row.response.rect;
                    let mark = Rect::from_center_size(Pos2::new(rect.right() - 13.0, rect.center().y), Vec2::splat(13.0));
                    icons::paint(ui.painter(), mark, Icon::Check, theme::c_accent(), 1.6);
                }
                if row.response.clicked() {
                    field.change_kind(option);
                    ui.close();
                }
            }
        });
    });
}

fn ghost_link(ui: &mut egui::Ui, label: &str, icon: Icon) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(100.0, 24.0), Sense::click());
    let hovered = resp.hovered();
    icons::paint(
        ui.painter(),
        Rect::from_center_size(
            Pos2::new(rect.left() + 7.0, rect.center().y),
            Vec2::splat(12.0),
        ),
        icon,
        if hovered {
            theme::c_accent()
        } else {
            theme::c_faint()
        },
        1.3,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 17.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(11.0),
        if hovered {
            theme::c_accent()
        } else {
            theme::c_dim()
        },
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

struct PwOutcome {
    toggle: bool,
    submitted: bool,
    changed: bool,
}

fn revealable_password_box(ui: &mut egui::Ui, id: &str, value: &mut String, hint: &str) {
    let visibility_id = ui.make_persistent_id((id, "password-visibility"));
    let frame = ui.ctx().cumulative_frame_nr();
    let mut visible = !value.is_empty() && ui.data(|data| {
        data.get_temp::<(u64, bool)>(visibility_id)
            .is_some_and(|(previous, visible)| visible && frame.saturating_sub(previous) <= 1)
    });
    if password_box(ui, id, value, hint, visible).toggle {
        visible = !visible;
    }
    ui.data_mut(|data| data.insert_temp(visibility_id, (frame, visible && !value.is_empty())));
}

fn password_box(
    ui: &mut egui::Ui,
    id: &str,
    value: &mut String,
    hint: &str,
    show: bool,
) -> PwOutcome {
    let mut toggle = false;
    let mut submitted = false;
    let mut changed = false;
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let resp = ui.add_sized(
                    Vec2::new((ui.available_width() - 28.0).max(60.0), 20.0),
                    egui::TextEdit::singleline(value)
                        .id(Id::new(id))
                        .password(!show)
                        .hint_text(theme::placeholder(hint))
                        .frame(egui::Frame::NONE),
                );
                changed = resp.changed();
                if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submitted = true;
                }
                toggle = ui.add_enabled_ui(!value.is_empty(), |ui| {
                    theme::icon_button(
                        ui,
                        if show { Icon::EyeOff } else { Icon::Eye },
                        if show { "Hide password" } else { "Show password" },
                        24.0,
                        theme::c_faint(),
                    ).clicked()
                }).inner;
            });
        });
    PwOutcome { toggle, submitted, changed }
}

fn text_input(ui: &mut egui::Ui, id: &str, value: &mut String, hint: &str, password: bool) {
    egui::Frame::new()
        .fill(theme::c_input())
        .stroke(Stroke::new(1.0_f32, theme::c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.add_sized(
                Vec2::new(ui.available_width(), 20.0),
                egui::TextEdit::singleline(value)
                    .id(Id::new(id))
                    .password(password)
                    .hint_text(theme::placeholder(hint))
                    .frame(egui::Frame::NONE),
            );
        });
}
