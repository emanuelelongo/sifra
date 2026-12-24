use crate::{favicon, model::Entry, storage};
use eframe::egui::{self, Color32, Rect, TextureHandle};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::mpsc,
};
use url::Url;

type Download = (Url, mpsc::Receiver<Option<Vec<u8>>>);
type IconPixels = (Vec<u8>, usize, usize);

pub struct IconCache {
    directory: PathBuf,
    textures: HashMap<Url, TextureHandle>,
    checked_disk: HashSet<Url>,
    missing: HashSet<Url>,
    queue: VecDeque<Url>,
    download: Option<Download>,
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new(
            dirs::cache_dir()
                .unwrap_or_else(storage::config_dir)
                .join("Sifra")
                .join("website-icons"),
        )
    }
}

impl IconCache {
    fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            textures: HashMap::new(),
            checked_disk: HashSet::new(),
            missing: HashSet::new(),
            queue: VecDeque::new(),
            download: None,
        }
    }

    fn path(&self, url: &Url) -> PathBuf {
        let filename = format!("{:x}.png", Sha256::digest(url.as_str().as_bytes()));
        self.directory.join(filename)
    }

    fn load(bytes: &[u8]) -> Option<IconPixels> {
        let mut reader =
            image::ImageReader::with_format(std::io::Cursor::new(bytes), image::ImageFormat::Png);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(96);
        limits.max_image_height = Some(96);
        reader.limits(limits);
        let rgba = reader.decode().ok()?.to_rgba8();
        let (width, height) = (rgba.width() as usize, rgba.height() as usize);
        Some((rgba.into_raw(), width, height))
    }

    fn insert_texture(&mut self, ctx: &egui::Context, url: &Url, bytes: &[u8]) {
        if let Some((rgba, width, height)) = Self::load(bytes) {
            let texture = ctx.load_texture(
                "website-icon",
                egui::ColorImage::from_rgba_unmultiplied([width, height], &rgba),
                egui::TextureOptions::LINEAR,
            );
            self.textures.insert(url.clone(), texture);
        }
    }

    pub fn texture(&mut self, ctx: &egui::Context, entry: &Entry) -> Option<TextureHandle> {
        let url = favicon::origin(entry.main_website()?)?;
        self.read_cached(ctx, &url);
        self.textures.get(&url).cloned()
    }

    fn read_cached(&mut self, ctx: &egui::Context, url: &Url) {
        if !self.checked_disk.insert(url.clone()) {
            return;
        }
        let path = self.path(url);
        if path.metadata().is_ok_and(|meta| meta.len() <= 64 * 1024) {
            if let Ok(bytes) = std::fs::read(path) {
                // An empty cache file records an unsuccessful lookup.
                if bytes.is_empty() {
                    self.missing.insert(url.clone());
                } else {
                    self.insert_texture(ctx, url, &bytes);
                }
            }
        }
    }

    pub fn open(&mut self, ctx: &egui::Context, entry: &Entry) {
        let Some(url) = entry.main_website().and_then(favicon::origin) else {
            return;
        };
        self.read_cached(ctx, &url);
        if !self.textures.contains_key(&url) && !self.missing.contains(&url) {
            self.enqueue(url, true);
        }
    }

    pub fn refresh(&mut self, entry: &Entry) {
        let Some(url) = entry.main_website().and_then(favicon::origin) else {
            return;
        };
        self.enqueue(url, true);
    }

    pub fn download_import(&mut self, origins: &[Url]) {
        for url in origins {
            let cached = self.textures.contains_key(url)
                || (!self.checked_disk.contains(url)
                    && self
                        .path(url)
                        .metadata()
                        .is_ok_and(|meta| meta.is_file() && (1..=64 * 1024).contains(&meta.len())));
            if !cached {
                self.enqueue(url.clone(), false);
            }
        }
    }

    fn enqueue(&mut self, url: Url, priority: bool) {
        if self
            .download
            .as_ref()
            .is_some_and(|(active, _)| *active == url)
        {
            return;
        }
        if let Some(index) = self.queue.iter().position(|pending| *pending == url) {
            if priority && index > 0 {
                self.queue.remove(index);
                self.queue.push_front(url);
            }
        } else if priority {
            self.queue.push_front(url);
        } else {
            self.queue.push_back(url);
        }
    }

    fn finish_download(&mut self, ctx: &egui::Context, url: &Url, bytes: Option<Vec<u8>>) {
        if let Some(bytes) = bytes {
            let _ = storage::write_bytes_atomic(&self.path(url), &bytes);
            self.checked_disk.insert(url.clone());
            self.missing.remove(url);
            self.insert_texture(ctx, url, &bytes);
        } else {
            self.read_cached(ctx, url);
            if !self.textures.contains_key(url) {
                let _ = storage::write_bytes_atomic(&self.path(url), &[]);
                self.missing.insert(url.clone());
            }
        }
    }

    pub fn update(&mut self, ctx: &egui::Context, enabled: bool) {
        if !enabled {
            self.queue.clear();
        }
        if let Some((url, rx)) = &self.download {
            match rx.try_recv() {
                Ok(bytes) => {
                    let url = url.clone();
                    self.download = None;
                    if enabled {
                        self.finish_download(ctx, &url, bytes);
                    }
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => self.download = None,
            }
        }

        if enabled {
            if let Some(url) = self.queue.pop_front() {
                let (tx, rx) = mpsc::channel();
                self.download = Some((url.clone(), rx));
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let icon = favicon::fetch(url.as_str());
                    let _ = tx.send(icon);
                    ctx.request_repaint();
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloads_on_open_once_and_retries_on_save_or_import() {
        let directory = std::env::temp_dir().join(crate::model::new_id("sifra-icon-test"));
        let ctx = egui::Context::default();
        let mut entry = Entry::blank();
        entry.sections[0].fields[2].value = "https://example.test/login".into();
        let origin = favicon::origin(entry.main_website().unwrap()).unwrap();

        let mut cache = IconCache::new(directory.clone());
        assert!(cache.texture(&ctx, &entry).is_none());
        assert!(cache.queue.is_empty());
        cache.open(&ctx, &entry);
        cache.open(&ctx, &entry);
        assert_eq!(cache.queue.pop_front(), Some(origin.clone()));
        assert!(cache.queue.is_empty());
        cache.finish_download(&ctx, &origin, None);

        let mut cache = IconCache::new(directory.clone());
        cache.open(&ctx, &entry);
        assert!(cache.queue.is_empty());
        cache.refresh(&entry);
        assert_eq!(cache.queue.pop_front(), Some(origin.clone()));
        cache.finish_download(&ctx, &origin, None);
        cache.download_import(&[origin.clone(), origin.clone()]);
        assert_eq!(cache.queue.pop_front(), Some(origin.clone()));
        assert!(cache.queue.is_empty());

        let icon = include_bytes!("../assets/SifraIcon-64.png");
        cache.finish_download(&ctx, &origin, Some(icon.to_vec()));
        cache.finish_download(&ctx, &origin, None);
        assert_eq!(std::fs::read(cache.path(&origin)).unwrap(), icon);
        assert!(cache.texture(&ctx, &entry).is_some());
        cache.open(&ctx, &entry);
        cache.download_import(&[origin]);
        assert!(cache.queue.is_empty());
        std::fs::remove_dir_all(directory).unwrap();
    }
}

pub fn paint(ui: &egui::Ui, rect: Rect, texture: Option<&TextureHandle>, entry: &Entry) {
    if let Some(texture) = texture {
        ui.painter().rect_filled(rect, 8.0, Color32::WHITE);
        let size = texture.size_vec2();
        let available = rect.size() * 0.72;
        let size = size * (available.x / size.x).min(available.y / size.y);
        ui.painter().image(
            texture.id(),
            Rect::from_center_size(rect.center(), size),
            Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        crate::theme::paint_monogram(ui.painter(), rect, &entry.title, &entry.id, rect.width());
    }
}
