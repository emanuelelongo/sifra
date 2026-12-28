#![allow(dead_code)]

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Margin, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Vec2,
};
use std::sync::Arc;

use crate::icons::{self, Icon};
use crate::model::initials;
use crate::storage::{CrtAppearance, Typography};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub list: Color32,
    pub content: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    pub input: Color32,
    pub border: Color32,
    pub border_soft: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub teal: Color32,
    pub green: Color32,
    pub amber: Color32,
    pub red: Color32,
    pub white: Color32,
}

const CRT_ACCENT: Color32 = Color32::from_rgb(121, 238, 156);
const AMBER_ACCENT: Color32 = Color32::from_rgb(255, 191, 102);
const PAPER_ACCENT: Color32 = Color32::from_rgb(36, 68, 107);

thread_local! {
    static APPEARANCE: std::cell::Cell<CrtAppearance> = const { std::cell::Cell::new(CrtAppearance::Green) };
    static CRT_GLITCH: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

pub fn set_crt_glitch(enabled: bool) {
    CRT_GLITCH.set(enabled);
}

const DARK: Palette = Palette {
    bg: Color32::from_rgb(9, 13, 11),
    sidebar: Color32::from_rgb(12, 18, 15),
    list: Color32::from_rgb(10, 15, 13),
    content: Color32::from_rgb(9, 13, 11),
    card: Color32::from_rgb(16, 23, 19),
    card_hover: Color32::from_rgb(24, 35, 29),
    input: Color32::from_rgb(12, 20, 15),
    border: Color32::from_rgb(42, 63, 49),
    border_soft: Color32::from_rgb(28, 42, 34),
    text: Color32::from_rgb(223, 233, 225),
    dim: Color32::from_rgb(160, 181, 167),
    faint: Color32::from_rgb(130, 151, 137),
    accent: CRT_ACCENT,
    on_accent: Color32::from_rgb(9, 18, 12),
    teal: Color32::from_rgb(86, 211, 180),
    green: Color32::from_rgb(92, 211, 156),
    amber: Color32::from_rgb(242, 185, 96),
    red: Color32::from_rgb(242, 111, 111),
    white: Color32::from_rgb(255, 255, 255),
};

const PAPER: Palette = Palette {
    bg: Color32::from_rgb(244, 246, 249),
    sidebar: Color32::from_rgb(233, 238, 244),
    list: Color32::from_rgb(247, 249, 252),
    content: Color32::from_rgb(255, 255, 255),
    card: Color32::from_rgb(255, 255, 255),
    card_hover: Color32::from_rgb(225, 233, 243),
    input: Color32::from_rgb(255, 255, 255),
    border: Color32::from_rgb(182, 195, 211),
    border_soft: Color32::from_rgb(217, 225, 235),
    text: Color32::from_rgb(28, 38, 51),
    dim: Color32::from_rgb(67, 83, 102),
    faint: Color32::from_rgb(83, 101, 121),
    accent: PAPER_ACCENT,
    on_accent: Color32::from_rgb(255, 255, 255),
    teal: Color32::from_rgb(0, 120, 114),
    green: Color32::from_rgb(16, 124, 16),
    amber: Color32::from_rgb(177, 108, 0),
    red: Color32::from_rgb(196, 43, 28),
    white: Color32::from_rgb(255, 255, 255),
};

pub fn is_light() -> bool {
    APPEARANCE.get() == CrtAppearance::Paper
}

pub fn palette() -> Palette {
    match APPEARANCE.get() {
        CrtAppearance::Green => DARK,
        CrtAppearance::Amber => Palette {
            bg: Color32::from_rgb(15, 11, 8),
            sidebar: Color32::from_rgb(20, 15, 10),
            list: Color32::from_rgb(17, 13, 9),
            content: Color32::from_rgb(15, 11, 8),
            card: Color32::from_rgb(23, 18, 13),
            card_hover: Color32::from_rgb(35, 27, 19),
            input: Color32::from_rgb(20, 15, 10),
            border: Color32::from_rgb(67, 49, 32),
            border_soft: Color32::from_rgb(44, 34, 24),
            text: Color32::from_rgb(239, 230, 215),
            dim: Color32::from_rgb(193, 172, 146),
            faint: Color32::from_rgb(158, 139, 116),
            accent: AMBER_ACCENT,
            on_accent: Color32::from_rgb(23, 15, 8),
            ..DARK
        },
        CrtAppearance::Paper => PAPER,
    }
}

pub fn c_bg() -> Color32 {
    palette().bg
}
pub fn c_sidebar() -> Color32 {
    palette().sidebar
}
pub fn c_list() -> Color32 {
    palette().list
}
pub fn c_content() -> Color32 {
    palette().content
}
pub fn c_card() -> Color32 {
    palette().card
}
pub fn c_card_hover() -> Color32 {
    palette().card_hover
}
pub fn c_input() -> Color32 {
    palette().input
}
pub fn c_border() -> Color32 {
    palette().border
}
pub fn c_border_soft() -> Color32 {
    palette().border_soft
}
pub fn c_text() -> Color32 {
    palette().text
}
pub fn c_dim() -> Color32 {
    palette().dim
}
pub fn c_faint() -> Color32 {
    palette().faint
}

pub fn placeholder(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).color(c_faint())
}

pub fn c_accent() -> Color32 {
    palette().accent
}
pub fn c_accent_hover() -> Color32 {
    if is_light() {
        c_accent().lerp_to_gamma(Color32::BLACK, 0.14)
    } else {
        c_accent().lerp_to_gamma(Color32::WHITE, 0.16)
    }
}
pub fn c_accent_soft() -> Color32 {
    c_card().lerp_to_gamma(c_accent(), if is_light() { 0.12 } else { 0.16 })
}
pub fn c_teal() -> Color32 {
    palette().teal
}
pub fn c_green() -> Color32 {
    palette().green
}
pub fn c_amber() -> Color32 {
    palette().amber
}
pub fn c_red() -> Color32 {
    palette().red
}
pub fn c_white() -> Color32 {
    palette().white
}
pub fn on_accent() -> Color32 {
    palette().on_accent
}
pub fn good_bg() -> Color32 {
    Color32::from_rgb(23, 45, 40)
}

pub fn neutral_bg() -> Color32 {
    Color32::from_rgb(27, 35, 31)
}

pub fn danger_bg() -> Color32 {
    if is_light() {
        Color32::from_rgb(253, 238, 238)
    } else {
        Color32::from_rgb(45, 28, 33)
    }
}

pub fn danger_border() -> Color32 {
    if is_light() {
        Color32::from_rgb(232, 180, 178)
    } else {
        Color32::from_rgb(86, 45, 52)
    }
}

pub fn danger_bg_hover() -> Color32 {
    if is_light() {
        Color32::from_rgb(249, 222, 221)
    } else {
        Color32::from_rgb(58, 33, 39)
    }
}

pub fn subtle_bg() -> Color32 {
    c_card_hover()
}

pub fn accent_border() -> Color32 {
    c_border().lerp_to_gamma(c_accent(), 0.30)
}

pub fn glow_rgb() -> [u8; 3] {
    let accent = c_accent();
    [accent.r(), accent.g(), accent.b()]
}

pub const AVATARS: [Color32; 8] = [
    Color32::from_rgb(96, 112, 214),
    Color32::from_rgb(62, 158, 140),
    Color32::from_rgb(190, 112, 96),
    Color32::from_rgb(140, 106, 190),
    Color32::from_rgb(86, 132, 180),
    Color32::from_rgb(186, 138, 80),
    Color32::from_rgb(120, 148, 94),
    Color32::from_rgb(172, 94, 128),
];

pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

pub fn install(ctx: &egui::Context) {
    install_crt_texture(ctx);
    for (id, bytes) in [
        (
            "sifra-logo-64",
            include_bytes!("../assets/SifraIcon-64.png").as_slice(),
        ),
        (
            "sifra-logo-96",
            include_bytes!("../assets/SifraIcon-96.png").as_slice(),
        ),
        (
            "sifra-logo-128",
            include_bytes!("../assets/SifraIcon-128.png").as_slice(),
        ),
        (
            "sifra-logo",
            include_bytes!("../ios/Sifra/Assets.xcassets/BrandIcon.imageset/SifraIcon-256.png")
                .as_slice(),
        ),
    ] {
        let mut icon = eframe::icon_data::from_png_bytes(bytes).expect("Sifra icon asset is a valid PNG");
        for pixel in icon.rgba.chunks_exact_mut(4) {
            let light = pixel[0].max(pixel[1]).max(pixel[2]);
            pixel[..3].fill(light);
        }
        let image = egui::ColorImage::from_rgba_unmultiplied(
            [icon.width as usize, icon.height as usize],
            &icon.rgba,
        );
        let texture = ctx.load_texture(id, image, egui::TextureOptions::LINEAR);
        ctx.data_mut(|data| data.insert_temp(egui::Id::new(id), texture));
    }

    set_typography(ctx, Typography::default());
    APPEARANCE.set(CrtAppearance::default());
    apply_style(ctx);
}

pub fn set_typography(ctx: &egui::Context, typography: Typography) {
    let changed = ctx.data_mut(|data| {
        let current = data.get_temp_mut_or_insert_with(egui::Id::new("typography"), || None);
        std::mem::replace(current, Some(typography)) != Some(typography)
    });
    if !changed {
        return;
    }

    let mut fonts = FontDefinitions::default();
    let (regular, medium, semibold): (&[u8], &[u8], &[u8]) = match typography {
        Typography::Classic => (
            include_bytes!("../assets/Inter-Regular.ttf"),
            include_bytes!("../assets/Inter-Medium.ttf"),
            include_bytes!("../assets/Inter-SemiBold.ttf"),
        ),
        Typography::Mono => (
            include_bytes!("../assets/plex-mono/IBMPlexMono-Regular.ttf"),
            include_bytes!("../assets/plex-mono/IBMPlexMono-SemiBold.ttf"),
            include_bytes!("../assets/plex-mono/IBMPlexMono-SemiBold.ttf"),
        ),
    };
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    for (name, data, family) in [
        ("sifra-regular", regular, FontFamily::Proportional),
        ("sifra-medium", medium, FontFamily::Name("medium".into())),
        ("sifra-semibold", semibold, FontFamily::Name("semibold".into())),
    ] {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(data)));
        let faces = std::iter::once(name.into()).chain(fallback.iter().cloned()).collect();
        fonts.families.insert(family, faces);
    }
    if typography == Typography::Mono {
        fonts.families.get_mut(&FontFamily::Monospace).unwrap().insert(0, "sifra-regular".into());
    }
    ctx.set_fonts(fonts);
    ctx.request_repaint();
}

pub fn set_appearance(ctx: &egui::Context, appearance: CrtAppearance) {
    APPEARANCE.set(appearance);
    let changed = ctx.data_mut(|data| {
        let current = data.get_temp_mut_or_insert_with(egui::Id::new("crt-appearance"), || None);
        std::mem::replace(current, Some(appearance)) != Some(appearance)
    });
    if changed {
        apply_style(ctx);
        update_app_icon(ctx, appearance);
    }
}

const CRT_TILE_SIZE: usize = 96;
const CRT_CYAN: Color32 = Color32::from_rgb(51, 230, 235);
const CRT_RED: Color32 = Color32::from_rgb(255, 74, 83);

fn install_crt_texture(ctx: &egui::Context) {
    let mut random = 17_u32;
    let pixels = (0..CRT_TILE_SIZE * CRT_TILE_SIZE)
        .map(|index| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let grain = (random >> 28) as u8;
            if index / CRT_TILE_SIZE % 4 == 3 {
                Color32::from_black_alpha(52 + grain * 2)
            } else {
                Color32::from_white_alpha(grain)
            }
        })
        .collect();
    let image = egui::ColorImage::new([CRT_TILE_SIZE; 2], pixels);
    let texture = ctx.load_texture("crt-background", image, egui::TextureOptions::NEAREST_REPEAT);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new("crt-background"), texture));
}

pub fn paint_crt(painter: &egui::Painter, rect: Rect) {
    if !CRT_GLITCH.get() {
        return;
    }
    painter.add(crt_grain(painter.ctx(), rect, CornerRadius::ZERO, 1.0));
    paint_crt_bands(painter, rect, None, false);
}

pub fn crt_grain(ctx: &egui::Context, rect: Rect, radius: CornerRadius, strength: f32) -> egui::Shape {
    if !CRT_GLITCH.get() {
        return egui::Shape::Noop;
    }
    let texture = ctx.data(|data| data.get_temp::<egui::TextureHandle>(egui::Id::new("crt-background")));
    texture.map_or(egui::Shape::Noop, |texture| {
        let tile = CRT_TILE_SIZE as f32;
        let uv = Rect::from_min_max(rect.min / tile, rect.max / tile);
        egui::epaint::RectShape::filled(rect, radius, Color32::WHITE.gamma_multiply(strength))
            .with_texture(texture.id(), uv)
            .into()
    })
}

pub fn paint_selection(painter: &egui::Painter, rect: Rect, radius: u8) {
    let radius = CornerRadius::same(radius);
    painter.rect_filled(rect, radius, c_accent().gamma_multiply(0.17));
    painter.add(crt_border(rect, radius));
}

pub fn crt_border(rect: Rect, radius: CornerRadius) -> egui::Shape {
    if !CRT_GLITCH.get() {
        return egui::Shape::rect_stroke(rect, radius, Stroke::new(1.0_f32, c_border()), StrokeKind::Inside);
    }
    let strokes = [(-0.75, CRT_RED.gamma_multiply(0.29)), (0.75, CRT_CYAN.gamma_multiply(0.37))]
        .map(|(offset, tint)| {
            egui::Shape::rect_stroke(
                rect.shrink(0.75).translate(Vec2::new(offset, 0.0)),
                radius, Stroke::new(1.0_f32, tint), StrokeKind::Inside,
            )
        });
    egui::Shape::Vec(strokes.into())
}

fn paint_crt_bands(painter: &egui::Painter, rect: Rect, progress: Option<f32>, intense: bool) {
    let painter = painter.with_clip_rect(rect);
    for (index, (height, width)) in [(0.08, 0.18), (0.32, 0.09), (0.67, 0.14), (0.89, 0.07)]
        .into_iter().enumerate()
    {
        let travel = match progress {
            Some(t) if t < 0.22 => 0.36,
            Some(t) if t < 0.48 => -0.42,
            Some(t) if t < 0.73 => 0.18,
            Some(t) => t * 0.3,
            None => 0.0,
        };
        let strength = progress.map_or(0.48, |t| (if intense { 1.0 } else { 0.75 }) * (1.0 - t * t));
        let y = rect.top() + rect.height() * (height + travel * if intense { 0.19 } else { 0.08 });
        let spread = if intense { 0.61 } else { 0.13 };
        let width = rect.width() * (width * 0.65 + if progress.is_some() { strength * spread } else { 0.03 });
        let x = if index % 2 == 0 { rect.left() } else { rect.right() - width };
        let cyan = CRT_CYAN.gamma_multiply(0.67 * strength);
        let red = CRT_RED.gamma_multiply(0.71 * strength);
        let line_height = if intense { 4.0 } else if progress.is_some() { 1.5 } else { 1.0 };
        for (start, length) in [(0.0, 0.26), (0.32, 0.08), (0.49, 0.51)] {
            let segment = Rect::from_min_size(Pos2::new(x + width * start, y), Vec2::new(width * length, line_height));
            painter.rect_filled(segment, 0, cyan);
        }
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(x + width * 0.36, y + if intense { 5.0 } else { 3.0 }), Vec2::new(width * 0.47, line_height)),
            0, red,
        );
        if progress.is_some() {
            let strip_y = y + line_height * 2.0 + 2.0;
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x, strip_y), Vec2::new(width * 0.86, if intense { 7.0 } else { 4.0 })),
                0, Color32::from_black_alpha((if intense { 55.0 } else { 105.0 } * strength) as u8),
            );
            let (width_factor, height, tint) = if intense {
                (0.44, 3.0, c_accent().gamma_multiply(0.61 * strength))
            } else {
                (0.17, 1.0, cyan.gamma_multiply(0.65))
            };
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x + width * 0.12, strip_y + 1.0), Vec2::new(width * width_factor, height)),
                0, tint,
            );
        }
    }
}

pub fn crt_transition<T: Clone + PartialEq + Send + Sync + 'static>(
    painter: &egui::Painter, id: egui::Id, rect: Rect, page: T, enabled: bool,
    emphasize: impl FnOnce(&T, &T) -> bool,
) {
    if !CRT_GLITCH.get() {
        return;
    }
    let ctx = painter.ctx();
    let time = ctx.input(|input| input.time);
    let (start, intense) = ctx.data_mut(|data| {
        let state = data.get_temp_mut_or_insert_with(id, || (page.clone(), f64::NEG_INFINITY, false));
        if !enabled {
            *state = (page, f64::NEG_INFINITY, false);
        } else if state.0 != page {
            let intense = emphasize(&state.0, &page);
            *state = (page, time, intense);
        }
        (state.1, state.2)
    });
    let duration = if intense { 0.40 } else { 0.23 };
    let progress = ((time - start) / duration) as f32;
    if progress < 1.0 && !reduce_crt_motion() {
        paint_crt_bands(painter, rect, Some(progress), intense);
        ctx.request_repaint();
    }
}

fn reduce_crt_motion() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" { fn sifra_reduce_motion() -> bool; }
        // Called by the UI thread, alongside the other AppKit-backed personalization.
        unsafe { sifra_reduce_motion() }
    }
    #[cfg(not(target_os = "macos"))]
    { false }
}

#[cfg(test)]
#[test]
fn paper_uses_the_same_crt_setting_as_the_dark_palettes() {
    let ctx = egui::Context::default();
    let rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(500.0, 400.0));
    for appearance in [CrtAppearance::Green, CrtAppearance::Amber, CrtAppearance::Paper] {
        APPEARANCE.set(appearance);
        let accent = c_accent();
        for enabled in [false, true] {
            set_crt_glitch(enabled);
            let output = ctx.run(egui::RawInput::default(), |ctx| {
                paint_crt(&ctx.debug_painter(), rect);
            });
            assert_eq!(output.shapes.is_empty(), !enabled);
            assert_eq!(c_accent(), accent);
        }
    }
}

#[cfg(test)]
#[test]
fn crt_transition_only_paints_briefly_after_a_page_change() {
    let ctx = egui::Context::default();
    let frame = |time, page, enabled| {
        ctx.run(egui::RawInput { time: Some(time), ..Default::default() }, |ctx| {
            crt_transition(
                &ctx.debug_painter(), egui::Id::new("test-crt"),
                Rect::from_min_size(Pos2::ZERO, Vec2::new(500.0, 400.0)), page, enabled,
                |_, next| *next == 3,
            );
        }).shapes.is_empty()
    };
    assert!(frame(0.0, 0, true));
    assert_eq!(frame(0.1, 1, true), reduce_crt_motion());
    assert_eq!(frame(0.2, 1, true), reduce_crt_motion());
    assert!(frame(0.45, 1, true));
    assert!(frame(0.5, 2, false));
    assert!(frame(0.6, 2, true));
    assert_eq!(frame(0.7, 3, true), reduce_crt_motion());
    assert_eq!(frame(1.0, 3, true), reduce_crt_motion());
    assert!(frame(1.15, 3, true));
}

fn apply_style(ctx: &egui::Context) {
    let p = palette();
    let mut style = (*ctx.style()).clone();
    style.visuals = if is_light() {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    style.visuals.panel_fill = p.bg;
    style.visuals.window_fill = p.card;
    style.visuals.extreme_bg_color = p.input;
    style.visuals.faint_bg_color = p.card_hover;
    style.visuals.code_bg_color = p.input;
    style.visuals.override_text_color = Some(p.text);
    style.visuals.selection.bg_fill = c_accent_soft();
    style.visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    style.visuals.hyperlink_color = p.accent;
    style.visuals.warn_fg_color = p.amber;
    style.visuals.error_fg_color = p.red;

    style.visuals.widgets.noninteractive.bg_fill = p.card;
    style.visuals.widgets.noninteractive.weak_bg_fill = p.card;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_soft);
    style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);

    style.visuals.widgets.inactive.bg_fill = p.card;
    style.visuals.widgets.inactive.weak_bg_fill = p.card;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.dim);
    style.visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    style.visuals.widgets.hovered.bg_fill = p.card_hover;
    style.visuals.widgets.hovered.weak_bg_fill = p.card_hover;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border);
    style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    style.visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    style.visuals.widgets.active.bg_fill = c_accent_soft();
    style.visuals.widgets.active.weak_bg_fill = c_accent_soft();
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    style.visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    style.visuals.widgets.active.corner_radius = CornerRadius::same(8);

    style.visuals.widgets.open.bg_fill = p.card_hover;
    style.visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.border);
    style.visuals.widgets.open.corner_radius = CornerRadius::same(8);

    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.menu_margin = Margin::same(8);
    style.visuals.menu_corner_radius = CornerRadius::same(10);

    style.text_styles = [
        (egui::TextStyle::Heading, semibold(21.0)),
        (
            egui::TextStyle::Body,
            FontId::new(14.5, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        ),
        (egui::TextStyle::Monospace, mono(13.5)),
    ]
    .into();

    ctx.set_style(style);
}

pub fn heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(semibold(size)).color(c_text())
}

pub fn body(text: impl Into<String>) -> RichText {
    RichText::new(text).size(14.0).color(c_text())
}

pub fn dim(text: impl Into<String>) -> RichText {
    RichText::new(text).size(13.5).color(c_dim())
}

pub fn faint(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.5).color(c_faint())
}

pub fn card() -> Frame {
    Frame::new()
        .fill(c_card())
        .stroke(Stroke::new(1.0_f32, c_border_soft()))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
}

pub fn flat_card() -> Frame {
    Frame::new()
        .fill(c_card())
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
}

pub fn checkbox<'a>(ui: &mut egui::Ui, checked: &'a mut bool, label: impl egui::IntoAtoms<'a>) -> Response {
    let p = palette();
    let fill = if *checked { p.accent } else { p.input };
    let mark = if *checked { p.on_accent } else { p.accent };
    ui.scope(|ui| {
        ui.spacing_mut().icon_width = 19.0;
        ui.spacing_mut().icon_width_inner = 10.0;
        let widgets = &mut ui.visuals_mut().widgets;
        for (visuals, border) in [
            (&mut widgets.noninteractive, p.dim),
            (&mut widgets.inactive, if *checked { p.accent } else { p.dim }),
            (&mut widgets.hovered, p.accent),
            (&mut widgets.active, p.text),
        ] {
            visuals.bg_fill = fill;
            visuals.bg_stroke = Stroke::new(1.5_f32, border);
            visuals.fg_stroke = Stroke::new(2.0_f32, mark);
            visuals.corner_radius = CornerRadius::same(4);
            visuals.expansion = 0.0;
        }
        ui.checkbox(checked, label)
    }).inner
}

pub fn primary_button(ui: &mut egui::Ui, label: &str) -> Response {
    let resp = ui
        .scope(|ui| {
            let visuals = ui.visuals_mut();
            visuals.widgets.hovered.bg_fill = c_accent_hover();
            visuals.widgets.hovered.weak_bg_fill = c_accent_hover();
            visuals.widgets.hovered.bg_stroke = Stroke::NONE;
            visuals.widgets.active.bg_fill = c_accent_hover();
            visuals.widgets.active.weak_bg_fill = c_accent_hover();
            visuals.widgets.active.bg_stroke = Stroke::NONE;
            let button =
                egui::Button::new(RichText::new(label).font(medium(12.5)).color(on_accent()))
                    .fill(c_accent())
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(0.0, 32.0));
            ui.add(button)
        })
        .inner;
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn secondary_button(ui: &mut egui::Ui, label: &str) -> Response {
    let button = egui::Button::new(RichText::new(label).size(13.5).color(c_text()))
        .fill(c_card())
        .stroke(Stroke::new(1.0_f32, c_border()))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(0.0, 32.0));
    let resp = ui.add(button);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn subtle_button(ui: &mut egui::Ui, label: &str) -> Response {
    let button = egui::Button::new(RichText::new(label).size(13.5).color(c_dim()))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8));
    let resp = ui.add(button);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn danger_button(ui: &mut egui::Ui, label: &str) -> Response {
    let button = egui::Button::new(RichText::new(label).size(13.5).color(c_red()))
        .fill(danger_bg())
        .stroke(Stroke::new(1.0_f32, danger_border()))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(0.0, 32.0));
    ui.add(button)
}

pub fn icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    tooltip: &str,
    size: f32,
    tint: Color32,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), c_accent_hover());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    icons::paint(
        ui.painter(),
        rect.shrink(size * 0.16),
        icon,
        if hovered { on_accent() } else { tint },
        1.75,
    );
    resp.on_hover_text(tooltip)
}

pub fn filled_icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    tooltip: &str,
    size: f32,
    bg: Color32,
    tint: Color32,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    let (bg, tint) = if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        (c_accent_hover(), on_accent())
    } else {
        (bg, tint)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    icons::paint(ui.painter(), rect.shrink(size * 0.17), icon, tint, 1.75);
    resp.on_hover_text(tooltip)
}

pub fn danger_icon_button(ui: &mut egui::Ui, icon: Icon, tooltip: &str, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), danger_bg_hover());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    icons::paint(ui.painter(), rect.shrink(size * 0.14), icon, c_red(), 1.85);
    resp.on_hover_text(tooltip)
}

pub fn monogram(ui: &mut egui::Ui, title: &str, seed: &str, size: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_monogram(ui.painter(), rect, title, seed, size);
    rect
}

pub fn paint_monogram(painter: &egui::Painter, rect: Rect, title: &str, seed: &str, size: f32) {
    let idx = crate::model::avatar_color_index(seed);
    let base = AVATARS[idx % AVATARS.len()];
    paint_monogram_with_color(painter, rect, title, size, base);
}

pub fn paint_muted_monogram(painter: &egui::Painter, rect: Rect, title: &str, size: f32) {
    paint_monogram_with_color(painter, rect, title, size, Color32::from_gray(88));
}

fn paint_monogram_with_color(painter: &egui::Painter, rect: Rect, title: &str, size: f32, base: Color32) {
    let top = lighten(base, 0.10);
    let bottom = darken(base, 0.18);
    // Two soft bands make the tile look like a gentle gradient without a shader.
    painter.rect_filled(rect, CornerRadius::same((size * 0.27) as u8), top);
    let lower = Rect::from_min_max(
        Pos2::new(rect.left(), rect.top() + rect.height() * 0.55),
        rect.right_bottom(),
    );
    painter.rect_filled(
        lower,
        CornerRadius {
            nw: 0,
            ne: 0,
            sw: (size * 0.27) as u8,
            se: (size * 0.27) as u8,
        },
        bottom,
    );
    let initials = initials(title);
    painter.text(
        rect.center() + Vec2::new(0.0, 0.5),
        Align2::CENTER_CENTER,
        initials,
        semibold(size * 0.36),
        Color32::from_rgba_unmultiplied(255, 255, 255, 235),
    );
}

fn lighten(c: Color32, amount: f32) -> Color32 {
    let f = |v: u8| (v as f32 + (255.0 - v as f32) * amount) as u8;
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

fn darken(c: Color32, amount: f32) -> Color32 {
    let f = |v: u8| (v as f32 * (1.0 - amount)) as u8;
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

pub fn pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).font(medium(10.5)).color(fg));
        });
}

pub fn tag_chip(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).color(fg));
        });
}

pub fn divider(ui: &mut egui::Ui) {
    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0, c_border_soft());
}

pub fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(app_icon_png(CrtAppearance::default()))
        .expect("Sifra icon asset is a valid PNG")
}

fn app_icon_png(appearance: CrtAppearance) -> &'static [u8] {
    match appearance {
        CrtAppearance::Green | CrtAppearance::Paper => {
            include_bytes!("../assets/SifraMacIcon-256.png")
        }
        CrtAppearance::Amber => include_bytes!("../assets/SifraMacIcon-Amber-256.png"),
    }
}

fn update_app_icon(_ctx: &egui::Context, appearance: CrtAppearance) {
    let png = app_icon_png(appearance);
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" { fn sifra_set_application_icon(png: *const u8, length: usize); }
        // AppKit runs on the same thread as the eframe update.
        unsafe { sifra_set_application_icon(png.as_ptr(), png.len()) };
    }
    #[cfg(not(target_os = "macos"))]
    _ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(Arc::new(
        eframe::icon_data::from_png_bytes(png).expect("Sifra icon asset is a valid PNG"),
    ))));
}

pub fn logo(painter: &egui::Painter, rect: Rect, rounded: f32) {
    paint_logo(painter, rect, rounded, 0.0);
}

pub fn paint_logo(painter: &egui::Painter, rect: Rect, rounded: f32, rotation: f32) {
    paint_logo_channel(painter, rect, rounded, rotation, c_accent());
}

pub fn paint_phosphor_logo(painter: &egui::Painter, rect: Rect, rounded: f32, rotation: f32) {
    if CRT_GLITCH.get() {
        for (offset, tint) in [
            (-4.0, CRT_RED.gamma_multiply(0.65)),
            (4.0, CRT_CYAN.gamma_multiply(0.72)),
        ] {
            paint_logo_channel(painter, rect.translate(Vec2::new(offset, 0.0)), rounded, rotation, tint);
        }
    }
    paint_logo(painter, rect, rounded, rotation);
}

const IDLE_GLITCH_INTERVAL_MS: u64 = 4_500;
const IDLE_GLITCH_DURATION_MS: u64 = 740;

pub fn paint_idle_logo(painter: &egui::Painter, id: egui::Id, rect: Rect, rounded: f32, rotation: f32, glitch: bool) -> bool {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let ctx = painter.ctx();
    if !glitch || reduce_crt_motion() {
        ctx.data_mut(|data| data.remove::<(u64, u64)>(id));
        paint_phosphor_logo(painter, rect, rounded, rotation);
        return true;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    let phase = match idle_logo_phase(ctx, id, now) {
        Ok(phase) => phase,
        Err(wait) => {
            paint_phosphor_logo(painter, rect, rounded, rotation);
            ctx.request_repaint_after(Duration::from_millis(wait));
            return true;
        }
    };
    ctx.request_repaint_after(Duration::from_millis(32));
    let frame = (phase * 30 / 1000) as usize;
    let threshold = if matches!(frame % 7, 0 | 3) { 10 } else { 5 };
    let band_count = 24;
    let bleed = rect.width() * 0.16;
    for band in 0..band_count {
        let signal = (frame * 13 + band * 7 + frame * band * 3) % 17;
        if signal == 0 { continue; }
        let y = rect.top() + rect.height() * band as f32 / band_count as f32;
        let bottom = rect.top() + rect.height() * (band + 1) as f32 / band_count as f32;
        let clip = Rect::from_min_max(Pos2::new(rect.left() - bleed, y), Pos2::new(rect.right() + bleed, bottom));
        let strip = painter.with_clip_rect(clip.intersect(painter.clip_rect()));
        if signal < threshold {
            let shift = ((signal + frame * 11 + band * 3) % 19) as f32 - 9.0;
            let torn = rect.translate(Vec2::new(rect.width() * shift / 80.0, 0.0));
            paint_logo(&strip, torn, rounded, rotation);
            for (shift, tint) in [(-0.035, Color32::from_rgb(255, 62, 155)), (0.04, Color32::from_rgb(37, 203, 255))] {
                let channel = torn.translate(Vec2::new(rect.width() * shift, 0.0));
                paint_logo_channel(&strip, channel, rounded, rotation, tint.gamma_multiply(0.75));
            }
        } else {
            paint_phosphor_logo(&strip, rect, rounded, rotation);
        }
    }
    false
}

fn idle_logo_phase(ctx: &egui::Context, id: egui::Id, now: u64) -> Result<u64, u64> {
    let phase = now % IDLE_GLITCH_INTERVAL_MS;
    let until_next = IDLE_GLITCH_INTERVAL_MS - phase;
    let frame_number = ctx.cumulative_frame_nr();
    let first_burst = ctx.data_mut(|data| {
        let start = data.get_temp::<(u64, u64)>(id)
            .filter(|(last_frame, _)| frame_number.saturating_sub(*last_frame) <= 1)
            .map_or(now + until_next, |(_, start)| start);
        data.insert_temp(id, (frame_number, start));
        start
    });
    if now < first_burst || phase >= IDLE_GLITCH_DURATION_MS {
        Err(until_next)
    } else {
        Ok(phase)
    }
}

#[cfg(test)]
#[test]
fn idle_glitch_waits_for_the_next_epoch_boundary() {
    let ctx = egui::Context::default();
    let id = egui::Id::new("test-idle-logo");
    let draw = |now, expected| {
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            assert_eq!(idle_logo_phase(ctx, id, now), expected);
        });
    };
    draw(4_600, Err(4_400));
    draw(8_999, Err(1));
    draw(9_000, Ok(0));
    draw(9_739, Ok(739));
    draw(9_740, Err(3_760));
    draw(13_580, Ok(80));
    let _ = ctx.run(egui::RawInput::default(), |_| {});
    draw(13_600, Err(4_400));
}

fn paint_logo_channel(painter: &egui::Painter, rect: Rect, rounded: f32, rotation: f32, tint: Color32) {
    let px = rect.width().max(rect.height()) * painter.ctx().pixels_per_point();
    let id = if px <= 68.0 {
        "sifra-logo-64"
    } else if px <= 104.0 {
        "sifra-logo-96"
    } else if px <= 140.0 {
        "sifra-logo-128"
    } else {
        "sifra-logo"
    };
    let texture = painter
        .ctx()
        .data(|data| data.get_temp::<egui::TextureHandle>(egui::Id::new(id)));
    if let Some(texture) = texture {
        if rotation == 0.0 {
            painter.add(
                egui::epaint::RectShape::filled(rect, CornerRadius::same(rounded as u8), tint)
                    .with_texture(texture.id(), Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0))),
            );
        } else {
            let mesh = rotated_texture_mesh(rect, texture.id(), rotation, tint);
            painter.add(egui::Shape::mesh(mesh));
        }
    }
}

fn rotated_texture_mesh(rect: Rect, texture_id: egui::TextureId, rotation: f32, tint: Color32) -> egui::Mesh {
    let mut mesh = egui::Mesh::with_texture(texture_id);
    let center = rect.center();
    let half = rect.size() * 0.5;
    let cos = rotation.cos();
    let sin = rotation.sin();
    let mut add_corner = |dx: f32, dy: f32, u: f32, v: f32| {
        let x = center.x + dx * cos - dy * sin;
        let y = center.y + dx * sin + dy * cos;
        mesh.vertices.push(egui::epaint::Vertex {
            pos: Pos2::new(x, y),
            uv: egui::emath::Pos2::new(u, v),
            color: tint,
        });
    };
    // Simple rotated quad; the texture already contains the rounded badge.
    add_corner(-half.x, -half.y, 0.0, 0.0);
    add_corner(half.x, -half.y, 1.0, 0.0);
    add_corner(half.x, half.y, 1.0, 1.0);
    add_corner(-half.x, half.y, 0.0, 1.0);
    mesh.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
    mesh
}

pub fn input_frame(ui: &mut egui::Ui, width: f32, content: impl FnOnce(&mut egui::Ui)) -> Response {
    let frame = Frame::new()
        .fill(c_input())
        .stroke(Stroke::new(1.0_f32, c_border()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 7));
    frame
        .show(ui, |ui| {
            ui.set_width(width);
            content(ui);
        })
        .response
}

pub fn hline_at(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(0), color);
}

pub fn paint_bg(ui: &egui::Ui, rect: Rect, color: Color32) {
    ui.painter().rect_filled(rect, 0, color);
}

pub fn stroke_rect(ui: &egui::Ui, rect: Rect, color: Color32, width: f32, radius: u8) {
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(width, color),
        StrokeKind::Middle,
    );
}
