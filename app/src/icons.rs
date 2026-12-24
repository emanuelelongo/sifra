use eframe::egui;
use eframe::egui::{Color32, Pos2, Rect, Shape, Stroke, Vec2};

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Lock,
    Search,
    Plus,
    Star,
    StarFilled,
    Copy,
    Eye,
    EyeOff,
    Gear,
    Trash,
    ChevronDown,
    ChevronUp,
    ChevronRight,
    ChevronLeft,
    Cloud,
    Key,
    X,
    Check,
    Edit,
    External,
    Nerd,
    Fields,
    Text,
    Info,
    Paragraph,
    Link,
    At,
    Totp,
    Dots,
    Shield,
    Fingerprint,
    Folder,
    Safe,
    Sparkle,
    Minus,
    ArrowRight,
    Grip,
}

pub fn paint(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32, width: f32) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let st = Stroke::new(width, color);
    let p = |x: f32, y: f32| Pos2::new(c.x + x * s, c.y + y * s);

    match icon {
        Icon::Lock => {
            let body = Rect::from_min_max(p(-0.33, -0.05), p(0.33, 0.39));
            painter.rect_stroke(body, s * 0.09, st, egui::StrokeKind::Middle);
            let mut shackle = vec![p(-0.20, -0.05)];
            for step in 0..=12 {
                let angle = std::f32::consts::PI * step as f32 / 12.0;
                shackle.push(p(-0.20 * angle.cos(), -0.19 - 0.20 * angle.sin()));
            }
            shackle.push(p(0.20, -0.05));
            painter.add(Shape::line(shackle, st));
            painter.circle_filled(p(0.0, 0.13), s * 0.055, color);
            painter.line_segment([p(0.0, 0.14), p(0.0, 0.25)], st);
        }
        Icon::Search => {
            painter.circle_stroke(p(-0.06, -0.06), s * 0.26, st);
            painter.line_segment([p(0.13, 0.13), p(0.33, 0.33)], st);
        }
        Icon::Plus => {
            painter.line_segment([p(-0.28, 0.0), p(0.28, 0.0)], st);
            painter.line_segment([p(0.0, -0.28), p(0.0, 0.28)], st);
        }
        Icon::Minus => {
            painter.line_segment([p(-0.26, 0.0), p(0.26, 0.0)], st);
        }
        Icon::Star | Icon::StarFilled => {
            let mut pts = Vec::new();
            for i in 0..10 {
                let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::PI / 5.0;
                let r = if i % 2 == 0 { 0.36 } else { 0.155 };
                pts.push(p(r * a.cos(), r * a.sin()));
            }
            if icon == Icon::StarFilled {
                painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
            } else {
                let mut closed = pts;
                closed.push(closed[0]);
                painter.add(Shape::line(closed, st));
            }
        }
        Icon::Copy => {
            let back = Rect::from_min_max(p(-0.30, -0.30), p(0.14, 0.14));
            let front = Rect::from_min_max(p(-0.12, -0.10), p(0.32, 0.34));
            painter.rect_stroke(
                back,
                s * 0.05,
                Stroke::new(width * 0.9, color),
                egui::StrokeKind::Middle,
            );
            painter.rect_stroke(front, s * 0.05, st, egui::StrokeKind::Middle);
        }
        Icon::Eye | Icon::EyeOff => {
            let mut pts = Vec::new();
            for i in 0..=16 {
                let t = i as f32 / 16.0;
                let x = -0.38 + 0.76 * t;
                let y = -0.24 * (1.0 - (x / 0.40).powi(2)).max(0.0).sqrt();
                pts.push(p(x, y));
            }
            for i in (0..=16).rev() {
                let t = i as f32 / 16.0;
                let x = -0.38 + 0.76 * t;
                let y = 0.24 * (1.0 - (x / 0.40).powi(2)).max(0.0).sqrt();
                pts.push(p(x, y));
            }
            painter.add(Shape::line(pts, st));
            painter.circle_stroke(c, s * 0.115, st);
            if icon == Icon::EyeOff {
                painter.line_segment([p(-0.38, 0.32), p(0.38, -0.32)], st);
            }
        }
        Icon::Gear => {
            let step = std::f32::consts::TAU / 8.0;
            let mut outline = Vec::with_capacity(32);
            for tooth in 0..8 {
                let center = tooth as f32 * step;
                for (offset, radius) in [(-0.31, 0.30), (-0.19, 0.43), (0.19, 0.43), (0.31, 0.30)] {
                    let angle = center + offset * step;
                    outline.push(p(radius * angle.cos(), radius * angle.sin()));
                }
            }
            painter.add(Shape::closed_line(outline, st));
            painter.circle_stroke(c, s * 0.13, st);
        }
        Icon::Trash => {
            painter.line_segment([p(-0.30, -0.28), p(0.30, -0.28)], st);
            painter.line_segment([p(-0.10, -0.36), p(0.10, -0.36)], st);
            painter.line_segment([p(-0.06, -0.36), p(-0.06, -0.28)], st);
            painter.line_segment([p(0.06, -0.36), p(0.06, -0.28)], st);
            painter.rect_stroke(
                Rect::from_min_max(p(-0.24, -0.21), p(0.24, 0.35)),
                s * 0.06,
                st,
                egui::StrokeKind::Middle,
            );
            painter.line_segment(
                [p(-0.08, -0.10), p(-0.08, 0.22)],
                Stroke::new(width * 0.8, color),
            );
            painter.line_segment(
                [p(0.08, -0.10), p(0.08, 0.22)],
                Stroke::new(width * 0.8, color),
            );
        }
        Icon::ChevronDown => {
            painter.line_segment([p(-0.20, -0.10), p(0.0, 0.11)], st);
            painter.line_segment([p(0.0, 0.11), p(0.20, -0.10)], st);
        }
        Icon::ChevronUp => {
            painter.line_segment([p(-0.20, 0.10), p(0.0, -0.11)], st);
            painter.line_segment([p(0.0, -0.11), p(0.20, 0.10)], st);
        }
        Icon::ChevronRight => {
            painter.line_segment([p(-0.09, -0.20), p(0.12, 0.0)], st);
            painter.line_segment([p(0.12, 0.0), p(-0.09, 0.20)], st);
        }
        Icon::ChevronLeft => {
            painter.line_segment([p(0.09, -0.20), p(-0.12, 0.0)], st);
            painter.line_segment([p(-0.12, 0.0), p(0.09, 0.20)], st);
        }
        Icon::Cloud => {
            painter.circle_filled(p(-0.13, 0.02), s * 0.16, color);
            painter.circle_filled(p(0.09, -0.05), s * 0.20, color);
            painter.circle_filled(p(0.20, 0.09), s * 0.12, color);
            painter.rect_filled(
                Rect::from_min_max(p(-0.28, 0.02), p(0.30, 0.22)),
                s * 0.10,
                color,
            );
        }
        Icon::Key => {
            painter.circle_stroke(p(-0.19, 0.0), s * 0.15, st);
            painter.line_segment([p(-0.06, 0.0), p(0.34, 0.0)], st);
            painter.line_segment([p(0.22, 0.0), p(0.22, 0.15)], st);
            painter.line_segment([p(0.32, 0.0), p(0.32, 0.11)], st);
        }
        Icon::X => {
            painter.line_segment([p(-0.22, -0.22), p(0.22, 0.22)], st);
            painter.line_segment([p(0.22, -0.22), p(-0.22, 0.22)], st);
        }
        Icon::Check => {
            painter.line_segment([p(-0.27, 0.0), p(-0.06, 0.21)], st);
            painter.line_segment([p(-0.06, 0.21), p(0.29, -0.19)], st);
        }
        Icon::Edit => {
            painter.add(Shape::closed_line(
                vec![
                    p(-0.33, 0.33),
                    p(-0.28, 0.10),
                    p(0.15, -0.33),
                    p(0.33, -0.15),
                    p(-0.10, 0.28),
                ],
                st,
            ));
            painter.line_segment([p(-0.28, 0.10), p(-0.10, 0.28)], st);
            painter.line_segment([p(0.05, -0.23), p(0.23, -0.05)], st);
        }
        Icon::Text | Icon::At => {
            painter.text(
                c,
                egui::Align2::CENTER_CENTER,
                if icon == Icon::Text { "Aa" } else { "@" },
                egui::FontId::proportional(s * 0.72),
                color,
            );
        }
        Icon::Totp => {
            painter.circle_stroke(c, s * 0.35, st);
            painter.line_segment([p(0.0, -0.21), c], st);
            painter.line_segment([c, p(0.16, 0.10)], st);
        }
        Icon::Paragraph => {
            for (index, end) in [0.30, 0.10, 0.30, 0.10].into_iter().enumerate() {
                let y = -0.24 + index as f32 * 0.16;
                painter.line_segment([p(-0.30, y), p(end, y)], st);
            }
        }
        Icon::Link => {
            // Two hooked links along the same diagonal.
            for side in [-1.0, 1.0] {
                painter.add(Shape::line(
                    vec![
                        p(side * 0.02, side * -0.16),
                        p(side * 0.16, side * -0.30),
                        p(side * 0.25, side * -0.32),
                        p(side * 0.32, side * -0.25),
                        p(side * 0.30, side * -0.16),
                        p(side * 0.16, side * -0.02),
                    ],
                    st,
                ));
            }
            painter.line_segment([p(-0.13, 0.13), p(0.13, -0.13)], st);
        }
        Icon::External => {
            painter.rect_stroke(
                Rect::from_min_max(p(-0.32, -0.24), p(0.14, 0.24)),
                s * 0.04,
                st,
                egui::StrokeKind::Middle,
            );
            painter.line_segment([p(0.0, 0.02), p(0.32, -0.30)], st);
            painter.line_segment([p(0.14, -0.30), p(0.32, -0.30)], st);
            painter.line_segment([p(0.32, -0.30), p(0.32, -0.12)], st);
        }
        Icon::Nerd => {
            painter.line_segment([p(-0.20, -0.20), p(-0.39, 0.0)], st);
            painter.line_segment([p(-0.39, 0.0), p(-0.20, 0.20)], st);
            painter.line_segment([p(0.20, -0.20), p(0.39, 0.0)], st);
            painter.line_segment([p(0.39, 0.0), p(0.20, 0.20)], st);
            painter.line_segment([p(0.09, -0.30), p(-0.09, 0.30)], st);
        }
        Icon::Fields => {
            for i in 0..3 {
                let y = -0.24 + i as f32 * 0.24;
                painter.rect_stroke(
                    Rect::from_min_max(p(-0.34, y - 0.055), p(-0.22, y + 0.055)),
                    s * 0.02,
                    st,
                    egui::StrokeKind::Middle,
                );
                painter.line_segment([p(-0.13, y), p(0.32, y)], st);
            }
        }
        Icon::Info => {
            painter.circle_stroke(c, s * 0.35, st);
            painter.circle_filled(p(0.0, -0.13), s * 0.044, color);
            painter.line_segment([p(0.0, -0.01), p(0.0, 0.17)], st);
        }
        Icon::Dots => {
            painter.circle_filled(p(-0.25, 0.0), s * 0.06, color);
            painter.circle_filled(p(0.0, 0.0), s * 0.06, color);
            painter.circle_filled(p(0.25, 0.0), s * 0.06, color);
        }
        Icon::Fingerprint => {
            for (radius, left, right, tail) in [
                (0.33, 0.11, 0.10, false),
                (0.23, 0.24, 0.24, true),
                (0.13, 0.29, 0.33, true),
            ] {
                let mut ridge = vec![p(-radius, left)];
                for step in 0..=12 {
                    let angle = std::f32::consts::PI * step as f32 / 12.0;
                    ridge.push(p(-radius * angle.cos(), -0.05 - radius * angle.sin()));
                }
                ridge.push(p(radius, right));
                if tail {
                    ridge.push(p(radius - 0.05, right + 0.08));
                }
                painter.add(Shape::line(ridge, st));
            }
            painter.line_segment([p(0.0, -0.05), p(0.0, 0.15)], st);
        }
        Icon::Shield => {
            let mut pts = vec![
                p(0.0, -0.35),
                p(0.32, -0.22),
                p(0.30, 0.10),
                p(0.0, 0.36),
                p(-0.30, 0.10),
                p(-0.32, -0.22),
            ];
            pts.push(pts[0]);
            painter.add(Shape::line(pts, st));
            painter.line_segment([p(-0.14, 0.0), p(-0.02, 0.14)], st);
            painter.line_segment([p(-0.02, 0.14), p(0.17, -0.10)], st);
        }
        Icon::Safe => {
            painter.rect_stroke(
                Rect::from_min_max(p(-0.42, -0.37), p(0.42, 0.32)),
                s * 0.065,
                st,
                egui::StrokeKind::Middle,
            );
            let dial = p(-0.10, -0.025);
            painter.circle_stroke(dial, s * 0.185, st);
            for spoke in 0..3 {
                let angle = spoke as f32 * std::f32::consts::TAU / 3.0 - std::f32::consts::FRAC_PI_2;
                let end = dial + Vec2::angled(angle) * (s * 0.145);
                painter.line_segment([dial, end], Stroke::new(width * 0.78, color));
            }
            painter.line_segment([p(0.25, -0.13), p(0.25, 0.08)], st);
            for x in [-0.27, 0.27] {
                painter.line_segment([p(x, 0.32), p(x, 0.43)], st);
            }
        }
        Icon::Folder => {
            painter.rect_stroke(
                Rect::from_min_max(p(-0.34, -0.20), p(0.34, 0.28)),
                s * 0.05,
                st,
                egui::StrokeKind::Middle,
            );
            painter.line_segment([p(-0.34, -0.20), p(-0.20, -0.32)], st);
            painter.line_segment([p(-0.20, -0.32), p(-0.02, -0.32)], st);
            painter.line_segment([p(-0.02, -0.32), p(0.05, -0.20)], st);
        }
        Icon::Sparkle => {
            painter.line_segment(
                [p(0.0, -0.34), p(0.0, 0.34)],
                Stroke::new(width * 0.9, color),
            );
            painter.line_segment(
                [p(-0.34, 0.0), p(0.34, 0.0)],
                Stroke::new(width * 0.9, color),
            );
            painter.line_segment(
                [p(-0.20, -0.20), p(0.20, 0.20)],
                Stroke::new(width * 0.7, color),
            );
            painter.line_segment(
                [p(0.20, -0.20), p(-0.20, 0.20)],
                Stroke::new(width * 0.7, color),
            );
        }
        Icon::ArrowRight => {
            painter.line_segment([p(-0.28, 0.0), p(0.28, 0.0)], st);
            painter.line_segment([p(0.08, -0.20), p(0.28, 0.0)], st);
            painter.line_segment([p(0.28, 0.0), p(0.08, 0.20)], st);
        }
        Icon::Grip => {
            for row in 0..3 {
                let y = -0.22 + row as f32 * 0.22;
                painter.circle_filled(p(-0.12, y), s * 0.085, color);
                painter.circle_filled(p(0.12, y), s * 0.085, color);
            }
        }
    }
}
