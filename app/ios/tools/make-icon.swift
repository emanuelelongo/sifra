import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let iosRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent()
let appRoot = iosRoot.deletingLastPathComponent()
let assets = iosRoot.appendingPathComponent("Sifra/Assets.xcassets")
let chromeIcons = appRoot.appendingPathComponent("chrome/extension/icons")

func cgColor(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(srgbRed: r / 255.0, green: g / 255.0, blue: b / 255.0, alpha: a)
}

func squirclePath(in rect: CGRect, radiusRatio: CGFloat = 0.225) -> CGPath {
    let r = min(rect.width, rect.height) * radiusRatio
    return CGPath(roundedRect: rect, cornerWidth: r, cornerHeight: r, transform: nil)
}

func drawLinearGradient(_ ctx: CGContext, colors: [CGColor], locations: [CGFloat], start: CGPoint, end: CGPoint) {
    let space = CGColorSpaceCreateDeviceRGB()
    var locs = locations
    guard let grad = CGGradient(colorsSpace: space, colors: colors as CFArray, locations: &locs) else { return }
    ctx.drawLinearGradient(grad, start: start, end: end, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

func drawRadialGradient(_ ctx: CGContext, colors: [CGColor], locations: [CGFloat], center: CGPoint, radius: CGFloat) {
    let space = CGColorSpaceCreateDeviceRGB()
    var locs = locations
    guard let grad = CGGradient(colorsSpace: space, colors: colors as CFArray, locations: &locs) else { return }
    ctx.drawRadialGradient(grad, startCenter: center, startRadius: 0, endCenter: center, endRadius: radius, options: [.drawsAfterEndLocation])
}

func fillBrightGold(_ ctx: CGContext, path: CGPath, rect: CGRect) {
    let s = rect.width
    let ox = rect.minX
    let oy = rect.minY
    ctx.saveGState()
    ctx.addPath(path)
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [
            cgColor(255, 236, 162),
            cgColor(245, 186, 74),
            cgColor(206, 128, 20)
        ],
        locations: [0.0, 0.52, 1.0],
        start: CGPoint(x: ox + s * 0.28, y: oy + s * 0.82),
        end: CGPoint(x: ox + s * 0.72, y: oy + s * 0.18)
    )
    ctx.restoreGState()
}

func fillDeepGold(_ ctx: CGContext, path: CGPath, rect: CGRect) {
    let s = rect.width
    let ox = rect.minX
    let oy = rect.minY
    ctx.saveGState()
    ctx.addPath(path)
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [
            cgColor(238, 184, 82),
            cgColor(204, 134, 28),
            cgColor(156, 90, 10)
        ],
        locations: [0.0, 0.5, 1.0],
        start: CGPoint(x: ox + s * 0.30, y: oy + s * 0.78),
        end: CGPoint(x: ox + s * 0.70, y: oy + s * 0.22)
    )
    ctx.restoreGState()
}

let brandWheelScale: CGFloat = 1.12
let brandWheelOffset: CGFloat = -0.035

func drawVaultWheelSymbol(_ ctx: CGContext, in rect: CGRect, scale: CGFloat = 1.0,
                          coreColor: CGColor = cgColor(14, 17, 24), transparentCore: Bool = false) {
    let s = rect.width * scale
    let cx = rect.midX
    let cy = rect.midY
    let center = CGPoint(x: cx, y: cy)
    let gradRect = CGRect(x: cx - s * 0.5, y: cy - s * 0.5, width: s, height: s)

    // Deep golden outer ring (thicker on toolbar sizes so it survives 16px)
    let ringR = s * 0.31
    let ringW = s * 0.074
    let circle = CGMutablePath()
    circle.addArc(center: center, radius: ringR, startAngle: 0, endAngle: .pi * 2, clockwise: false)
    let ringPath = circle.copy(strokingWithWidth: ringW, lineCap: .round, lineJoin: .round, miterLimit: 4)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.022), blur: s * 0.045, color: cgColor(0, 0, 0, 0.65))
    fillDeepGold(ctx, path: ringPath, rect: gradRect)
    ctx.restoreGState()

    // Three equally spaced levers, with one knob pointing straight up.
    let spokeAngles: [CGFloat] = [.pi / 2, .pi * 7 / 6, .pi * 11 / 6]
    let boltsPath = CGMutablePath()
    let knobsPath = CGMutablePath()
    let boltW = s < 36 ? s * 0.085 : s * 0.074
    let boltInset = s < 36 ? s * 0.085 : s * 0.09
    let boltEnd = ringR + s * 0.04
    let knobR = s * 0.064
    for angle in spokeAngles {
        let tip = CGPoint(x: cx + cos(angle) * boltEnd, y: cy + sin(angle) * boltEnd)
        let p = CGMutablePath()
        p.move(to: CGPoint(x: cx + cos(angle) * boltInset, y: cy + sin(angle) * boltInset))
        p.addLine(to: tip)
        boltsPath.addPath(p.copy(strokingWithWidth: boltW, lineCap: .round, lineJoin: .round, miterLimit: 4))
        knobsPath.addEllipse(in: CGRect(x: tip.x - knobR, y: tip.y - knobR, width: knobR * 2, height: knobR * 2))
    }

    let hubR = s < 36 ? s * 0.145 : s * 0.132
    let hubPath = CGPath(ellipseIn: CGRect(x: cx - hubR, y: cy - hubR, width: hubR * 2, height: hubR * 2), transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.018), blur: s * 0.035, color: cgColor(0, 0, 0, 0.75))
    fillBrightGold(ctx, path: boltsPath, rect: gradRect)
    fillBrightGold(ctx, path: knobsPath, rect: gradRect)
    fillBrightGold(ctx, path: hubPath, rect: gradRect)
    ctx.restoreGState()

    fillBrightGold(ctx, path: boltsPath, rect: gradRect)
    fillBrightGold(ctx, path: knobsPath, rect: gradRect)
    fillBrightGold(ctx, path: hubPath, rect: gradRect)

    let coreR = s < 36 ? s * 0.06 : s * 0.052
    ctx.saveGState()
    if transparentCore { ctx.setBlendMode(.clear) }
    ctx.setFillColor(coreColor)
    ctx.fillEllipse(in: CGRect(x: cx - coreR, y: cy - coreR, width: coreR * 2, height: coreR * 2))
    ctx.restoreGState()
}

// 3. Browser toolbar symbol icon (16px / 32px): full-canvas golden vault wheel without dark tile wrapper
// so it matches the visual size of native Brave/Chrome toolbar icons
func renderToolbarSymbolIcon(size: Int) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size)
    let fullRect = CGRect(x: 0, y: 0, width: s, height: s)
    // Leave room for the outermost knob on both toolbar sizes.
    drawVaultWheelSymbol(ctx, in: fullRect, scale: 1.17)
    guard let output = ctx.makeImage() else { fatalError("Could not create toolbar icon image.") }
    return output
}

func renderTrayIcon(size: Int, forLinux: Bool = false) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size)
    let center = CGPoint(x: s * 0.5, y: s * 0.5)
    ctx.setStrokeColor(forLinux ? cgColor(255, 255, 255) : cgColor(232, 183, 100))
    ctx.setLineWidth(s * (forLinux ? 0.085 : 0.064))
    ctx.setLineCap(.round)
    for radius in [s * (forLinux ? 0.365 : 0.335), s * 0.10] {
        ctx.strokeEllipse(in: CGRect(x: center.x - radius, y: center.y - radius,
                                     width: radius * 2, height: radius * 2))
    }
    let tip = s * (forLinux ? 0.44 : 0.405)
    for angle in [CGFloat.pi / 2, .pi * 7 / 6, .pi * 11 / 6] {
        ctx.move(to: CGPoint(x: center.x + cos(angle) * s * 0.10, y: center.y + sin(angle) * s * 0.10))
        ctx.addLine(to: CGPoint(x: center.x + cos(angle) * tip, y: center.y + sin(angle) * tip))
    }
    ctx.strokePath()
    guard let output = ctx.makeImage() else { fatalError("Could not create tray icon image.") }
    return output
}

func makeContext(size: Int, opaque: Bool = false) -> CGContext {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let alphaInfo: CGImageAlphaInfo = opaque ? .noneSkipLast : .premultipliedLast
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: size * 4,
        space: colorSpace,
        bitmapInfo: alphaInfo.rawValue
    ) else {
        fatalError("Could not create icon bitmap.")
    }
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    return ctx
}

enum IconPhosphor {
    case green, amber

    var accent: CGColor { self == .green ? cgColor(121, 238, 156) : cgColor(255, 191, 102) }
    var background: CGColor { self == .green ? cgColor(8, 15, 11) : cgColor(16, 11, 8) }
    var hubCenter: CGColor { self == .green ? cgColor(62, 114, 81) : cgColor(126, 91, 47) }
}

func vaultWheelMask() -> CGImage {
    let ctx = makeContext(size: 512)
    drawVaultWheelSymbol(ctx, in: CGRect(x: 0, y: 0, width: 512, height: 512),
                         scale: brandWheelScale, transparentCore: true)
    guard let mask = ctx.makeImage() else { fatalError("Could not create vault wheel mask.") }
    return mask
}

func drawCRTIcon(_ ctx: CGContext, in rect: CGRect, phosphor: IconPhosphor) {
    let size = rect.width
    let accent = phosphor.accent
    let red = cgColor(255, 74, 83, 0.9)
    let cyan = cgColor(51, 230, 235, 0.86)
    ctx.setFillColor(phosphor.background)
    ctx.fill(rect)
    drawRadialGradient(ctx, colors: [accent.copy(alpha: 0.34)!, accent.copy(alpha: 0)!],
                       locations: [0, 1], center: CGPoint(x: rect.midX, y: rect.midY), radius: size * 0.64)

    let mask = vaultWheelMask()
    // Balance the extra height of the upper knob within the icon.
    let maskRect = rect.offsetBy(dx: 0, dy: size * brandWheelOffset)
    func channel(_ color: CGColor, offset: CGFloat) {
        ctx.saveGState()
        ctx.clip(to: maskRect.offsetBy(dx: offset * size, dy: 0), mask: mask)
        ctx.setFillColor(color)
        ctx.fill(rect)
        ctx.restoreGState()
    }

    channel(red, offset: -0.022)
    channel(cyan, offset: 0.022)
    channel(accent, offset: 0)
    let coreRadius = size * brandWheelScale * 0.052
    ctx.setFillColor(phosphor.hubCenter)
    ctx.fillEllipse(in: CGRect(x: maskRect.midX - coreRadius, y: maskRect.midY - coreRadius,
                               width: coreRadius * 2, height: coreRadius * 2))
    for (height, offset) in [(0.32, 0.041), (0.53, -0.036), (0.69, 0.028)] {
        let strip = CGRect(x: rect.minX + size * 0.10, y: rect.minY + size * height,
                           width: size * 0.80, height: size * 0.016)
        ctx.saveGState()
        ctx.clip(to: strip)
        ctx.setFillColor(phosphor.background)
        ctx.fill(strip)
        channel(red, offset: offset - 0.020)
        channel(cyan, offset: offset + 0.020)
        channel(accent, offset: offset)
        ctx.restoreGState()
    }

    for (index, band) in [0.20, 0.40, 0.63, 0.81].enumerated() {
        let x = rect.minX + size * (index.isMultiple(of: 2) ? 0.11 : 0.72)
        let y = rect.minY + size * band
        ctx.setFillColor(cyan.copy(alpha: 0.46)!)
        ctx.fill(CGRect(x: x, y: y, width: size * 0.14, height: size * 0.004))
        ctx.setFillColor(red.copy(alpha: 0.52)!)
        ctx.fill(CGRect(x: x + size * 0.033, y: y - size * 0.011,
                        width: size * 0.093, height: size * 0.004))
    }

    ctx.setFillColor(cgColor(0, 0, 0, 0.20))
    for row in 0..<90 {
        ctx.fill(CGRect(x: rect.minX, y: rect.minY + size * CGFloat(row) / 90,
                        width: size, height: size * 0.003))
    }
}

func renderIOSAppIcon(size: Int, phosphor: IconPhosphor) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size, opaque: true)
    let fullRect = CGRect(x: 0, y: 0, width: s, height: s)

    drawCRTIcon(ctx, in: fullRect, phosphor: phosphor)
    guard let output = ctx.makeImage() else { fatalError("Could not create iOS app icon image.") }
    return output
}

func renderPaperAppIcon(size: Int) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size, opaque: true)
    let rect = CGRect(x: 0, y: 0, width: s, height: s)
    ctx.setFillColor(cgColor(244, 246, 249))
    ctx.fill(rect)
    ctx.clip(to: rect.offsetBy(dx: 0, dy: s * brandWheelOffset), mask: vaultWheelMask())
    ctx.setFillColor(cgColor(36, 68, 107))
    ctx.fill(rect)
    guard let output = ctx.makeImage() else { fatalError("Could not create Paper app icon image.") }
    return output
}

func renderBadgeIcon(size: Int, appBrand: Bool = false) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size)
    let fullRect = CGRect(x: 0, y: 0, width: s, height: s)
    ctx.addPath(squirclePath(in: fullRect, radiusRatio: 0.225))
    ctx.clip()
    if appBrand {
        drawVaultWheelSymbol(ctx, in: fullRect, scale: brandWheelScale, coreColor: cgColor(120, 120, 120))
    } else {
        drawVaultWheelSymbol(ctx, in: fullRect, scale: 1.16)
    }
    guard let output = ctx.makeImage() else { fatalError("Could not create icon image.") }
    return output
}

// 2. macOS Dock App Icon (Apple Human Interface Guidelines grid: 824/1024 squircle + drop shadow)
func renderMacDockIcon(size: Int, phosphor: IconPhosphor) -> CGImage {
    let s = CGFloat(size)
    let ctx = makeContext(size: size)
    let tileSpan = s * (824.0 / 1024.0)
    let margin = (s - tileSpan) * 0.5
    let tileRect = CGRect(x: margin, y: margin, width: tileSpan, height: tileSpan)
    let path = squirclePath(in: tileRect, radiusRatio: 0.225)

    // macOS standard icon drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.012), blur: s * 0.028, color: cgColor(0, 0, 0, 0.5))
    ctx.addPath(path)
    ctx.setFillColor(cgColor(11, 13, 19))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(path)
    ctx.clip()
    drawCRTIcon(ctx, in: tileRect, phosphor: phosphor)
    ctx.addPath(path)
    ctx.setStrokeColor(phosphor.accent.copy(alpha: 0.25)!)
    ctx.setLineWidth(s * 0.005)
    ctx.strokePath()
    ctx.restoreGState()

    guard let output = ctx.makeImage() else { fatalError("Could not create macOS icon image.") }
    return output
}

func writePNG(_ image: CGImage, to path: URL) {
    guard let output = CGImageDestinationCreateWithURL(path as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        fatalError("Could not prepare \(path.path).")
    }
    CGImageDestinationAddImage(output, image, nil)
    guard CGImageDestinationFinalize(output) else {
        fatalError("Could not write \(path.path).")
    }
    print("Wrote \(path.path)")
}

// iOS AppIcon (full bleed 1024x1024)
writePNG(
    renderIOSAppIcon(size: 1024, phosphor: .green),
    to: assets.appendingPathComponent("AppIcon.appiconset/AppIcon-1024.png")
)
writePNG(
    renderIOSAppIcon(size: 1024, phosphor: .amber),
    to: assets.appendingPathComponent("AppIcon-Amber.appiconset/AppIcon-1024.png")
)
writePNG(
    renderPaperAppIcon(size: 1024),
    to: assets.appendingPathComponent("AppIcon-Paper.appiconset/AppIcon-1024.png")
)

let androidIcons = appRoot.appendingPathComponent("android/res/drawable")
if FileManager.default.fileExists(atPath: androidIcons.path) {
    writePNG(renderIOSAppIcon(size: 192, phosphor: .green), to: androidIcons.appendingPathComponent("sifra_icon.png"))
    writePNG(renderIOSAppIcon(size: 192, phosphor: .amber), to: androidIcons.appendingPathComponent("sifra_icon_amber.png"))
    writePNG(renderBadgeIcon(size: 256, appBrand: true), to: androidIcons.appendingPathComponent("sifra_brand.png"))
}

// In-app BrandIcon (crisp native resolutions for desktop & iOS) & macOS Dock Icon
let desktopAssets = appRoot.appendingPathComponent("assets")
writePNG(renderTrayIcon(size: 36), to: desktopAssets.appendingPathComponent("SifraTrayIcon-36.png"))
writePNG(renderTrayIcon(size: 64, forLinux: true), to: desktopAssets.appendingPathComponent("SifraTrayIcon-Linux-64.png"))
writePNG(
    renderBadgeIcon(size: 256, appBrand: true),
    to: assets.appendingPathComponent("BrandIcon.imageset/SifraIcon-256.png")
)
for size in [64, 96, 128] {
    writePNG(
        renderBadgeIcon(size: size, appBrand: true),
        to: desktopAssets.appendingPathComponent("SifraIcon-\(size).png")
    )
}
writePNG(
    renderMacDockIcon(size: 256, phosphor: .green),
    to: desktopAssets.appendingPathComponent("SifraMacIcon-256.png")
)
writePNG(
    renderMacDockIcon(size: 1024, phosphor: .green),
    to: desktopAssets.appendingPathComponent("SifraMacIcon-1024.png")
)
writePNG(
    renderMacDockIcon(size: 256, phosphor: .amber),
    to: desktopAssets.appendingPathComponent("SifraMacIcon-Amber-256.png")
)

// Chrome / Brave extension icons:
// - 16 & 32 are used in the browser toolbar (action.default_icon), so render the full-bleed golden wheel symbol
// - 48 & 128 are used in the popup header and chrome://extensions card, so keep the dark squircle badge
for size in [16, 32] {
    let image = renderToolbarSymbolIcon(size: size)
    writePNG(image, to: chromeIcons.appendingPathComponent("sifra-\(size).png"))
}
for size in [48, 128] {
    let image = renderBadgeIcon(size: size)
    writePNG(image, to: chromeIcons.appendingPathComponent("sifra-\(size).png"))
}
