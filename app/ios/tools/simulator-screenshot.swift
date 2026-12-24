import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

guard CommandLine.arguments.count == 3 else {
    fail("Usage: simulator-screenshot.swift <simulator name> <output.png>")
}
let name = CommandLine.arguments[1]
let output = URL(fileURLWithPath: CommandLine.arguments[2])
let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
let deviceWindows = windows.filter {
    $0[kCGWindowOwnerName as String] as? String == "Simulator" &&
        $0[kCGWindowName as String] as? String == name &&
        $0[kCGWindowLayer as String] as? Int == 0
}
guard deviceWindows.count == 1, let windowID = deviceWindows.first?[kCGWindowNumber as String] as? Int else {
    fail("Open the Simulator window for \(name). Allow Screen Recording for your terminal if macOS asks.")
}

let capture = FileManager.default.temporaryDirectory.appendingPathComponent("simulator-\(UUID()).png")
let process = Process()
process.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
process.arguments = ["-x", "-o", "-l", String(windowID), capture.path]
try process.run()
process.waitUntilExit()
let source = CGImageSourceCreateWithURL(capture as CFURL, nil)
let image = source.flatMap { CGImageSourceCreateImageAtIndex($0, 0, nil) }
try? FileManager.default.removeItem(at: capture)
guard process.terminationStatus == 0, let image,
      let context = CGContext(data: nil, width: image.width, height: image.height, bitsPerComponent: 8,
                              bytesPerRow: image.width * 4, space: CGColorSpaceCreateDeviceRGB(),
                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue),
      let pixels = context.data?.assumingMemoryBound(to: UInt8.self) else {
    fail("Could not capture the Simulator window.")
}
context.draw(image, in: CGRect(x: 0, y: 0, width: image.width, height: image.height))

// Simulator draws the toolbar and the phone as separate shapes with a transparent gap.
var body = CGRect.null
var component = CGRect.null
for y in 0..<image.height {
    var left = image.width
    var right = -1
    for x in 0..<image.width where pixels[y * context.bytesPerRow + x * 4 + 3] > 8 {
        left = min(left, x)
        right = x
    }
    if right >= left {
        component = component.union(CGRect(x: left, y: y, width: right - left + 1, height: 1))
    } else {
        if body.isNull || component.height > body.height { body = component }
        component = .null
    }
}
if body.isNull || component.height > body.height { body = component }
guard !body.isNull, body.height < Double(image.height), body.height > Double(image.height) * 0.6,
      let framed = image.cropping(to: body) else {
    fail("Could not separate the phone frame from the Simulator toolbar. Enable device bezels and try again.")
}

try FileManager.default.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
guard let destination = CGImageDestinationCreateWithURL(output as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    fail("Could not write \(output.path).")
}
CGImageDestinationAddImage(destination, framed, nil)
guard CGImageDestinationFinalize(destination) else { fail("Could not save \(output.path).") }
print(output.path)
