import Foundation

enum FieldKind: String, Codable, CaseIterable, Identifiable {
    case Text
    case Password = "Secret"
    case Secret = "Sensitive"
    case Multiline
    case Url
    case Email
    case OneTimeCode

    var id: String { rawValue }

    var name: String {
        switch self {
        case .Text: return "Text"
        case .Password: return "Password"
        case .Secret: return "Secret"
        case .Multiline: return "Paragraph"
        case .Url: return "Link"
        case .Email: return "Email"
        case .OneTimeCode: return "One-time code"
        }
    }

    var symbol: String {
        switch self {
        case .Text: return "textformat"
        case .Password: return "key.fill"
        case .Secret: return "lock.fill"
        case .Multiline: return "text.alignleft"
        case .Url: return "link"
        case .Email: return "at"
        case .OneTimeCode: return "timer"
        }
    }

    var isSecret: Bool { self == .Password || self == .Secret || self == .OneTimeCode }
}

struct SifraField: Identifiable, Codable, Equatable {
    static let defaultLabel = "New field"
    var id: String
    var label: String
    var value: String
    var kind: FieldKind

    static func new(label: String = SifraField.defaultLabel, value: String = "", kind: FieldKind = .Text) -> SifraField {
        SifraField(id: "f-\(UUID().uuidString.lowercased())", label: label, value: value, kind: kind)
    }

    mutating func changeKind(_ newKind: FieldKind) {
        guard kind != newKind else { return }
        if label == Self.defaultLabel { label = newKind.name }
        if kind == .OneTimeCode || newKind == .OneTimeCode { value = "" }
        kind = newKind
    }
}

struct SifraSection: Identifiable, Codable, Equatable {
    var id: String
    var title: String
    var fields: [SifraField]

    static func new(title: String = "New section") -> SifraSection {
        SifraSection(id: "s-\(UUID().uuidString.lowercased())", title: title, fields: [])
    }

    func newField(isMain: Bool) -> SifraField {
        guard isMain else { return .new() }
        let defaults: [(String, FieldKind)] = [
            ("Username", .Text),
            ("Password", .Password)
        ]
        let used = Set(fields.map { $0.label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        guard let (label, kind) = defaults.first(where: { label, _ in
            !used.contains(label.lowercased())
        }) else { return .new() }
        return .new(label: label, kind: kind)
    }
}

struct VaultPasskey: Codable, Equatable, Identifiable {
    let credential_id: Data
    let relying_party: String
    let user_name: String
    let user_handle: Data
    let private_key: Data

    var id: Data { credential_id }
}

struct Entry: Identifiable, Codable, Equatable {
    var id: String
    var title: String
    var tags: [String]
    var favorite: Bool
    var sections: [SifraSection]
    var passkeys: [VaultPasskey] = []
    var created_at: Int64
    var updated_at: Int64
    var last_used: Int64

    var subtitle: String {
        if let field = sections.lazy.flatMap(\.fields).first(where: {
            !$0.kind.isSecret && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }) {
            if field.kind == .Url { return cleanUrl(field.value) }
            return field.value.components(separatedBy: .newlines).first ?? field.value
        }
        return sections.dropFirst().first(where: { !$0.title.isEmpty })?.title ?? ""
    }

    func hasSameEditableContent(as other: Entry) -> Bool {
        title == other.title && tags == other.tags && favorite == other.favorite
            && passkeys == other.passkeys
            && sections.count == other.sections.count
            && zip(sections, other.sections).allSatisfy { left, right in
                left.title == right.title && left.fields.count == right.fields.count
                    && zip(left.fields, right.fields).allSatisfy { left, right in
                        left.label == right.label && left.value == right.value && left.kind == right.kind
                    }
            }
    }

    mutating func moveField(_ id: String, to sectionID: String, beside neighbor: String?, after: Bool) -> Bool {
        guard let source = sections.firstIndex(where: { $0.fields.contains(where: { $0.id == id }) }),
              let field = sections[source].fields.firstIndex(where: { $0.id == id }),
              let destination = sections.firstIndex(where: { $0.id == sectionID }) else { return false }

        var insertion = sections[destination].fields.endIndex
        if let neighbor {
            guard let index = sections[destination].fields.firstIndex(where: { $0.id == neighbor }) else { return false }
            insertion = index + (after ? 1 : 0)
        }
        if source == destination && field < insertion { insertion -= 1 }
        if source == destination && field == insertion { return true }
        if source != destination, sections[source].fields[field].kind == .OneTimeCode,
           sections[destination].fields.contains(where: { $0.kind == .OneTimeCode }) {
            return false
        }
        let moved = sections[source].fields.remove(at: field)
        sections[destination].fields.insert(moved, at: insertion)
        return true
    }

    mutating func moveSection(_ id: String, beside neighbor: String?, after: Bool) -> Bool {
        guard let source = sections.firstIndex(where: { $0.id == id }), source > 0 else { return false }
        var insertion = sections.endIndex
        if let neighbor {
            guard let index = sections.firstIndex(where: { $0.id == neighbor }) else { return false }
            insertion = index + (after ? 1 : 0)
        }
        guard insertion > 0 else { return false }
        if source < insertion { insertion -= 1 }
        if source == insertion { return true }
        let moved = sections.remove(at: source)
        sections.insert(moved, at: insertion)
        return true
    }

    var mainWebsite: String? {
        sections.first?.fields.first {
            $0.kind == .Url && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }?.value
    }

    var updatedLabel: String {
        let date = Date(timeIntervalSince1970: TimeInterval(updated_at))
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        return formatter.localizedString(for: date, relativeTo: Date())
    }
}

struct Vault: Codable {
    var schema: Int?
    var entries: [Entry]
}

func cleanUrl(_ raw: String) -> String {
    var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    for prefix in ["https://", "http://"] where text.lowercased().hasPrefix(prefix) {
        text = String(text.dropFirst(prefix.count))
    }
    if text.hasSuffix("/") { text = String(text.dropLast()) }
    return text
}

enum SifraJSON {
    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()

    static let decoder = JSONDecoder()

    static func string<T: Encodable>(_ value: T) -> String? {
        guard let data = try? encoder.encode(value) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func entry(_ text: String) -> Entry? {
        guard let data = text.data(using: .utf8) else { return nil }
        return try? decoder.decode(Entry.self, from: data)
    }
}
