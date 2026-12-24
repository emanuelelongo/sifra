import SwiftUI
import UniformTypeIdentifiers

private enum EditorMode {
    case normal
    case nerd
}

private struct FieldDrag: Codable, Transferable {
    let entryID: String
    let fieldID: String

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: UTType(exportedAs: "com.sifra.vault.field-drag"))
    }
}

private struct SectionDrag: Codable, Transferable {
    let entryID: String
    let sectionID: String

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: UTType(exportedAs: "com.sifra.vault.section-drag"))
    }
}

private struct InsertionDrop<Item: Transferable>: ViewModifier {
    @Environment(\.crtAppearance) private var appearance
    let move: (Item, Bool) -> Bool
    @State private var height: CGFloat = 0
    @State private var targeted = false

    func body(content: Content) -> some View {
        content
            .contentShape(Rectangle())
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
            .background(targeted ? appearance.accentSoft : Color.clear)
            .dropDestination(for: Item.self) { items, location in
                guard items.count == 1, let item = items.first else { return false }
                return move(item, location.y >= height / 2)
            } isTargeted: { targeted = $0 }
    }
}

struct EntryEditView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var draft: Entry
    @State private var original: Entry
    @State private var totpField: SifraField?
    @State private var passwordTarget: PasswordTarget?
    @State private var activeFieldMenu: String?
    @State private var addingTag = false
    @State private var newTag = ""
    @State private var mode: EditorMode = .normal
    @State private var nerdText = ""
    @State private var initialNerdText = ""
    @State private var editorError: String?
    @State private var saving = false
    @State private var confirmDiscard = false
    @State private var revealedFields: Set<String> = []
    private struct PasswordTarget: Identifiable {
        let id: String
    }

    private enum EditorFocus: Hashable { case title, field(String) }
    @FocusState private var focusedInput: EditorFocus?
    private let isNew: Bool

    init(entry: Entry, isNew: Bool, startInNerd: Bool = false) {
        var entry = entry
        if entry.sections.isEmpty { entry.sections = [.new(title: "")] }
        _draft = State(initialValue: entry)
        _original = State(initialValue: entry)
        if startInNerd, case .success(let text) = SifraCore.nerdText(for: entry) {
            _mode = State(initialValue: .nerd)
            _nerdText = State(initialValue: text)
            _initialNerdText = State(initialValue: text)
        }
        self.isNew = isNew
    }

    private var needsDiscardConfirmation: Bool {
        !draft.hasSameEditableContent(as: original)
            || (mode == .nerd && nerdText != initialNerdText)
    }

    private func requestClose() {
        if needsDiscardConfirmation { confirmDiscard = true }
        else { dismiss() }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                CRTBackground().ignoresSafeArea()
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if let editorError {
                            Label(editorError, systemImage: "exclamationmark.circle.fill")
                                .sifraFont(13)
                                .foregroundStyle(SifraTheme.red)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(SifraTheme.dangerSoft, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }
                        if mode == .normal {
                            normalEditor
                        } else {
                            nerdEditor
                        }
                    }
                    .padding(.horizontal, 18)
                    .padding(.top, 8)
                    .padding(.bottom, 28)
                }
                .scrollDismissesKeyboard(.interactively)
            }
            .navigationTitle(isNew ? "New entry" : "Edit entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(action: requestClose) {
                        Image(systemName: "xmark")
                            .foregroundStyle(appearance.dim)
                    }
                    .accessibilityLabel("Cancel")
                    .keyboardShortcut(.cancelAction)
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        toggleNerd()
                    } label: {
                        Image(systemName: "chevron.left.forwardslash.chevron.right")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(mode == .nerd ? appearance.onAccent : appearance.accent)
                            .frame(width: 32, height: 32)
                            .background(
                                mode == .nerd ? appearance.accent : appearance.accentSoft,
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                    }
                    .accessibilityLabel(mode == .nerd ? "Back to normal editing" : "Nerd mode")

                    Button {
                        save()
                    } label: {
                        Image(systemName: "checkmark")
                            .font(.system(size: 15, weight: .bold))
                            .foregroundStyle(appearance.onAccent)
                            .frame(width: 34, height: 32)
                            .background(appearance.accent, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .accessibilityLabel("Save")
                    .disabled(saving)
                }
            }
            .alert(isNew ? "Discard new entry?" : "Discard your changes?", isPresented: $confirmDiscard) {
                Button("Discard", role: .destructive) { dismiss() }
                Button("Keep editing", role: .cancel) {}
            }
            .interactiveDismissDisabled()
            .sifraSheet(item: $totpField) { field in
                TotpConfigurationView(value: field.value) { value in
                    for section in draft.sections.indices {
                        if let index = draft.sections[section].fields.firstIndex(where: { $0.id == field.id }) {
                            draft.sections[section].fields[index].value = value
                            break
                        }
                    }
                }
            }
            .sifraSheet(item: $passwordTarget) { target in
                PasswordGeneratorSheet { password in
                    for section in draft.sections.indices {
                        if let index = draft.sections[section].fields.firstIndex(where: { $0.id == target.id && $0.kind == .Password }) {
                            draft.sections[section].fields[index].value = password
                            revealedFields.remove(target.id)
                            break
                        }
                    }
                }
                .crtSheetDetents()
            }
            .sifraSheet(isPresented: $addingTag) {
                tagPicker
                    .crtSheetDetents()
            }
        }
    }

    // MARK: - Normal editor

    private var normalEditor: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                TextField("Untitled", text: $draft.title)
                    .focused($focusedInput, equals: .title)
                    .onKeyPress(.tab, phases: [.down, .repeat], action: advanceFocus)
                    .sifraFont(.title, emphasis: true)
                    .foregroundStyle(appearance.text)
                    .textInputAutocapitalization(.words)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 13)
                    .background(appearance.input, in: RoundedRectangle(cornerRadius: SifraTheme.corner, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: SifraTheme.corner, style: .continuous)
                            .strokeBorder(appearance.border, lineWidth: 1)
                    )

                tagEditor
            }
            if !draft.passkeys.isEmpty {
                SifraCard {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(draft.passkeys) { passkey in
                            HStack {
                                PasskeyLabel(passkey: passkey)
                                Spacer()
                                Button(role: .destructive) {
                                    draft.passkeys.removeAll { $0.id == passkey.id }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .accessibilityLabel("Remove passkey")
                            }
                        }
                    }
                }
            }
            ForEach($draft.sections) { $section in
                sectionCard($section)
            }

            Button {
                draft.sections.append(.new())
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "plus.circle")
                    Text("Add a section")
                }
                .sifraFont(.body, emphasis: true)
                .foregroundStyle(appearance.accent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(appearance.accentSoft, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            }
            .buttonStyle(.plain)
            .modifier(InsertionDrop<SectionDrag> { item, _ in
                guard item.entryID == draft.id else { return false }
                return draft.moveSection(item.sectionID, beside: nil, after: true)
            })
        }
    }

    private var tagEditor: some View {
        HStack(spacing: 8) {
            if !draft.tags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(draft.tags, id: \.self) { tag in
                            Button {
                                draft.tags.removeAll { $0 == tag }
                            } label: {
                                HStack(spacing: 4) {
                                    Text("#" + tag)
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9, weight: .semibold))
                                }
                                .sifraFont(.subheadline, emphasis: true)
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(appearance.accent)
                            .accessibilityLabel("Remove tag " + tag)
                        }
                    }
                }
            }
            Button {
                newTag = ""
                addingTag = true
            } label: {
                Text("Add tag")
                    .sifraFont(.footnote, emphasis: true)
                    .foregroundStyle(appearance.accent)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .frame(minHeight: 30)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if draft.tags.isEmpty {
                Spacer(minLength: 0)
            }
        }
    }

    private var normalizedNewTag: String {
        String(newTag.trimmingCharacters(in: .whitespacesAndNewlines).drop(while: { $0 == "#" }))
    }

    private var canCreateTag: Bool {
        let tag = normalizedNewTag
        return !tag.isEmpty
            && !tag.contains(where: { $0.isWhitespace || $0 == "#" || $0 == ":" })
            && !tagAlreadyExists
    }

    private var tagAlreadyExists: Bool {
        store.entries.flatMap(\.tags)
            .contains(where: { $0.caseInsensitiveCompare(normalizedNewTag) == .orderedSame })
    }

    private var availableTags: [String] {
        var result = [String]()
        for tag in store.entries.flatMap(\.tags) {
            if !(draft.tags + result).contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) {
                result.append(tag)
            }
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    private var matchingTags: [String] {
        let query = normalizedNewTag
        guard !query.isEmpty else { return availableTags }
        return availableTags.filter { $0.localizedCaseInsensitiveContains(query) }
    }

    private var tagPicker: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                SifraTextField(placeholder: "Choose or create a tag", text: $newTag)
                    .onSubmit { if canCreateTag { addTag(normalizedNewTag) } }
                if canCreateTag {
                    PrimaryButton(title: "Create and apply #\(normalizedNewTag)", icon: "plus") {
                        addTag(normalizedNewTag)
                    }
                }
                if !matchingTags.isEmpty {
                    Text("Existing tags").sifraFont(.subheadline, emphasis: true)
                    ForEach(matchingTags, id: \.self) { tag in
                        VaultSheetAction(title: "#" + tag, icon: "tag") { addTag(tag) }
                    }
                } else if !normalizedNewTag.isEmpty && !canCreateTag {
                    Text(tagAlreadyExists ? "That tag is already applied." : "Use a tag without spaces, #, or : to create it.")
                        .foregroundStyle(appearance.faint)
                }
            }
        }
        .panelHeader("Add tag") {
            PanelHeaderButton("Cancel") { addingTag = false }
        }
        .tint(appearance.accent)
    }

    private func addTag(_ tag: String) {
        if !draft.tags.contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) {
            draft.tags.append(tag)
        }
        addingTag = false
    }

    private func sectionCard(_ section: Binding<SifraSection>) -> some View {
        let sectionID = section.wrappedValue.id

        return SifraCard(padding: 0) {
            VStack(alignment: .leading, spacing: 0) {
                if draft.sections.first?.id != sectionID {
                    HStack(spacing: 8) {
                        dragHandle("Drag section")
                            .draggable(SectionDrag(entryID: draft.id, sectionID: sectionID)) {
                                dragPreview(section.wrappedValue.title)
                            }
                        TextField("Section name", text: section.title)
                            .sifraFont(.headline)
                            .foregroundStyle(appearance.text)
                        Menu {
                            Button(role: .destructive) {
                                draft.sections.removeAll { $0.id == sectionID }
                            } label: {
                                Label("Remove section", systemImage: "trash")
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                                .font(.body)
                                .foregroundStyle(appearance.dim)
                                .frame(width: 34, height: 40)
                        }
                        .accessibilityLabel("Section actions")
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .modifier(InsertionDrop<SectionDrag> { item, after in
                        guard item.entryID == draft.id else { return false }
                        return draft.moveSection(item.sectionID, beside: sectionID, after: after)
                    })
                }

                ForEach(section.fields) { field in
                    Divider().overlay(appearance.borderSoft).padding(.leading, 14)
                    fieldRow(field, in: section)
                }

                Divider().overlay(appearance.borderSoft).padding(.leading, 14)
                Button {
                    let field = section.wrappedValue.newField(isMain: draft.sections.first?.id == sectionID)
                    section.wrappedValue.fields.append(field)
                } label: {
                    Label("Add field", systemImage: "plus")
                        .sifraFont(.body, emphasis: true)
                        .foregroundStyle(appearance.accent)
                        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        .padding(.horizontal, 18)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .modifier(InsertionDrop<FieldDrag> { item, _ in
                    guard item.entryID == draft.id else { return false }
                    return draft.moveField(item.fieldID, to: sectionID, beside: nil, after: true)
                })
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: SifraTheme.corner))
    }

    private func fieldRow(_ field: Binding<SifraField>, in section: Binding<SifraSection>) -> some View {
        let id = field.wrappedValue.id
        let sectionID = section.wrappedValue.id
        let kind = field.wrappedValue.kind
        let visible = revealedFields.contains(id)

        return HStack(alignment: .top, spacing: 6) {
            dragHandle("Drag " + field.wrappedValue.label)
                .draggable(FieldDrag(entryID: draft.id, fieldID: id)) {
                    dragPreview(field.wrappedValue.label)
                }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    fieldName(field)
                    fieldMenu(field, in: section)
                }
                HStack(spacing: 6) {
                    fieldValue(field, visible: visible)
                    if kind == .Password || kind == .Secret {
                        Button {
                            if visible { revealedFields.remove(id) } else { revealedFields.insert(id) }
                        } label: {
                            Image(systemName: visible ? "eye.slash" : "eye")
                                .foregroundStyle(appearance.accent)
                                .frame(width: 30, height: 36)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(visible ? "Hide value" : "Show value")
                        if kind == .Password {
                            Button {
                                focusedInput = nil
                                passwordTarget = PasswordTarget(id: id)
                            } label: {
                                Image(systemName: "sparkles")
                                    .foregroundStyle(appearance.accent)
                                    .frame(width: 44, height: 44)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Generate password for " + field.wrappedValue.label)
                        }
                    }
                }
                .frame(minHeight: 36)
                if kind == .Password {
                    PasswordStrengthBar(level: SifraCore.passwordStrength(field.wrappedValue.value))
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .modifier(InsertionDrop<FieldDrag> { item, after in
            guard item.entryID == draft.id else { return false }
            return draft.moveField(item.fieldID, to: sectionID, beside: id, after: after)
        })
    }

    private func fieldMenu(_ field: Binding<SifraField>, in section: Binding<SifraSection>) -> some View {
        let kind = field.wrappedValue.kind
        let id = field.wrappedValue.id
        return Button {
            activeFieldMenu = id
        } label: {
            Image(systemName: kind.symbol)
                .fontWeight(.semibold)
                .foregroundStyle(appearance.dim)
                .frame(width: 44, height: 40)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Field type and actions")
        .accessibilityValue(kind.name)
        .popover(isPresented: Binding(
            get: { activeFieldMenu == id },
            set: { if !$0 && activeFieldMenu == id { activeFieldMenu = nil } }
        )) {
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(FieldKind.allCases) { option in
                        Button {
                            field.wrappedValue.changeKind(option)
                            activeFieldMenu = nil
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: option.symbol)
                                    .foregroundStyle(appearance.accent)
                                    .frame(width: 22)
                                Text(option.name).foregroundStyle(appearance.text)
                                Spacer()
                                if option == kind {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(appearance.accent)
                                        .accessibilityHidden(true)
                                }
                            }
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(option == kind ? .isSelected : [])
                        .disabled(option == .OneTimeCode && kind != option && section.wrappedValue.fields.contains { $0.kind == .OneTimeCode })
                    }
                    Divider().overlay(appearance.borderSoft)
                    Button(role: .destructive) {
                        activeFieldMenu = nil
                        section.wrappedValue.fields.removeAll { $0.id == id }
                    } label: {
                        Label("Remove field", systemImage: "trash")
                            .foregroundStyle(SifraTheme.red)
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                            .padding(.horizontal, 12)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .padding(6)
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(width: 224, height: 366)
            .crtPopoverSurface()
        }
    }

    private func fieldName(_ field: Binding<SifraField>) -> some View {
        TextField("Field name", text: field.label)
            .sifraFont(14, relativeTo: .subheadline)
            .foregroundStyle(appearance.dim)
            .lineLimit(1)
            .accessibilityLabel("Field name")
    }

    private func fieldValue(_ field: Binding<SifraField>, visible: Bool) -> some View {
        let kind = field.wrappedValue.kind
        return Group {
            if kind == .OneTimeCode {
                Button("Configure") {
                    focusedInput = nil
                    totpField = field.wrappedValue
                }
                .sifraFont(.body, emphasis: true)
                .foregroundStyle(appearance.accent)
                .frame(minHeight: 40)
                .buttonStyle(.plain)
            } else if kind.isSecret && !visible {
                SecureField("Value", text: field.value)
                    .focused($focusedInput, equals: .field(field.wrappedValue.id))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } else if kind == .Multiline {
                TextField("Value", text: field.value, axis: .vertical)
                    .focused($focusedInput, equals: .field(field.wrappedValue.id))
                    .lineLimit(1...6)
                    .padding(.vertical, 10)
            } else {
                TextField("Value", text: field.value)
                    .focused($focusedInput, equals: .field(field.wrappedValue.id))
                    .textInputAutocapitalization(kind == .Text ? .sentences : .never)
                    .autocorrectionDisabled(kind != .Text)
                    .keyboardType(kind == .Url ? .URL : kind == .Email ? .emailAddress : .default)
            }
        }
        .textContentType(kind.isSecret ? .oneTimeCode : nil)
        .onKeyPress(.tab, phases: [.down, .repeat], action: advanceFocus)
        .sifraFont(.body, technical: kind.isSecret)
        .foregroundStyle(kind == .OneTimeCode ? appearance.accent : appearance.text)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityLabel(kind == .OneTimeCode ? "Configure " + field.wrappedValue.label : field.wrappedValue.label + " value")
    }

    private func advanceFocus(_ press: KeyPress) -> KeyPress.Result {
        guard press.modifiers.intersection([.command, .option, .control]).isEmpty else { return .ignored }
        let order: [EditorFocus] = [.title] + draft.sections.flatMap(\.fields).filter { $0.kind != .OneTimeCode }.map { .field($0.id) }
        guard let focusedInput, let index = order.firstIndex(of: focusedInput) else { return .ignored }
        let offset = press.modifiers.contains(.shift) ? order.count - 1 : 1
        self.focusedInput = order[(index + offset) % order.count]
        return .handled
    }

    private func dragHandle(_ label: String) -> some View {
        Image(systemName: "line.3.horizontal")
            .font(.system(size: 13, weight: .medium))
            .foregroundStyle(appearance.faint)
            .frame(width: 28, height: 40)
            .contentShape(Rectangle())
            .accessibilityLabel(label)
    }

    private func dragPreview(_ label: String) -> some View {
        Text(label.isEmpty ? "Untitled" : label)
            .sifraFont(.body, emphasis: true)
            .foregroundStyle(appearance.text)
            .padding(12)
            .background(appearance.card, in: RoundedRectangle(cornerRadius: 9))
    }

    // MARK: - Nerd editor

    private var nerdEditor: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "chevron.left.forwardslash.chevron.right")
                    .font(.system(size: 15))
                    .foregroundStyle(appearance.accent)
                Text("Plain-text editing · secrets are visible here")
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.text)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(appearance.accentSoft, in: RoundedRectangle(cornerRadius: 11, style: .continuous))

            TextEditor(text: $nerdText)
                .sifraFont(17, relativeTo: .body, technical: true)
                .foregroundStyle(appearance.text)
                .scrollContentBackground(.hidden)
                .padding(10)
                .frame(minHeight: 360)
                .background(appearance.input, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(appearance.border, lineWidth: 1)
                )
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            SifraCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Guide")
                        .sifraFont(.subheadline, emphasis: true)
                        .foregroundStyle(appearance.text)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 6) {
                            Text("Field suffixes")
                                .sifraFont(.footnote)
                                .foregroundStyle(appearance.dim)
                            suffixChips
                        }
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Field suffixes")
                                .sifraFont(.footnote)
                                .foregroundStyle(appearance.dim)
                            suffixChips
                        }
                    }
                    Text("Example")
                        .sifraFont(.footnote)
                        .foregroundStyle(appearance.dim)
                    Text(verbatim: """
                    # Account
                    #work #cloud
                    
                    Username: alex
                    Password!: example-password
                    PIN%: 0123
                    Authenticator code~: {"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30,"epoch":0}
                    Passkey^: {"credential_id":"c2lmcmEtZGVtby1jcmVkZW50aWFsLWlkLTAwMDAwMDE=","relying_party":"example.com","user_name":"alex","user_handle":"c2lmcmEtZGVtby1hbGV4","private_key":"c2lmcmEtZGVtby1wcml2YXRlLWtleS0wMDAwMDAwMDA="}
                    Notes#:
                      First line.
                      Second line.
                    """)
                        .sifraFont(13, relativeTo: .footnote, technical: true)
                        .foregroundStyle(appearance.faint)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var suffixChips: some View {
        Grid(alignment: .leading, horizontalSpacing: 6, verticalSpacing: 6) {
            GridRow {
                markChip("!", "password")
                markChip("%", "secret")
                markChip("#", "paragraph")
            }
            GridRow {
                markChip(">", "link")
                markChip("@", "email")
                markChip("~", "one-time code")
            }
            GridRow {
                markChip("^", "passkey")
            }
        }
    }

    private func markChip(_ mark: String, _ name: String) -> some View {
        HStack(spacing: 3) {
            Text(mark).sifraFont(12, relativeTo: .caption, emphasis: true, technical: true)
                .foregroundStyle(appearance.accent)
            Text(name).sifraFont(11.5)
                .foregroundStyle(appearance.dim)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 4)
        .background(appearance.input, in: RoundedRectangle(cornerRadius: 6))
    }

    // MARK: - Bindings and actions

    private func toggleNerd() {
        if mode == .normal {
            switch SifraCore.nerdText(for: draft) {
            case .success(let text):
                nerdText = text
                initialNerdText = text
                editorError = nil
                mode = .nerd
            case .failure(let message):
                editorError = message.message
            }
        } else if nerdText == initialNerdText {
            editorError = nil
            mode = .normal
        } else {
            switch SifraCore.entry(fromNerd: nerdText, previous: draft) {
            case .success(let parsed):
                draft = parsed
                editorError = nil
                mode = .normal
            case .failure(let message):
                editorError = message.message
            }
        }
    }

    private func save() {
        guard !saving else { return }
        editorError = nil
        var final = draft
        if mode == .nerd {
            switch SifraCore.entry(fromNerd: nerdText, previous: draft) {
            case .success(let parsed):
                final = parsed
            case .failure(let message):
                editorError = message.message
                return
            }
        }
        final.updated_at = Int64(Date().timeIntervalSince1970)
        saving = true
        if let current = store.entries.first(where: { $0.id == final.id }) {
            let originalIDs = Set(original.passkeys.map(\.id))
            let editedIDs = Set(final.passkeys.map(\.id))
            final.passkeys = final.passkeys.compactMap { passkey in
                guard original.passkeys.contains(passkey) else { return passkey }
                return current.passkeys.first { $0.id == passkey.id }
            } + current.passkeys.filter { !originalIDs.contains($0.id) && !editedIDs.contains($0.id) }
        }
        if store.save(final) {
            dismiss()
        } else {
            editorError = store.errorMessage ?? "Could not save this entry."
            saving = false
        }
    }
}


private struct PasswordStrengthBar: View {
    let level: UInt8

    var body: some View {
        if level > 0 {
            let color: Color = level == 1 ? SifraTheme.red : level == 2 ? Color(hex: 0xFFBF66) : Color(hex: 0x79EE9C)
            GeometryReader { geometry in
                Capsule()
                    .fill(color)
                    .frame(width: geometry.size.width * CGFloat(level) / 3)
            }
            .frame(height: 3)
            .accessibilityLabel("Password strength")
            .accessibilityValue(level == 1 ? "Weak" : level == 2 ? "Medium" : "Strong")
        }
    }
}

private struct PasswordGeneratorSheet: View {
    private struct Options: Equatable {
        var length = 20
        var uppercase = true
        var lowercase = true
        var digits = true
        var symbols = true
        var pronounceable = false
    }

    @Environment(\.crtAppearance) private var appearance
    @Environment(\.dismiss) private var dismiss
    @State private var options = Options()
    @State private var allowedSymbols = SifraCore.defaultPasswordSymbols
    @State private var appliedSymbols = SifraCore.defaultPasswordSymbols
    @FocusState private var editingSymbols: Bool
    @State private var generated: SifraCore.GeneratedPassword?
    @State private var error: String?
    let usePassword: (String) -> Void

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 12) {
                VStack(spacing: 4) {
                    SifraCard(padding: 12) {
                        HStack(spacing: 8) {
                            Text(verbatim: generated?.value ?? "")
                                .sifraFont(17, relativeTo: .body, technical: true)
                                .foregroundStyle(appearance.text)
                                .privacySensitive()
                                .accessibilityIdentifier("generated-password-preview")
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .fixedSize(horizontal: false, vertical: true)
                            Button(action: refresh) {
                                Image(systemName: "arrow.clockwise")
                                    .foregroundStyle(appearance.accent)
                                    .frame(width: 44, height: 44)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Generate another password")
                        }
                    }
                    PasswordStrengthBar(level: generated?.strengthLevel ?? 0)
                }

                Stepper(value: $options.length, in: 10...48) {
                    Text("Length: \(options.length)")
                }

                VStack(alignment: .leading, spacing: 0) {
                    HStack {
                        optionSwitch("A–Z", isOn: $options.uppercase, accessibilityTitle: "Uppercase letters")
                        Spacer(minLength: 12)
                        optionSwitch("a–z", isOn: $options.lowercase, trailing: true, accessibilityTitle: "Lowercase letters")
                    }
                    HStack {
                        optionSwitch("Digits", isOn: $options.digits)
                        Spacer(minLength: 12)
                        optionSwitch("Pronounceable", isOn: $options.pronounceable, trailing: true)
                    }
                    HStack(spacing: 12) {
                        optionSwitch("Symbols", isOn: $options.symbols)
                            .fixedSize(horizontal: true, vertical: false)
                        SifraTextField(placeholder: "No symbols", text: $allowedSymbols, monospace: true)
                            .focused($editingSymbols)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.done)
                            .onSubmit(refresh)
                            .accessibilityLabel("Allowed characters for symbols")
                            .disabled(!options.symbols)
                            .opacity(options.symbols ? 1 : 0.6)
                    }

                    if options.symbols && allowedSymbols != appliedSymbols {
                        Text("Tap refresh to apply your changes.")
                            .sifraFont(.footnote)
                            .foregroundStyle(appearance.dim)
                    }
                }

                if let error {
                    Text(error)
                        .sifraFont(.footnote)
                        .foregroundStyle(appearance.dim)
                }

                PrimaryButton(title: "Use this password", icon: "checkmark") {
                    guard let generated else { return }
                    usePassword(generated.value)
                    dismiss()
                }
                .disabled(generated == nil)
                .opacity(generated == nil ? 0.5 : 1)
            }
        }
        .panelHeader("Password generator") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .tint(appearance.accent)
        .onChange(of: options, initial: true) { _, _ in
            if !options.symbols { editingSymbols = false }
            regenerate(using: appliedSymbols)
        }
    }

    private func optionSwitch(
        _ title: String, isOn: Binding<Bool>, trailing: Bool = false, accessibilityTitle: String? = nil
    ) -> some View {
        let label = Text(title).accessibilityHidden(true)
        return HStack(spacing: 8) {
            if trailing { label }
            Toggle(accessibilityTitle ?? title, isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .fixedSize()
            if !trailing { label }
        }
        .sifraFont(.subheadline)
        .foregroundStyle(appearance.text)
        .frame(minHeight: 44)
    }

    private func refresh() {
        editingSymbols = false
        regenerate(using: allowedSymbols)
        if options.symbols && error == nil { appliedSymbols = allowedSymbols }
    }

    private func regenerate(using symbols: String) {
        generated = nil
        error = nil
        do {
            generated = try SifraCore.generatePassword(
                length: options.length,
                uppercase: options.uppercase,
                lowercase: options.lowercase,
                digits: options.digits,
                symbols: options.symbols ? symbols : nil,
                pronounceable: options.pronounceable
            )
        } catch {
            self.error = error.localizedDescription
        }
    }
}
