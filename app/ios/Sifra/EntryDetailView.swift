import SwiftUI

struct EntryDetailView: View {
    @Environment(\.crtAppearance) private var appearance
    let entryID: String
    let auditedFields: Set<String>
    let onTag: (String) -> Void
    let onDuplicate: (String) -> Void
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var revealed: Set<String> = []
    @State private var editing = false
    @State private var confirmDelete = false
    @State private var confirmDuplicate = false
    @State private var duplicatedEntryID: String?
    @State private var showingMove = false
    @State private var showingMoveHint = false
    @State private var didMove = false

    private var entry: Entry? {
        store.entries.first { $0.id == entryID }
    }

    private var canMove: Bool {
        store.entryMoveVaults.contains { $0.id != store.selectedVaultID && store.vaultFileAvailable($0) }
    }

    var body: some View {
        ZStack {
            CRTBackground().ignoresSafeArea()
            if let entry {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        hero(entry)
                        if !entry.passkeys.isEmpty {
                            SifraCard {
                                VStack(alignment: .leading, spacing: 12) {
                                    ForEach(entry.passkeys) { PasskeyLabel(passkey: $0) }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        ForEach(entry.sections) { section in
                            let fields = section.fields.filter { auditedFields.contains($0.id) || !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                            if !fields.isEmpty {
                                sectionCard(section, fields: fields, isMain: section.id == entry.sections.first?.id)
                            }
                        }
                        Text("Updated \(entry.updatedLabel)")
                            .sifraFont(.footnote)
                            .foregroundStyle(appearance.faint)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .padding(.horizontal, 18)
                    .padding(.top, 6)
                    .padding(.bottom, 26)
                }
            } else {
                Text("This entry was deleted.")
                    .foregroundStyle(appearance.dim)
            }
        }
        .navigationTitle("")
        .task(id: entry?.mainWebsite) {
            if let entry { store.requestWebsiteIcon(for: entry) }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if let entry {
                    Button {
                        store.toggleFavorite(entry)
                    } label: {
                        Image(systemName: entry.favorite ? "star.fill" : "star")
                            .foregroundStyle(entry.favorite ? appearance.accent : appearance.dim)
                    }
                    .accessibilityLabel(entry.favorite ? "Remove favorite" : "Favorite")
                    .disabled(store.cloudLink.iCloudReadOnly == true)

                    Button {
                        editing = true
                    } label: {
                        Image(systemName: "pencil")
                            .foregroundStyle(appearance.dim)
                    }
                    .accessibilityLabel("Edit")
                    .disabled(store.cloudLink.iCloudReadOnly == true)

                    Button {
                        confirmDuplicate = true
                    } label: {
                        Image(systemName: "plus.square.on.square")
                            .foregroundStyle(appearance.dim)
                    }
                    .accessibilityLabel("Duplicate entry")
                    .disabled(store.cloudLink.iCloudReadOnly == true)

                    Button {
                        guard canMove else {
                            showingMoveHint = true
                            return
                        }
                        showingMove = true
                    } label: {
                        Image(systemName: "folder")
                            .foregroundStyle(appearance.dim)
                    }
                    .accessibilityLabel("Move to vault")
                    .disabled(store.cloudLink.iCloudReadOnly == true)
                    .popover(isPresented: $showingMoveHint, arrowEdge: .top) {
                        Text("No other vault is available. Add another vault to move this entry.")
                            .sifraFont(.subheadline)
                            .foregroundStyle(appearance.text)
                            .padding(14)
                            .frame(idealWidth: 235, maxWidth: 235, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                            .crtPopoverSurface()
                    }

                    Button(role: .destructive) {
                        confirmDelete = true
                    } label: {
                        Image(systemName: "trash")
                            .foregroundStyle(appearance.faint)
                    }
                    .accessibilityLabel("Move to Trash")
                    .disabled(store.cloudLink.iCloudReadOnly == true)
                }
            }
        }
        .toolbarBackground(.hidden, for: .navigationBar)
        .fullScreenCover(isPresented: $editing) {
            if let entry {
                EntryEditView(entry: entry, isNew: false)
                    .environmentObject(store)
            }
        }
        .sifraSheet(isPresented: $showingMove, onDismiss: {
            if didMove { dismiss() }
        }) {
            MoveEntriesSheet(store: store, sourceVaultIDs: [store.selectedVaultID], count: 1) { destination in
                try store.moveEntry(id: entryID, to: destination)
                didMove = true
            }
        }
        .sifraSheet(isPresented: $confirmDuplicate, onDismiss: {
            if let id = duplicatedEntryID {
                duplicatedEntryID = nil
                onDuplicate(id)
            }
        }) {
            VaultSheetLayout(alignment: .top) {
                VStack(spacing: 16) {
                    VaultSheetAction(title: "Fields only", icon: "rectangle.on.rectangle") {
                        duplicate(includeValues: false)
                    }
                    VaultSheetAction(title: "Fields and values", icon: "plus.square.on.square") {
                        duplicate(includeValues: true)
                    }
                }
            }
            .panelHeader("Duplicate entry") {
                PanelHeaderButton("Cancel") { confirmDuplicate = false }
            }
            .crtSheetDetents()
        }
        .alert("Move this entry to Trash?", isPresented: $confirmDelete) {
            Button("Move to Trash", role: .destructive) {
                if let entry, store.delete(entry) {
                    dismiss()
                }
            }
            Button("Keep", role: .cancel) {}
        } message: {
            Text("You can restore this entry from Trash on this device.")
        }
    }

    private func duplicate(includeValues: Bool) {
        if let entry, let copy = store.duplicate(entry, includeValues: includeValues) {
            duplicatedEntryID = copy.id
        }
        confirmDuplicate = false
    }

    private func hero(_ entry: Entry) -> some View {
        HStack(alignment: .top, spacing: 14) {
            WebsiteEntryIcon(entry: entry, size: 58)
            VStack(alignment: .leading, spacing: 6) {
                Text(entry.title)
                    .sifraFont(.title, emphasis: true)
                    .foregroundStyle(appearance.text)
                    .lineLimit(2)
                Text(store.vaultDisplayName())
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.dim)
                if !entry.tags.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 10) {
                            ForEach(entry.tags, id: \.self) { tag in
                                Button("#" + tag) { onTag(tag) }
                                    .buttonStyle(.plain)
                                    .sifraFont(.subheadline, emphasis: true)
                                    .foregroundStyle(appearance.accent)
                                    .accessibilityLabel("Show entries tagged " + tag)
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.top, 4)
    }

    private func sectionCard(_ section: SifraSection, fields: [SifraField], isMain: Bool) -> some View {
        SifraCard(padding: 0) {
            VStack(alignment: .leading, spacing: 0) {
                if !isMain {
                    HStack {
                        Text(section.title)
                            .sifraFont(.headline)
                            .foregroundStyle(appearance.text)
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 14)
                    .padding(.bottom, 10)
                }

                ForEach(fields) { field in
                    if field.id != fields.first?.id {
                        Divider().overlay(appearance.borderSoft).padding(.leading, 16)
                    }
                    if field.kind == .OneTimeCode {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(field.label.isEmpty ? "One-time code" : field.label)
                                .sifraFont(.subheadline)
                                .foregroundStyle(appearance.dim)
                            TotpCodeView(value: field.value)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                    } else {
                        ValueRow(
                            label: field.label,
                            value: field.value,
                            secret: field.kind.isSecret,
                            revealed: revealed.contains(field.id),
                            onReveal: {
                                if revealed.contains(field.id) { revealed.remove(field.id) } else { revealed.insert(field.id) }
                            },
                            onCopy: field.value.isEmpty ? nil : { store.copy(field.value, label: field.label) },
                            onOpen: field.kind == .Url && !field.value.isEmpty ? {
                                let value = field.value
                                let address = value.contains("://") ? value : "https://" + value
                                if let url = URL(string: address) { openURL(url) }
                            } : nil
                        )
                        .overlay {
                            if field.kind == .Password && auditedFields.contains(field.id) {
                                RoundedRectangle(cornerRadius: 8)
                                    .strokeBorder(SifraTheme.red, lineWidth: 1.5)
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 2)
                                    .allowsHitTesting(false)
                                    .accessibilityHidden(true)
                            }
                        }
                    }
                }
            }
        }
    }
}

struct MoveEntriesSheet: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var store: VaultStore
    let sourceVaultIDs: Set<UUID?>
    let count: Int
    let move: (UUID) throws -> Void
    @State private var destination: RecentVault?
    @State private var moveError: String?

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                if let destination {
                    Text(count == 1 ? "Move this entry to \(destination.displayName)?"
                         : "Move \(count) items to \(destination.displayName)?")
                        .sifraFont(.title2, emphasis: true)
                        .foregroundStyle(appearance.text)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .multilineTextAlignment(.center)
                    PrimaryButton(title: "Move", icon: "folder") {
                        do {
                            try move(destination.id)
                            dismiss()
                        } catch { moveError = error.localizedDescription }
                    }
                    .disabled(count == 0)
                    Button("Back to vaults") {
                        self.destination = nil
                        moveError = nil
                    }
                } else {
                    ForEach(store.entryMoveVaults) { vault in
                        let isSource = sourceVaultIDs.contains(vault.id)
                        let available = !isSource && store.vaultFileAvailable(vault)
                        VaultSheetAction(title: vault.displayName, icon: "lock.doc", detail: isSource ? "Source" : nil) {
                            destination = vault
                        }
                        .disabled(!available)
                        .opacity(available ? 1 : 0.45)
                    }
                }
                if let moveError {
                    Text(moveError)
                        .sifraFont(.footnote)
                        .foregroundStyle(SifraTheme.red)
                }
            }
        }
        .panelHeader("Move to vault") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .crtSheetDetents()
    }
}

struct ValueRow: View {
    @Environment(\.crtAppearance) private var appearance
    let label: String
    let value: String
    var secret = false
    var revealed = false
    var showsLabel = true
    var onReveal: (() -> Void)?
    var onCopy: (() -> Void)?
    var onOpen: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if showsLabel {
                Text(label)
                    .sifraFont(14, relativeTo: .subheadline)
                    .foregroundStyle(appearance.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(alignment: .top, spacing: 8) {
                Text(value.isEmpty ? "—" : (secret && !revealed ? "••••••••••••" : value))
                    .sifraFont(.body, emphasis: !secret)
                    .foregroundStyle(appearance.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 2)
                    .accessibilityHint(showsLabel ? "" : label)
                Spacer(minLength: 4)
                if secret && !value.isEmpty {
                    Button {
                        onReveal?()
                    } label: {
                        Image(systemName: revealed ? "eye.slash" : "eye")
                            .font(.system(size: 14))
                            .foregroundStyle(appearance.faint)
                            .frame(width: 26, height: 26)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(revealed ? "Hide" : "Show")
                }
                if let onOpen, !secret {
                    Button(action: onOpen) {
                        Image(systemName: "arrow.up.right.square")
                            .font(.system(size: 14))
                            .foregroundStyle(appearance.faint)
                            .frame(width: 26, height: 26)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Open")
                }
                if let onCopy {
                    Button(action: onCopy) {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 14))
                            .foregroundStyle(appearance.accent)
                            .frame(width: 26, height: 26)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Copy \(label)")
                }
            }
            .frame(minHeight: 26)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}

struct PasskeyLabel: View {
    @Environment(\.crtAppearance) private var appearance
    let passkey: VaultPasskey

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 4) {
                Text("Passkey").sifraFont(.subheadline, emphasis: true)
                Text([passkey.relying_party, passkey.user_name].filter { !$0.isEmpty }.joined(separator: " · "))
                    .sifraFont(.footnote)
                    .foregroundStyle(appearance.dim)
            }
        } icon: {
            Image(systemName: "person.badge.key").foregroundStyle(appearance.accent)
        }
    }
}
