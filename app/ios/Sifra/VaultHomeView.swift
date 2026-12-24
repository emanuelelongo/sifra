import SwiftUI

struct VaultHomeView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var query = ""
    @State private var searchAllFields = false
    @AppStorage("sortEntriesByName") private var sortEntriesByName = false
    @State private var showingVaultMenu = false
    private enum Filter: CaseIterable { case favorites, all, codes, audit }
    private enum Destination: Hashable { case trash }
    private struct AuditEntry: Hashable {
        let location: VaultEntryLocation
        let fields: Set<String>
    }
    @State private var selectedFilter: Filter = .all
    @State private var refreshing = false
    @State private var selectedEntries: Set<VaultEntryLocation> = []
    @State private var showingMove = false
    @State private var showingMoveHint = false
    @State private var confirmingTrash = false
    @State private var selectionError: String?
    private var filter: Filter { selectedFilter }
    private var sourceVaultIDs: Set<UUID?> { Set(selectedEntries.map(\.vaultID)) }

    private var visibleSelection: Set<VaultEntryLocation> {
        guard !selectedEntries.isEmpty, filter != .codes else { return [] }
        return selectedEntries.intersection(filtered(filter).map(\.id))
    }

    private struct CodeRow: Identifiable {
        let title: String
        let location: VaultEntryLocation
        let field: SifraField
        let entry: Entry
        var id: VaultEntryLocation { VaultEntryLocation(vaultID: location.vaultID, entryID: field.id) }
    }

    private var codes: [CodeRow] {
        store.browsingRows.flatMap { row in
            let entry = row.entry
            return entry.sections.enumerated().flatMap { index, section in
                section.fields.compactMap { field -> CodeRow? in
                    guard field.kind == .OneTimeCode, TotpCodeView.isConfigured(field.value) else { return nil }
                    let sectionName = section.title.trimmingCharacters(in: .whitespacesAndNewlines)
                    let title = index == 0 ? entry.title : entry.title + " · " + sectionName
                    return CodeRow(
                        title: title,
                        location: row.id,
                        field: field,
                        entry: entry
                    )
                }
            }
        }
    }
    @State private var selectedTag: String?
    @State private var vaultError: String?
    @State private var showSettings = false
    @State private var newEntry: Entry?
    @State private var path = NavigationPath()
    @State private var previewEdit = false
    @FocusState private var searchFocused: Bool

    private var tags: [(String, Int)] {
        var counts: [String: Int] = [:]
        for row in store.browsingRows {
            let entry = row.entry
            for tag in entry.tags {
                let key = counts.keys.first { $0.caseInsensitiveCompare(tag) == .orderedSame } ?? tag
                counts[key, default: 0] += 1
            }
        }
        return counts.sorted { $0.key.localizedCaseInsensitiveCompare($1.key) == .orderedAscending }
    }

    private var searchTerms: [Substring] {
        query.lowercased().split(whereSeparator: \.isWhitespace)
    }

    private func matchesSearch(_ entry: Entry, terms: [Substring]) -> Bool {
        guard !terms.isEmpty else { return true }
        guard searchAllFields else {
            let title = entry.title.lowercased()
            return terms.allSatisfy { title.contains($0) }
        }
        var text = "\(entry.title) \(entry.tags.joined(separator: " "))"
        for section in entry.sections {
            text += " \(section.title)"
            for field in section.fields {
                text += " \(field.label)"
                if field.kind != .OneTimeCode { text += " \(field.value)" }
            }
        }
        let haystack = text.lowercased()
        return terms.allSatisfy { haystack.contains($0) }
    }

    private func filtered(_ filter: Filter) -> [VaultEntryRow] {
        let terms = searchTerms
        let rows = store.browsingRows.filter { row in
            let entry = row.entry
            if filter == .favorites && !entry.favorite { return false }
            if filter == .all, let tag = selectedTag,
               !entry.tags.contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) {
                return false
            }
            return matchesSearch(entry, terms: terms)
        }
        return ordered(rows, modified: \.entry.updated_at) { $0.entry.title }
    }

    private func ordered<Row>(_ rows: [Row], modified: (Row) -> Int64, title: (Row) -> String) -> [Row] {
        guard sortEntriesByName else { return rows.sorted { modified($0) > modified($1) } }
        return rows.sorted { title($0).localizedCaseInsensitiveCompare(title($1)) == .orderedAscending }
    }

    var body: some View {
        NavigationStack(path: $path) {
            ZStack(alignment: .bottomTrailing) {
                CRTBackground().ignoresSafeArea()
                VStack(spacing: 0) {
                    if selectedEntries.isEmpty { header }
                    else { selectionHeader }
                    searchField
                    filterRow
                    filterPages
                }
                if selectedEntries.isEmpty && filter != .audit { addButton }
            }
            .crtTransition(filter)
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: VaultEntryLocation.self) { location in
                entryDetail(location)
            }
            .navigationDestination(for: AuditEntry.self) { target in
                entryDetail(target.location, auditedFields: target.fields)
            }
            .alert("Could not open vault", isPresented: Binding(
                get: { vaultError != nil },
                set: { if !$0 { vaultError = nil } }
            )) {
                Button("OK", role: .cancel) { vaultError = nil }
            } message: {
                Text(vaultError ?? "")
            }
            .sifraSheet(isPresented: $showSettings) {
                SettingsView()
                    .environmentObject(store)
            }
            .modifier(CloudKeyChangeAlert(owner: store, enabled: !showSettings))
            .sifraSheet(isPresented: $showingMove) {
                MoveEntriesSheet(store: store, sourceVaultIDs: sourceVaultIDs, count: selectedEntries.count) { destination in
                    try changeSelection(moveTo: destination)
                }
            }
            .alert(selectedEntries.count == 1 ? "Move this item to Trash?" : "Move \(selectedEntries.count) items to Trash?",
                   isPresented: $confirmingTrash) {
                Button("Move to Trash", role: .destructive) {
                    do { try changeSelection() }
                    catch { selectionError = error.localizedDescription }
                }
                Button("Keep", role: .cancel) {}
            } message: {
                Text("You can restore them from Trash on this device.")
            }
            .alert("Could not finish moving to Trash", isPresented: Binding(
                get: { selectionError != nil },
                set: { if !$0 { selectionError = nil } }
            )) {
                Button("OK", role: .cancel) { selectionError = nil }
            } message: {
                Text(selectionError ?? "")
            }
            .navigationDestination(for: Destination.self) { _ in
                VaultTrashView(store: store, showAll: store.showsAllVaults)
            }
            .fullScreenCover(item: $newEntry) { entry in
                EntryEditView(entry: entry, isNew: true)
                    .environmentObject(store)
            }
            .fullScreenCover(isPresented: $previewEdit) {
                if let first = store.entries.first {
                    EntryEditView(entry: first, isNew: false, startInNerd: store.previewScreen == "nerd")
                        .environmentObject(store)
                }
            }
            .onAppear(perform: openPreviewScreen)
            .onChange(of: path.count) { searchFocused = false }
            .onChange(of: filter) { selectedEntries.removeAll() }
            .onChange(of: store.selectedVaultID) { selectedEntries.removeAll() }
            .onChange(of: visibleSelection) { _, visible in selectedEntries.formIntersection(visible) }
            .onChange(of: selectedEntries.isEmpty) { _, empty in
                if empty { showingMoveHint = false }
            }
        }
        .crtTransition(path.count)
    }

    @ViewBuilder private func entryDetail(_ location: VaultEntryLocation, auditedFields: Set<String> = []) -> some View {
        if let vault = try? store.context(for: location.vaultID) {
            EntryDetailView(entryID: location.entryID, auditedFields: auditedFields, onTag: { tag in
                selectedTag = tags.first { $0.0.caseInsensitiveCompare(tag) == .orderedSame }?.0 ?? tag
                selectedFilter = .all
                query = ""
                searchFocused = false
                path = NavigationPath()
            }, onDuplicate: { copyID in
                path.removeLast()
                path.append(VaultEntryLocation(vaultID: location.vaultID, entryID: copyID))
            })
            .environmentObject(vault)
        } else {
            Text("This vault is unavailable.")
        }
    }

    private func openAuditEntry(_ location: VaultEntryLocation, findings: [SifraCore.AuditReport.Location]) {
        let fields = findings.first { $0.vault == location.vaultID && $0.entry == location.entryID }?.fields ?? []
        path.append(AuditEntry(location: location, fields: Set(fields)))
    }

    private func openPreviewScreen() {
        guard let screen = store.previewScreen else { return }
        switch screen {
        case "detail":
            if let first = filtered(filter).first { path.append(first.id) }
        case "edit", "nerd":
            previewEdit = true
        case "settings":
            showSettings = true
        default:
            break
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            SifraLogo(size: 34)
            Text("Sifra")
                .sifraFont(22, relativeTo: .title2, emphasis: true)
                .foregroundStyle(appearance.text)
            Spacer()
            HStack(spacing: 4) {
                vaultMenu
                IconButton(systemName: "lock", label: "Lock vault", tint: appearance.dim, hitSize: 44) {
                    store.lock()
                }
                IconButton(systemName: "gearshape", label: "Settings", tint: appearance.dim, hitSize: 44) {
                    showSettings = true
                }
            }
        }
        .padding(.leading, 18)
        .padding(.trailing, 15)
        .padding(.top, 1)
        .padding(.bottom, 7)
    }

    private var selectionHeader: some View {
        HStack(spacing: 10) {
            Button("Cancel") { selectedEntries.removeAll() }
                .buttonStyle(.plain)
                .foregroundStyle(appearance.accent)
                .frame(minHeight: 38)
                .contentShape(Rectangle())
            Spacer(minLength: 4)
            Text("\(selectedEntries.count) selected")
                .sifraFont(.headline)
                .foregroundStyle(appearance.text)
            Spacer(minLength: 4)
            IconButton(systemName: "folder", label: "Move selected items to vault", tint: appearance.dim) {
                if store.entryMoveVaults.contains(where: { !sourceVaultIDs.contains($0.id) && store.vaultFileAvailable($0) }) {
                    showingMove = true
                } else {
                    showingMoveHint = true
                }
            }
            .popover(isPresented: $showingMoveHint, arrowEdge: .top) {
                Text("No other vault can receive this selection.")
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.text)
                    .padding(14)
                    .frame(idealWidth: 235, maxWidth: 235, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .crtPopoverSurface()
            }
            IconButton(systemName: "trash", label: "Move selected items to Trash", tint: appearance.faint) {
                confirmingTrash = true
            }
        }
        .padding(.horizontal, 18)
        .padding(.top, 4)
        .padding(.bottom, 10)
    }

    private func changeSelection(moveTo destination: UUID? = nil) throws {
        let selection = visibleSelection
        let (completed, error) = store.updateEntries(selection, moveTo: destination)
        selectedEntries.subtract(completed)
        if let error {
            let message = completed.isEmpty ? error : "Updated \(completed.count) of \(selection.count) items. \(error)"
            throw SifraError(message)
        }
    }

    private var vaultMenu: some View {
        Button {
            showingVaultMenu = true
        } label: {
            VaultMenuIcon()
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Choose vault")
        .accessibilityValue(store.showsAllVaults ? "All vaults" : store.vaultDisplayName())
        .popover(isPresented: $showingVaultMenu, arrowEdge: .top) {
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(store.sortedVaults) { vault in
                        vaultMenuRow(vault.displayName, icon: "lock.doc",
                                     selected: !store.showsAllVaults && vault.id == store.selectedVaultID) {
                            selectVault { try store.browseVault(vault) }
                        }
                    }
                    Divider().overlay(appearance.border).padding(.horizontal, 12)
                    vaultMenuRow("All vaults", icon: "square.stack", selected: store.showsAllVaults) {
                        selectVault { try store.browseAllVaults() }
                    }
                    Divider().overlay(appearance.border).padding(.horizontal, 12)
                    vaultMenuRow("Trash", icon: "trash", selected: false) {
                        path.append(Destination.trash)
                    }
                }
                .padding(8)
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(width: 248, height: min(CGFloat(store.sortedVaults.count + 2) * 52 + 18, 330))
            .crtPopoverSurface()
        }
    }

    private func vaultMenuRow(_ title: String, icon: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button {
            showingVaultMenu = false
            action()
        } label: {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .frame(width: 24)
                    .foregroundStyle(appearance.accentDeep)
                    .accessibilityHidden(true)
                Text(title)
                    .lineLimit(1)
                    .foregroundStyle(appearance.text)
                Spacer(minLength: 4)
                if selected {
                    Image(systemName: "checkmark")
                        .foregroundStyle(appearance.accentDeep)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 52)
            .background {
                if selected { CRTSelection() }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func selectVault(_ select: () throws -> Void) {
        do {
            try select()
            path = NavigationPath()
            query = ""
            selectedTag = nil
            selectedEntries.removeAll()
        } catch {
            vaultError = (error as? SifraError)?.message ?? error.localizedDescription
        }
    }

    private var searchField: some View {
        HStack(spacing: 8) {
            searchInput
            Button {
                sortEntriesByName.toggle()
            } label: {
                Image(systemName: sortEntriesByName ? "textformat.abc" : "clock")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(appearance.dim)
                    .frame(minWidth: 44, minHeight: 44)
                    .background(appearance.input, in: RoundedRectangle(cornerRadius: 11))
                    .overlay { RoundedRectangle(cornerRadius: 11).strokeBorder(appearance.border) }
            }
            .buttonStyle(.plain)
            .accessibilityLabel(sortEntriesByName ? "Sort by last modified" : "Sort by name")
            .accessibilityValue(sortEntriesByName ? "Alphabetical order" : "Last modified")
        }
        .padding(.horizontal, 18)
    }

    private var searchInput: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 15))
                .foregroundStyle(appearance.faint)
            TextField(searchAllFields ? "Search all fields" : "Search by name", text: $query)
                .sifraFont(.body)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($searchFocused)
                .submitLabel(.search)
                .onSubmit { searchFocused = false }
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(appearance.faint)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
            }
            Button {
                searchAllFields.toggle()
            } label: {
                Image(systemName: "list.bullet.rectangle")
                    .font(.system(size: 15))
                    .foregroundStyle(searchAllFields ? appearance.accent : appearance.faint)
                    .frame(width: 30, height: 28)
                    .background(searchAllFields ? appearance.accentSoft : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Search all fields")
            .accessibilityAddTraits(searchAllFields ? .isSelected : [])
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(appearance.input, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(appearance.border, lineWidth: 1)
        )
        .dismissSearchOnOutsideTap($searchFocused)
    }

    private var filterRow: some View {
        ScrollViewReader { reader in
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    filterChip(
                        title: "Favorites",
                        count: store.browsingRows.filter { $0.entry.favorite }.count,
                        active: filter == .favorites,
                        icon: "star.fill"
                    ) {
                        selectFilter(.favorites)
                    }
                    .id(Filter.favorites)
                    filterChip(title: "All items", count: store.browsingRows.count, active: filter == .all) {
                        selectFilter(.all)
                    }
                    .id(Filter.all)
                    filterChip(title: "One-time codes", count: codes.count, active: filter == .codes, icon: "timer") {
                        selectFilter(.codes)
                    }
                    .id(Filter.codes)
                    filterChip(title: "Password Audit", count: nil, active: filter == .audit, icon: "checkmark.shield") {
                        selectFilter(.audit)
                    }
                    .id(Filter.audit)
                }
                .padding(.horizontal, 18)
            }
            .onChange(of: filter) { _, selected in
                withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.25)) {
                    reader.scrollTo(selected, anchor: .center)
                }
            }
        }
        .padding(.top, 12)
        .padding(.bottom, 8)
    }

    private func selectFilter(_ filter: Filter) {
        if filter == .codes { searchFocused = false }
        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.25)) {
            selectedFilter = filter
        }
    }

    private var filterPages: some View {
        let vaultTags = tags
        return TabView(selection: $selectedFilter) {
            ForEach(Filter.allCases, id: \.self) { page in
                VStack(spacing: 0) {
                    if page == .all && !vaultTags.isEmpty { tagRow(vaultTags) }
                    Divider().overlay(appearance.borderSoft)
                    if page == .codes { codeList }
                    else if page == .audit { auditList }
                    else { entryList(page) }
                }
                .tag(page)
            }
        }
        .tabViewStyle(.page(indexDisplayMode: .never))
    }

    private func tagRow(_ tags: [(String, Int)]) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 7) {
                Button {
                    selectedTag = nil
                } label: {
                    Text("Every tag")
                        .sifraFont(.subheadline, emphasis: true)
                        .foregroundStyle(selectedTag == nil ? appearance.accent : appearance.dim)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            selectedTag == nil ? appearance.accentSoft : appearance.card,
                            in: Capsule()
                        )
                }
                .buttonStyle(.plain)

                ForEach(tags, id: \.0) { tag, count in
                    Button {
                        selectedTag = selectedTag == tag ? nil : tag
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "number").font(.system(size: 9, weight: .semibold))
                            Text(tag).sifraFont(.subheadline, emphasis: true)
                            Text("\(count)").sifraFont(11).opacity(0.65)
                        }
                        .foregroundStyle(selectedTag == tag ? appearance.accent : appearance.dim)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            selectedTag == tag ? appearance.accentSoft : appearance.card,
                            in: Capsule()
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 18)
        }
        .padding(.bottom, 10)
    }

    private func filterChip(title: String, count: Int?, active: Bool, icon: String? = nil, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let icon {
                    Image(systemName: icon).font(.system(size: 10))
                }
                Text(title).sifraFont(13, relativeTo: .subheadline, emphasis: true)
                if let count {
                    Text("\(count)")
                        .sifraFont(11, emphasis: true)
                        .opacity(0.7)
                }
            }
            .foregroundStyle(active ? appearance.accent : appearance.dim)
            .padding(.horizontal, 11)
            .padding(.vertical, 7)
            .background(active ? appearance.accentSoft : Color.clear, in: Capsule())
        }
        .buttonStyle(.plain)
    }

    private var codeList: some View {
        let terms = searchTerms
        let rows = ordered(codes.filter { matchesSearch($0.entry, terms: terms) }, modified: \.entry.updated_at) { $0.title }
        return vaultList {
            if rows.isEmpty {
                Text(terms.isEmpty ? "No one-time codes yet" : "No matches")
                    .sifraFont(.headline)
                    .foregroundStyle(appearance.dim)
                    .frame(maxWidth: .infinity)
                    .padding(.top, 70)
                    .listRowInsets(EdgeInsets())
            } else {
                ForEach(rows) { row in
                    VStack(spacing: 0) {
                        TotpCodeListRow(title: row.title, entry: row.entry, location: row.location, value: row.field.value)
                        Divider()
                            .overlay(appearance.borderSoft)
                            .padding(.leading, 74)
                    }
                    .listRowInsets(EdgeInsets())
                }
            }
        }
    }

    private var auditList: some View {
        let report = store.auditReport
        let profiles = store.auditProfiles
        let scopedIDs = Set(profiles.map(\.id))
        let disabled = profiles.filter { !store.checksCompromisedPasswords($0.id) }
        var messages: [String] = []
        if disabled.count == profiles.count {
            messages.append("Compromised password check not enabled")
        } else {
            messages += disabled.map { "Compromised password check not enabled for \($0.displayName) vault" }
            if !scopedIDs.isDisjoint(with: report.pending) { messages.append("Checking for compromised passwords…") }
            if store.auditError || !scopedIDs.isDisjoint(with: report.failed) {
                messages.append("Some passwords could not be checked. Sifra will retry.")
            }
        }
        return vaultList {
            Section {
                auditRows(findings: report.compromised, empty: "No compromised passwords found", messages: messages)
            } header: {
                AuditHeading(title: "Compromised passwords", icon: "exclamationmark.shield",
                             detail: "Passwords found in known data breaches. Sifra shares only a small part of each password’s hash and checks for a match on your device. You can enable this check in the vault’s security settings.")
            }
            Section {
                auditRows(findings: report.weak, empty: "No weak passwords found")
            } header: {
                AuditHeading(title: "Weak passwords", icon: "lock.open",
                             detail: "Passwords with a low strength score based on their length and the variety of characters they use.")
            }
            Section {
                reusedPasswordRows(report.reused_groups)
            } header: {
                AuditHeading(title: "Reused passwords", icon: "rectangle.on.rectangle",
                             detail: "Passwords saved in more than one field. Reusing a password across accounts is risky because one leak can put several accounts at risk.")
            }
        }
        .environment(\.defaultMinListHeaderHeight, 0)
        .listSectionSpacing(0)
        .contentMargins(.top, 0, for: .scrollContent)
        .animation(nil, value: report)
    }

    private func auditMessage(_ message: String) -> some View {
        Text(message)
            .sifraFont(.footnote)
            .foregroundStyle(appearance.dim)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8)
            .padding(.vertical, 8)
            .listRowInsets(EdgeInsets())
    }

    @ViewBuilder private func auditRows(
        findings: [SifraCore.AuditReport.Location], empty: String, messages: [String] = []
    ) -> some View {
        let locations = Set(findings.map { VaultEntryLocation(vaultID: $0.vault, entryID: $0.entry) })
        let rows = filtered(.audit).filter { locations.contains($0.id) }
        ForEach(messages, id: \.self) { message in
            auditMessage(message)
        }
        if rows.isEmpty && messages.isEmpty {
            auditMessage(searchTerms.isEmpty ? empty : "No matches")
        }
        ForEach(rows) { row in
            Button { openAuditEntry(row.id, findings: findings) } label: { EntryRow(entry: row.entry) }
                .buttonStyle(.plain)
                .listRowInsets(EdgeInsets())
        }
    }

    @ViewBuilder private func reusedPasswordRows(_ groups: [[SifraCore.AuditReport.Location]]) -> some View {
        let terms = searchTerms
        let selected = store.showsAllVaults ? nil : store.selectedVaultID
        let names = Dictionary(uniqueKeysWithValues: store.sortedVaults.map { ($0.id, $0.displayName) })
        let rows = ordered(store.allVaultRows, modified: \.entry.updated_at) { $0.entry.title }
        let visible = groups.compactMap { group -> (rows: [VaultEntryRow], findings: [SifraCore.AuditReport.Location])? in
            let locations = Set(group.map { VaultEntryLocation(vaultID: $0.vault, entryID: $0.entry) })
            let members = rows.filter { locations.contains($0.id) }
            guard selected == nil || members.contains(where: { $0.vaultID == selected }) else { return nil }
            return members.contains { matchesSearch($0.entry, terms: terms) } ? (members, group) : nil
        }
        if visible.isEmpty {
            auditMessage(terms.isEmpty ? "No reused passwords found" : "No matches")
        }
        ForEach(visible.indices, id: \.self) { index in
            VStack(spacing: 0) {
                ForEach(visible[index].rows) { row in
                    if row.id != visible[index].rows.first?.id {
                        Divider().overlay(appearance.borderSoft).padding(.leading, 74)
                    }
                    let vaultName = selected != nil && row.vaultID != selected ? row.vaultID.flatMap { names[$0] } : nil
                    Button { openAuditEntry(row.id, findings: visible[index].findings) } label: {
                        EntryRow(entry: row.entry, vaultName: vaultName)
                            .saturation(vaultName == nil ? 1 : 0.2)
                            .opacity(vaultName == nil ? 1 : 0.76)
                    }
                    .buttonStyle(.plain)
                }
            }
            .background(appearance.card.opacity(0.65), in: RoundedRectangle(cornerRadius: 12))
            .overlay { CRTBorder(corner: 12) }
            .padding(.horizontal, 12)
            .padding(.vertical, 4)
            .listRowInsets(EdgeInsets())
        }
    }

    private struct AuditHeading: View {
        @Environment(\.crtAppearance) private var appearance
        @State private var showingDetails = false
        let title: String
        let icon: String
        let detail: String

        var body: some View {
            HStack(spacing: 4) {
                Label(title, systemImage: icon)
                    .sifraFont(15, relativeTo: .subheadline, emphasis: true)
                    .foregroundStyle(appearance.text)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityAddTraits(.isHeader)
                Button {
                    showingDetails = true
                } label: {
                    Image(systemName: "info.circle")
                        .sifraFont(.body)
                        .foregroundStyle(appearance.accent)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("About \(title)")
                .popover(isPresented: $showingDetails) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(title).sifraFont(.headline)
                            .accessibilityAddTraits(.isHeader)
                        Text(detail).sifraFont(.subheadline)
                    }
                    .foregroundStyle(appearance.text)
                    .padding(14)
                    .frame(idealWidth: 255, maxWidth: 255, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .crtPopoverSurface()
                }
            }
            .frame(minHeight: 48)
            .padding(.horizontal, 12)
            .background(appearance.input, in: RoundedRectangle(cornerRadius: 8))
            .padding(.horizontal, 8)
            .background(appearance.background)
            .listRowInsets(EdgeInsets())
        }
    }

    private func entryList(_ filter: Filter) -> some View {
        let rows = filtered(filter)
        return vaultList {
            if rows.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 24))
                        .foregroundStyle(appearance.faint)
                    Text(store.browsingRows.isEmpty ? "No items yet" : "No item matches that search")
                        .sifraFont(16, emphasis: true)
                        .foregroundStyle(appearance.dim)
                    if store.browsingRows.isEmpty {
                        Text("Tap + to add your first login.")
                            .sifraFont(.subheadline)
                            .foregroundStyle(appearance.faint)
                    }
                }
                .padding(.top, 70)
                .frame(maxWidth: .infinity)
                .listRowInsets(EdgeInsets())
            } else {
                ForEach(rows) { row in
                    VStack(spacing: 0) {
                        selectableRow(row, page: filter)
                        Divider()
                            .overlay(appearance.borderSoft)
                            .padding(.leading, 74)
                    }
                    .listRowInsets(EdgeInsets())
                }
            }
        }
    }

    @ViewBuilder private func selectableRow(_ row: VaultEntryRow, page: Filter) -> some View {
        if !selectedEntries.isEmpty {
            let isSelected = selectedEntries.contains(row.id)
            Button {
                if isSelected { selectedEntries.remove(row.id) }
                else { selectedEntries.insert(row.id) }
            } label: {
                EntryRow(entry: row.entry, isSelected: isSelected)
                    .background { if isSelected { CRTSelection() } }
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isSelected ? .isSelected : [])
        } else {
            EntryRow(entry: row.entry)
                .gesture(LongPressGesture().exclusively(before: TapGesture()).onEnded { gesture in
                    switch gesture {
                    case .first: beginSelection(row.id, page: page)
                    case .second: path.append(row.id)
                    }
                })
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isButton)
                .accessibilityAction { path.append(row.id) }
                .accessibilityAction(named: Text("Select item")) { beginSelection(row.id, page: page) }
        }
    }

    private func beginSelection(_ id: VaultEntryLocation, page: Filter) {
        guard filter == page, page != .codes else { return }
        searchFocused = false
        selectedEntries.insert(id)
    }

    private func vaultList<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        List {
            Group {
                content()
                Color.clear.frame(height: 86)
                    .accessibilityHidden(true)
                    .listRowInsets(EdgeInsets())
            }
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .environment(\.defaultMinListRowHeight, 0)
        .scrollDismissesKeyboard(.interactively)
        .scrollBounceBehavior(.always, axes: .vertical)
        .refreshable { await refreshVaults() }
    }

    private func refreshVaults() async {
        guard !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        await store.syncBrowsedVaults()
    }

    private var addButton: some View {
        Button {
            let creatingCode = filter == .codes
            var entry = store.blankEntry(tag: filter == .all ? selectedTag : nil)
            if creatingCode {
                let kind = FieldKind.OneTimeCode
                entry.sections[0].fields = [.new(label: kind.name, kind: kind)]
            }
            newEntry = entry
        } label: {
            Image(systemName: "plus")
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(appearance.onAccent)
                .frame(width: 54, height: 54)
                .background(
                    LinearGradient(colors: [appearance.accent, appearance.accentDeep], startPoint: .top, endPoint: .bottom),
                    in: RoundedRectangle(cornerRadius: 17, style: .continuous)
                )
                .shadow(color: appearance.accent.opacity(0.3), radius: 14, y: 6)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("New entry")
        .disabled(store.cloudLink.iCloudReadOnly == true)
        .opacity(store.cloudLink.iCloudReadOnly == true ? 0.45 : 1)
        .padding(.trailing, 22)
        .padding(.bottom, 22)
    }
}

private struct VaultTrashView: View {
    @Environment(\.crtAppearance) private var appearance
    let store: VaultStore
    let showAll: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var rows: [Row] = []
    @State private var selected: Set<VaultEntryLocation> = []
    @State private var confirming: [Row]?
    @State private var confirmingEmpty = false
    @State private var unreadableByVault: [UUID: Int] = [:]
    @State private var error: String?
    @State private var loadError: String?
    @State private var updateTask: Task<Void, Never>?
    @State private var hintRow: VaultEntryLocation?
    @State private var hintOffset: CGFloat = 0

    private struct Row: Identifiable {
        let vaultID: UUID
        let vaultName: String
        let entry: SifraCore.TrashItem
        var id: VaultEntryLocation { VaultEntryLocation(vaultID: vaultID, entryID: entry.id) }
        var title: String { entry.title.isEmpty ? "Untitled" : entry.title }
    }

    private var unreadableCount: Int { unreadableByVault.values.reduce(0, +) }

    var body: some View {
        List {
            if let loadError { Text(loadError).foregroundStyle(SifraTheme.red) }
            if unreadableCount > 0 {
                Text("Some Trash items couldn’t be opened. You can remove them with Empty Trash.")
                    .foregroundStyle(SifraTheme.red)
            }
            if let error { Text(error).foregroundStyle(SifraTheme.red) }
            if rows.isEmpty && unreadableCount == 0 && loadError == nil && error == nil {
                Text("Trash is empty.").foregroundStyle(.secondary)
            }
            ForEach(rows) { row in
                selectableTrashRow(row)
                    .listRowInsets(EdgeInsets())
                    .listRowSeparator(.hidden)
                    .listRowBackground(Color.clear)
                    .disabled(updateTask != nil)
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(appearance.background)
        .navigationTitle(selected.isEmpty ? "Trash" : "\(selected.count) selected")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(!selected.isEmpty)
        .toolbar(.visible, for: .navigationBar)
        .toolbar {
            if !selected.isEmpty {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") { selected.removeAll() }
                        .disabled(updateTask != nil)
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                if selected.isEmpty {
                    Button("Empty Trash", role: .destructive) { confirmingEmpty = true }
                        .disabled((rows.isEmpty && unreadableCount == 0) || loadError != nil || updateTask != nil)
                } else {
                    Button(role: .destructive) {
                        confirming = rows.filter { selected.contains($0.id) }
                    } label: {
                        Label("Delete selected items permanently", systemImage: "trash")
                    }
                    .labelStyle(.iconOnly)
                    .disabled(updateTask != nil)
                }
            }
        }
        .alert("Delete permanently?", isPresented: Binding(
            get: { confirming != nil },
            set: { if !$0 { confirming = nil } }
        ), presenting: confirming) { items in
            Button("Delete permanently", role: .destructive) { update(items, restore: false) }
            Button("Cancel", role: .cancel) {}
        } message: { items in
            if items.count == 1, let row = items.first {
                Text("“\(row.title)” will be removed from Trash.")
            } else {
                Text("\(items.count) items will be removed from Trash.")
            }
        }
        .alert("Empty Trash?", isPresented: $confirmingEmpty) {
            Button("Empty Trash", role: .destructive) { emptyTrash() }
            Button("Cancel", role: .cancel) {}
        } message: {
            if unreadableCount > 0 {
                Text("All items in this Trash will be permanently deleted, including items Sifra couldn’t open.")
            } else {
                Text("All items in this Trash will be permanently deleted.")
            }
        }
        .task {
            load()
            await previewSwipe()
        }
        .onDisappear { updateTask?.cancel() }
    }

    @ViewBuilder private func selectableTrashRow(_ row: Row) -> some View {
        if selected.isEmpty {
            trashRow(row)
                .onLongPressGesture { selected.insert(row.id) }
                .accessibilityAction(named: Text("Select item")) { selected.insert(row.id) }
                .swipeActions(edge: .leading, allowsFullSwipe: false) {
                    Button { update([row], restore: true) } label: {
                        Label("Restore", systemImage: "arrow.uturn.backward")
                    }
                    .tint(appearance.restore)
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button { confirming = [row] } label: {
                        Label("Delete permanently", systemImage: "trash")
                    }
                    .tint(SifraTheme.red)
                }
                .accessibilityAction(named: Text("Restore")) { update([row], restore: true) }
                .accessibilityAction(named: Text("Delete permanently")) { confirming = [row] }
        } else {
            let isSelected = selected.contains(row.id)
            Button {
                if isSelected { selected.remove(row.id) }
                else { selected.insert(row.id) }
            } label: {
                trashRow(row, isSelected: isSelected)
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isSelected ? .isSelected : [])
        }
    }

    private func trashRow(_ row: Row, isSelected: Bool? = nil) -> some View {
        ZStack {
            if hintRow == row.id {
                HStack(spacing: 0) {
                    Image(systemName: "arrow.uturn.backward")
                        .frame(width: 48)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
                        .background(appearance.restore)
                    Image(systemName: "trash")
                        .frame(width: 48)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .trailing)
                        .background(SifraTheme.red)
                }
                .foregroundStyle(appearance.onAccent)
                .accessibilityHidden(true)
            }
            HStack(spacing: 12) {
                if let isSelected {
                    Image(systemName: isSelected ? "checkmark.square.fill" : "square")
                        .font(.system(size: 20))
                        .foregroundStyle(isSelected ? appearance.accent : appearance.dim)
                        .frame(width: 22)
                        .accessibilityHidden(true)
                }
                Monogram(title: row.title, seed: row.entry.id, size: 42)
                    .saturation(0)
                    .opacity(0.65)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.title).sifraFont(.headline)
                    if showAll { Text(row.vaultName).sifraFont(.subheadline) }
                }
                .lineLimit(1)
                .foregroundStyle(appearance.dim)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 11)
            .background {
                appearance.background
                if isSelected == true { CRTSelection() }
            }
            .overlay(alignment: .bottom) {
                Divider().overlay(appearance.borderSoft).padding(.leading, 72)
            }
            .offset(x: hintRow == row.id ? hintOffset : 0)
        }
        .clipped()
        .accessibilityElement(children: .combine)
    }

    private func previewSwipe() async {
        guard !reduceMotion, let first = rows.first else { return }
        hintRow = first.id
        defer { hintRow = nil; hintOffset = 0 }
        do {
            try await Task.sleep(for: .milliseconds(300))
            let offsets: [CGFloat] = [48, 0, -48, 0]
            for offset in offsets {
                guard rows.first?.id == first.id, confirming == nil, !confirmingEmpty, selected.isEmpty else { return }
                withAnimation(.easeInOut(duration: 0.2)) { hintOffset = offset }
                try await Task.sleep(for: .milliseconds(270))
            }
        } catch { }
    }

    private func load() {
        loadError = nil
        unreadableByVault = [:]
        let profiles = store.sortedVaults.filter { showAll || $0.id == store.selectedVaultID }
        rows = profiles.flatMap { profile in
            do {
                let contents = try store.context(for: profile.id).trashItems()
                if contents.unreadable > 0 {
                    unreadableByVault[profile.id] = contents.unreadable
                }
                return contents.items.map {
                    Row(vaultID: profile.id, vaultName: profile.displayName, entry: $0)
                }
            } catch {
                loadError = "\(profile.displayName): \(error.localizedDescription)"
                return []
            }
        }
    }

    private func emptyTrash() {
        guard updateTask == nil, loadError == nil else { return }
        let readable = Dictionary(grouping: rows, by: \.vaultID).mapValues(\.count)
        let unreadable = unreadableByVault
        error = nil
        updateTask = Task {
            defer {
                load()
                updateTask = nil
            }
            for id in Set(readable.keys).union(unreadable.keys) {
                guard !Task.isCancelled else { return }
                do {
                    try store.context(for: id).emptyTrash(readable: readable[id, default: 0],
                                                          unreadable: unreadable[id, default: 0])
                } catch {
                    if self.error == nil { self.error = error.localizedDescription }
                }
            }
        }
    }

    private func update(_ items: [Row], restore: Bool) {
        guard updateTask == nil, !items.isEmpty else { return }
        error = nil
        updateTask = Task {
            defer { updateTask = nil }
            var completed: Set<VaultEntryLocation> = []
            defer {
                rows.removeAll { completed.contains($0.id) }
                selected.subtract(completed)
            }
            for row in items {
                do {
                    try Task.checkCancellation()
                    let context = try store.context(for: row.vaultID)
                    error = try await context.updateTrash(id: row.entry.id, restore: restore) ?? error
                    completed.insert(row.id)
                } catch is CancellationError {
                    return
                } catch {
                    if self.error == nil { self.error = "\(row.title): \(error.localizedDescription)" }
                }
            }
            if items.count > 1, let error {
                self.error = "Deleted \(completed.count) of \(items.count) items. \(error)"
            }
        }
    }
}

struct EntryRow: View {
    let entry: Entry
    var isSelected: Bool? = nil
    var vaultName: String? = nil

    var body: some View {
        EntryRowContent(entry: entry, isSelected: isSelected, vaultName: vaultName) {
            WebsiteEntryIcon(entry: entry, size: 42)
        }
    }
}

struct WebsiteEntryIcon: View {
    @EnvironmentObject private var store: VaultStore
    let entry: Entry
    let size: CGFloat

    var body: some View {
        CachedWebsiteEntryIcon(store: store.websiteIconStore, entry: entry, size: size)
    }
}

private struct CachedWebsiteEntryIcon: View {
    @ObservedObject var store: VaultStore
    let entry: Entry
    let size: CGFloat

    var body: some View {
        if let icon = store.websiteIcon(for: entry) {
            Image(uiImage: icon)
                .resizable()
                .scaledToFit()
                .frame(width: size * 0.72, height: size * 0.72)
                .frame(width: size, height: size)
                .background(.white, in: RoundedRectangle(cornerRadius: size * 0.22))
                .accessibilityHidden(true)
        } else {
            Monogram(title: entry.title, seed: entry.id, size: size)
        }
    }
}
