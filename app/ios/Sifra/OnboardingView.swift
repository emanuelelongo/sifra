import SwiftUI

struct OnboardingView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var password = ""
    @State private var words = ""
    @State private var savedWords = false
    @State private var requireMasterPassword = false
    private var needsPassword: Bool {
        store.canDefineMasterPasswordOnCreate ? requireMasterPassword : !store.usesKeychainOnly
    }
    @State private var confirm = ""
    @State private var error: String?
    @State private var working = false
    @FocusState private var focus: Field?
    @Binding var received: ReceivedCredentials?

    init(received: Binding<ReceivedCredentials?> = .constant(nil)) {
        _received = received
    }

    private enum Field { case password, confirm }

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Spacer(minLength: 26)
                SifraLogo(size: 62)
                VStack(spacing: 6) {
                    Text("Sifra")
                        .sifraFont(34, relativeTo: .largeTitle, emphasis: true)
                        .foregroundStyle(appearance.text)
                    Text("Your private password vault.")
                        .sifraFont(15)
                        .foregroundStyle(appearance.dim)
                }

                VStack(alignment: .leading, spacing: 14) {
                    Text("Create your vault")
                        .sifraFont(19, emphasis: true)
                        .foregroundStyle(appearance.text)
                    if let received {
                        Text("Import \(received.entries.count) \(received.entries.count == 1 ? "item" : "items") into your first vault.")
                        if received.skipped > 0 { Text(received.skipMessage).foregroundStyle(appearance.dim) }
                        Button("Cancel import") { self.received = nil }.disabled(working)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        FieldLabel(text: "Vault name")
                        SifraTextField(placeholder: "Name your vault", text: $name)
                    }

                    Toggle("Require master password", isOn: Binding(
                        get: { needsPassword },
                        set: { requireMasterPassword = $0 }
                    ))
                    .disabled(working || !store.canDefineMasterPasswordOnCreate)
                    .onChange(of: requireMasterPassword) {
                        focus = nil
                        password = ""
                        confirm = ""
                        error = nil
                    }

                    Group {
                        VStack(alignment: .leading, spacing: 6) {
                            FieldLabel(text: "Master password")
                            SifraTextField(placeholder: "At least 8 characters", text: $password, secure: true,
                                          contentType: .oneTimeCode)
                                .focused($focus, equals: .password)
                                .submitLabel(store.canDefineMasterPasswordOnCreate ? .next : .done)
                                .onSubmit {
                                    if store.canDefineMasterPasswordOnCreate { focus = .confirm }
                                    else { create() }
                                }
                        }
                        if store.canDefineMasterPasswordOnCreate || !needsPassword {
                            VStack(alignment: .leading, spacing: 6) {
                                FieldLabel(text: "Type it again")
                                SifraTextField(placeholder: "Same password", text: $confirm, secure: true,
                                              contentType: .oneTimeCode)
                                    .focused($focus, equals: .confirm)
                                    .submitLabel(.done)
                                    .onSubmit(create)
                            }
                        }
                    }
                    .disabled(!needsPassword || working)
                    .opacity(needsPassword ? 1 : 0.45)

                    if let error {
                        Label(error, systemImage: "exclamationmark.circle.fill")
                            .sifraFont(13)
                            .foregroundStyle(SifraTheme.red)
                    }

                    if !words.isEmpty { NewVaultRecoveryWords(store: store, words: words, name: name, saved: $savedWords) }
                    PrimaryButton(title: working ? "Creating" : words.isEmpty ? "Continue" : received == nil ? "Create vault" : "Import vault", icon: "lock.fill") {
                        create()
                    }
                    .disabled(working || (!words.isEmpty && !savedWords))
                    .opacity(working ? 0.65 : 1)
                }
                .padding(20)
                .background(appearance.card, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .strokeBorder(appearance.borderSoft, lineWidth: 1)
                )

                Spacer(minLength: 30)
            }
            .padding(.horizontal, 22)
        }
        .scrollDismissesKeyboard(.interactively)
        .onChange(of: password) { error = nil }
        .onChange(of: confirm) { error = nil }
        .onAppear {
            store.resetLocalProtectionIfEmpty()
            name = received == nil ? store.suggestedVaultName() : "Imported credentials"
        }
    }

    private func create() {
        guard !working else { return }
        guard !needsPassword || password.count >= 8 else {
            error = "Use at least 8 characters for your master password."
            return
        }
        guard !needsPassword || !store.canDefineMasterPasswordOnCreate || password == confirm else {
            error = "The two passwords do not match."
            return
        }
        if words.isEmpty {
            do { words = try SifraCore.generateRecoveryWords(); focus = nil }
            catch { self.error = error.localizedDescription }
            return
        }
        guard savedWords else { return }
        working = true
        Task {
            let created = await store.create(name: name, password: password, words: words, useKeychain: !needsPassword,
                                             received: received)
            working = false
            if created {
                received = nil
                dismiss()
            } else {
                error = store.errorMessage
            }
        }
    }
}
