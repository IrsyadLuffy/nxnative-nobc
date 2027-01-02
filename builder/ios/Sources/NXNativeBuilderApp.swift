import SwiftUI
import UniformTypeIdentifiers

@main
struct NXNativeBuilderApp: App {
    var body: some Scene {
        WindowGroup {
            NXBuilderRootView()
        }
    }
}

struct NXBuilderRootView: View {
    @StateObject private var keyStore = NXBuilderKeyStore()

    var body: some View {
        TabView {
            NXGameLibraryView(keyStore: keyStore)
                .tabItem { Label("Library", systemImage: "square.grid.2x2") }
            NXBuilderKeysView(store: keyStore)
                .tabItem { Label("Keys", systemImage: "key.horizontal") }
            NXBuilderStatusView()
                .tabItem { Label("Pipeline", systemImage: "hammer") }
        }
        .preferredColorScheme(.dark)
    }
}

struct NXBuilderKeysView: View {
    @ObservedObject var store: NXBuilderKeyStore
    @State private var showingImporter = false

    var body: some View {
        NavigationStack {
            List {
                Section("Local key file") {
                    Text(store.status).font(.subheadline)
                    Button { showingImporter = true } label: {
                        Label("Import prod.keys", systemImage: "key")
                    }
                    Button("Clear keys", role: .destructive) { store.clear() }
                        .disabled(store.keyNames.isEmpty)
                }
                if !store.keyNames.isEmpty {
                    Section("Recognized entries") {
                        ForEach(store.keyNames, id: \.self) { name in
                            Label(name, systemImage: "checkmark.circle")
                                .font(.system(.body, design: .monospaced))
                        }
                    }
                }
                Section {
                    Text("Key values remain in memory only. The app does not write them to the library, logs, or workspace.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Keys")
            .fileImporter(isPresented: $showingImporter, allowedContentTypes: [UTType(filenameExtension: "keys", conformingTo: .data) ?? .data, .plainText, .text], allowsMultipleSelection: false) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { store.importKeys(from: url) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError {
                        store.errorMessage = error.localizedDescription
                    }
                }
            }
            .alert("Key import", isPresented: Binding(
                get: { store.errorMessage != nil },
                set: { if !$0 { store.errorMessage = nil } }
            )) {
                Button("OK", role: .cancel) { store.errorMessage = nil }
            } message: {
                Text(store.errorMessage ?? "")
            }
        }
    }
}

struct NXBuilderStatusView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("Available now") {
                    Label("NSP / PFS0 structural inspection", systemImage: "checkmark.circle.fill")
                    Label("XCI / HFS0 structural inspection", systemImage: "checkmark.circle.fill")
                    Label("Extracted-folder marker inspection", systemImage: "checkmark.circle.fill")
                    Label("prod.keys in-memory parsing", systemImage: "checkmark.circle.fill")
                    Label("NCA header and key groundwork", systemImage: "checkmark.circle.fill")
                    Label("NSO inventory, dependency planning and relocation validation", systemImage: "checkmark.circle.fill")
                }
                Section("Extraction available for NSP / XCI") {
                    Label("Authenticated PFS0 and RomFS inspection", systemImage: "checkmark.circle.fill")
                    Label("Background RomFS extraction with progress and cancellation", systemImage: "checkmark.circle.fill")
                    Label("Verified extracted-file export to Files", systemImage: "checkmark.circle.fill")
                }
                Section("Remaining build stages") {
                    Label("Authenticated extraction directly from extracted folders", systemImage: "circle")
                    Label("Update / BKTR merging", systemImage: "circle")
                    Label("Persistent rewritten NSO module output", systemImage: "circle")
                    Label("Shader translation", systemImage: "circle")
                    Label("Runtime assembly and IPA export", systemImage: "circle")
                }
                Section {
                    Text("Authenticated PFS0 and RomFS inspection and Files-based RomFS extraction are connected in Library for NSP/XCI packages. Extraction runs in a background task, streams verified data in bounded chunks, reports file and byte progress, and removes partial output on cancellation or failure. Extracted-folder inputs are structurally inspected, but authenticated extraction directly from folders is not connected yet. For extracted folders, NSO inventory and intermediate assembly are followed by dependency-ordered relocation validation in temporary guest memory; mappings are unloaded after validation. This does not emit persistent rewritten modules or establish full game compatibility. A successful extraction or relocation validation does not mean the game is ready to launch.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Pipeline")
        }
    }
}
