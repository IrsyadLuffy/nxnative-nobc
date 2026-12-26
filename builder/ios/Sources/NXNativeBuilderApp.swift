import SwiftUI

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

@MainActor
final class NXBuilderKeyStore: ObservableObject {
    @Published private(set) var keyNames: [String] = []
    @Published private(set) var status = "No key file imported"
    @Published var errorMessage: String?
    private var parsedKeys: [NXKeyFileParser.ParsedKey] = []

    var hasHeaderKey: Bool {
        parsedKeys.contains { $0.name.lowercased() == "header_key" && $0.bytes.count == 32 }
    }

    var keyCount: Int { parsedKeys.count }

    func importKeys(from url: URL) {
        errorMessage = nil
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize,
                  size > 0, size <= 2 * 1024 * 1024 else {
                throw NXKeyFileParser.ParseError.unreasonableFile
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            let parsed = try NXKeyFileParser.parse(data)
            parsedKeys = parsed
            keyNames = parsed.map { $0.name }.sorted()
            status = "Loaded \(parsed.count) key entries in memory"
        } catch {
            parsedKeys = []
            keyNames = []
            status = "No key file imported"
            errorMessage = error.localizedDescription
        }
    }

    func clear() {
        parsedKeys.removeAll(keepingCapacity: false)
        keyNames = []
        status = "No key file imported"
        errorMessage = nil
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
            .fileImporter(isPresented: $showingImporter, allowedContentTypes: [.plainText, .text, .data], allowsMultipleSelection: false) { result in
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
                }
                Section("Not connected yet") {
                    Label("NCA filesystem extraction", systemImage: "circle")
                    Label("Update / BKTR merging", systemImage: "circle")
                    Label("Module rewriting", systemImage: "circle")
                    Label("Shader translation", systemImage: "circle")
                    Label("Runtime assembly and IPA export", systemImage: "circle")
                }
                Section {
                    Text("This is an early Builder shell. Import and structural inspection are available; a successful inspection does not mean the game can be rebuilt yet.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Pipeline")
        }
    }
}
