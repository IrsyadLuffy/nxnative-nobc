import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct NXBuilderKeysView: View {
    @ObservedObject var keyStore: NXBuilderKeyStore
    @State private var showingImporter = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Label(keyStore.status, systemImage: keyStore.keyCount > 0 ? "checkmark.circle.fill" : "key")
                            .font(.headline)
                        Text("\(keyStore.keyCount) key names loaded. Key values are never displayed.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Label(
                            keyStore.hasHeaderKey ? "header_key is available" : "header_key is missing",
                            systemImage: keyStore.hasHeaderKey ? "checkmark.circle.fill" : "exclamationmark.circle"
                        )
                        .font(.subheadline)
                        .foregroundStyle(keyStore.hasHeaderKey ? .green : .secondary)
                    }
                    .padding(.vertical, 6)
                    Button {
                        showingImporter = true
                    } label: {
                        Label("Import Keys", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.vertical, 4)
                    if keyStore.keyCount > 0 {
                        Button("Clear keys from memory", role: .destructive) {
                            keyStore.clear()
                        }
                    }
                } header: {
                    Text("Local key file")
                } footer: {
                    Text("Choose your legally obtained prod.keys file from Files. The file is parsed locally; key contents are not shown, saved, or uploaded. Keys remain in memory for this app session.")
                }

                if !keyStore.keyNames.isEmpty {
                    Section("Recognized key names") {
                        ForEach(keyStore.keyNames, id: \.self) { name in
                            Label(name, systemImage: "key.fill")
                                .font(.system(.body, design: .monospaced))
                        }
                    }
                }
            }
            .navigationTitle("Keys")
            .fileImporter(
                isPresented: $showingImporter,
                allowedContentTypes: [.data, .plainText],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { keyStore.importKeys(from: url) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError {
                        keyStore.errorMessage = error.localizedDescription
                    }
                }
            }
            .alert("Key import", isPresented: Binding(
                get: { keyStore.errorMessage != nil },
                set: { if !$0 { keyStore.errorMessage = nil } }
            )) {
                Button("OK", role: .cancel) { keyStore.errorMessage = nil }
            } message: {
                Text(keyStore.errorMessage ?? "")
            }
        }
        .preferredColorScheme(.dark)
    }
}

@MainActor
struct NXBuilderRootView: View {
    @StateObject private var keyStore = NXBuilderKeyStore()

    var body: some View {
        TabView {
            NXGameLibraryView(keyStore: keyStore)
                .tabItem { Label("Library", systemImage: "gamecontroller") }
            NXBuilderKeysView(keyStore: keyStore)
                .tabItem { Label("Keys", systemImage: "key.fill") }
        }
        .preferredColorScheme(.dark)
    }
}
