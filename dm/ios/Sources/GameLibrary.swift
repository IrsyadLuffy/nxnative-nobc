import Foundation
import SwiftUI
import UniformTypeIdentifiers

/// Metadata for an imported title. Game bytes stay in the app's private Application Support container.
struct NXGameRecord: Codable, Identifiable, Equatable {
    var id: String                 // normalized 16-digit title ID
    var title: String
    var sourceFilename: String
    var sourceBytes: Int64
    var importedAt: Date
    var buildState: BuildState

    enum BuildState: String, Codable {
        case imported
        case surveyed
        case building
        case ready
        case failed
    }
}

@MainActor
final class NXGameLibrary: ObservableObject {
    @Published private(set) var games: [NXGameRecord] = []
    @Published private(set) var errorMessage: String?

    private let fm = FileManager.default
    private let root: URL
    private var manifestURL: URL { root.appendingPathComponent("library.json") }

    init(root: URL? = nil) {
        let base = root ?? (fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("NXNative", isDirectory: true))
        self.root = base
        do {
            try fm.createDirectory(at: base, withIntermediateDirectories: true)
            try load()
        } catch {
            errorMessage = "Library could not be opened: \(error.localizedDescription)"
        }
    }

    func importPackage(from url: URL) {
        errorMessage = nil
        let ext = url.pathExtension.lowercased()
        guard ext == "xci" || ext == "nsp" else {
            errorMessage = "Choose an XCI or NSP package."
            return
        }
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }

        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true, let bytes = values.fileSize, bytes > 0 else {
                throw ImportError.invalidFile
            }
            let imports = root.appendingPathComponent("Imports", isDirectory: true)
            try fm.createDirectory(at: imports, withIntermediateDirectories: true)
            let destination = imports.appendingPathComponent(UUID().uuidString + "." + ext)
            try fm.copyItem(at: url, to: destination)

            // The title ID is intentionally unknown until the package survey stage.
            let record = NXGameRecord(
                id: UUID().uuidString,
                title: url.deletingPathExtension().lastPathComponent,
                sourceFilename: destination.lastPathComponent,
                sourceBytes: Int64(bytes),
                importedAt: Date(),
                buildState: .imported
            )
            games.insert(record, at: 0)
            try save()
        } catch {
            errorMessage = "Import failed: \(error.localizedDescription)"
        }
    }

    func reportImportError(_ message: String) { errorMessage = message }
    func clearError() { errorMessage = nil }

    func remove(_ game: NXGameRecord) {
        do {
            let file = root.appendingPathComponent("Imports", isDirectory: true)
                .appendingPathComponent(game.sourceFilename)
            if fm.fileExists(atPath: file.path) { try fm.removeItem(at: file) }
            games.removeAll { $0.id == game.id }
            try save()
        } catch {
            errorMessage = "Could not remove package: \(error.localizedDescription)"
        }
    }

    private func load() throws {
        guard fm.fileExists(atPath: manifestURL.path) else { games = []; return }
        games = try JSONDecoder().decode([NXGameRecord].self, from: Data(contentsOf: manifestURL))
    }

    private func save() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(games).write(to: manifestURL, options: .atomic)
    }

    private enum ImportError: LocalizedError {
        case invalidFile
        var errorDescription: String? { "The selected package is empty or is not a regular file." }
    }
}

/// First UI slice of the universal builder. The existing game launcher remains untouched;
/// this screen is integrated as the app's top-level library in a later runtime milestone.
struct NXGameLibraryView: View {
    @StateObject private var library = NXGameLibrary()
    @State private var showingImporter = false

    var body: some View {
        NavigationStack {
            Group {
                if library.games.isEmpty {
                    ContentUnavailableView {
                        Label("Your Game Library", systemImage: "gamecontroller")
                    } description: {
                        Text("Import an XCI or NSP package to begin building your library.")
                    } actions: {
                        Button {
                            showingImporter = true
                        } label: {
                            Label("Import Game", systemImage: "plus")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    List {
                        ForEach(library.games) { game in
                            VStack(alignment: .leading, spacing: 5) {
                                Text(game.title).font(.headline)
                                Text("\(game.sourceFilename) · \(ByteCountFormatter.string(fromByteCount: game.sourceBytes, countStyle: .file))")
                                    .font(.caption).foregroundStyle(.secondary)
                                Label(game.buildState.rawValue.capitalized, systemImage: "tray")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 4)
                            .swipeActions {
                                Button("Remove", role: .destructive) { library.remove(game) }
                            }
                        }
                    }
                }
            }
            .navigationTitle("NXNative Library")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showingImporter = true } label: {
                        Label("Import", systemImage: "plus")
                    }
                }
            }
            .fileImporter(isPresented: $showingImporter, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { library.importPackage(from: url) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError {
                        library.reportImportError(error.localizedDescription)
                    }
                }
            }
            .alert("NXNative Library", isPresented: Binding(
                get: { library.errorMessage != nil },
                set: { if !$0 { library.clearError() } }
            )) {
                Button("OK", role: .cancel) { library.clearError() }
            } message: {
                Text(library.errorMessage ?? "")
            }
        }
        .preferredColorScheme(.dark)
    }
}


/// Objective-C bridge used by the existing UIKit root controller when no game is bundled.
@objc(NXGameLibraryControllerFactory)
final class NXGameLibraryControllerFactory: NSObject {
    @objc static func make() -> UIViewController {
        UIHostingController(rootView: NXGameLibraryView())
    }
}
