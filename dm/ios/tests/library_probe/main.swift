import SwiftUI
import UIKit

@MainActor
struct LibraryProbeApp: App {
    var body: some Scene {
        WindowGroup { NXGameLibraryView(keyStore: NXBuilderKeyStore()) }
    }
}

LibraryProbeApp.main()
