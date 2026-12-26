#import <UIKit/UIKit.h>
#import "NXNativeLibraryProbe-Swift.h"
#include "../../Sources/NXAESXTS.h"

// Compile-only probe shim. The production app links the real OpenSSL-backed
// implementation; this target validates Swift/UI integration without
// duplicating the OpenSSL toolchain setup.
int nx_nca_decrypt_header(uint8_t header[0xC00],
                          const uint8_t header_key[32],
                          unsigned int format_version) {
    (void)header;
    (void)header_key;
    (void)format_version;
    return 0;
}

// Compile-time bridge check matching the production Objective-C UIKit root-controller call.
UIViewController *NXNativeLibraryProbeMakeLibraryController(void) {
    return [NXGameLibraryControllerFactory make];
}
