#import <UIKit/UIKit.h>
#import "NXNativeLibraryProbe-Swift.h"

// Compile-time bridge check matching the production Objective-C UIKit root-controller call.
UIViewController *NXNativeLibraryProbeMakeLibraryController(void) {
    return [NXGameLibraryControllerFactory make];
}


// Compile/link probe only: verify the public iOS SDK exposes CommonCrypto AES-XTS.
// This does not decrypt data or establish Nintendo's sector-tweak compatibility.
#import <CommonCrypto/CommonCryptor.h>

CCCryptorStatus NXNativeLibraryProbeCommonCryptoXTSAvailability(void) {
    uint8_t dataKey[16] = {0};
    uint8_t tweakKey[16] = {0};
    uint8_t sectorTweak[16] = {0};
    CCCryptorRef cryptor = NULL;
    CCCryptorStatus status = CCCryptorCreateWithMode(
        kCCDecrypt,
        kCCModeXTS,
        kCCAlgorithmAES,
        ccNoPadding,
        sectorTweak,
        dataKey,
        sizeof(dataKey),
        tweakKey,
        sizeof(tweakKey),
        0,
        0,
        &cryptor
    );
    if (cryptor != NULL) {
        CCCryptorRelease(cryptor);
    }
    return status;
}
