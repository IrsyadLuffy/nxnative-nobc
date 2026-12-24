#import <UIKit/UIKit.h>
#import "NXNativeLibraryProbe-Swift.h"

// Compile-time bridge check matching the production Objective-C UIKit root-controller call.
UIViewController *NXNativeLibraryProbeMakeLibraryController(void) {
    return [NXGameLibraryControllerFactory make];
}
