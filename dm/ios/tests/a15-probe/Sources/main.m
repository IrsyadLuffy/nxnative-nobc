#import <UIKit/UIKit.h>
#import <Metal/Metal.h>

static NSString *runProbe(void) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    void (^record)(NSString *) = ^(NSString *s) { [lines addObject:s]; NSLog(@"%@", s); };
    record(@"NXNative A15 Metal diagnostic");
    record([NSString stringWithFormat:@"Device: %@", UIDevice.currentDevice.model]);
    record([NSString stringWithFormat:@"iOS: %@", UIDevice.currentDevice.systemVersion]);

    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if (!dev) {
        record(@"FAIL: MTLCreateSystemDefaultDevice returned nil");
    } else {
        record([NSString stringWithFormat:@"GPU: %@", dev.name ?: @"(unknown)"]);
        record([NSString stringWithFormat:@"Unified memory: %@", dev.hasUnifiedMemory ? @"yes" : @"no"]);
        BOOL metal4 = [dev supportsFamily:MTLGPUFamilyMetal4];
        record([NSString stringWithFormat:@"Metal 4 family: %@", metal4 ? @"SUPPORTED" : @"NOT SUPPORTED"]);

        NSError *error = nil;
        id<MTLResidencySet> residency = nil;
        if (metal4) {
            MTLResidencySetDescriptor *rd = [MTLResidencySetDescriptor new];
            rd.initialCapacity = 8;
            residency = [dev newResidencySetWithDescriptor:rd error:&error];
            record([NSString stringWithFormat:@"Residency set: %@", residency ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);

            error = nil;
            MTL4CommandQueueDescriptor *qd = [MTL4CommandQueueDescriptor new];
            id<MTL4CommandQueue> queue = [dev newMTL4CommandQueueWithDescriptor:qd error:&error];
            record([NSString stringWithFormat:@"MTL4 command queue: %@", queue ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);

            error = nil;
            MTL4CommandAllocatorDescriptor *ad = [MTL4CommandAllocatorDescriptor new];
            id<MTL4CommandAllocator> allocator = [dev newCommandAllocatorWithDescriptor:ad error:&error];
            record([NSString stringWithFormat:@"MTL4 command allocator: %@", allocator ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);
        } else {
            record(@"SKIP: Metal 4 objects require Metal 4 family");
        }

        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatASTC_4x4_LDR width:4 height:4 mipmapped:NO];
        td.storageMode = MTLStorageModeShared;
        td.usage = MTLTextureUsageShaderRead;
        id<MTLTexture> astc = [dev newTextureWithDescriptor:td];
        record([NSString stringWithFormat:@"ASTC 4x4 LDR texture allocation: %@", astc ? @"PASS" : @"FAIL"]);
    }

    BOOL all = dev && dev.hasUnifiedMemory && [dev supportsFamily:MTLGPUFamilyMetal4];
    record([NSString stringWithFormat:@"Overall Metal 4 hardware/resource check: %@", all ? @"PASS" : @"FAIL"]);
    NSString *report = [[lines componentsJoinedByString:@"\n"] stringByAppendingString:@"\n"];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    [report writeToFile:[docs stringByAppendingPathComponent:@"metal-report.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return report;
}

@interface ProbeAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation ProbeAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)application; (void)options;
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.systemBackgroundColor;
    UITextView *view = [[UITextView alloc] initWithFrame:CGRectZero];
    view.translatesAutoresizingMaskIntoConstraints = NO;
    view.editable = NO;
    view.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightRegular];
    view.text = runProbe();
    [vc.view addSubview:view];
    [NSLayoutConstraint activateConstraints:@[
        [view.leadingAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.leadingAnchor constant:12],
        [view.trailingAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.trailingAnchor constant:-12],
        [view.topAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.topAnchor constant:12],
        [view.bottomAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.bottomAnchor constant:-12]
    ]];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(ProbeAppDelegate.class)); }
}
