#import <UIKit/UIKit.h>
#import <Metal/Metal.h>
#import <math.h>
#import "../../../../gfx/tex/nvn_bc2astc.h"

static NSString *runASTCDecodeTest(id<MTLDevice> dev) {
    if (!dev) return @"ASTC GPU decode: SKIP (no Metal device)";

    const int kinds[3] = {1, 2, 3};
    const uint32_t formats[3] = {0x41, 0x43, 0x44};
    const char *names[3] = {"BC1", "BC2", "BC3"};
    NSString *msl = @"#include <metal_stdlib>\nusing namespace metal;\nkernel void readASTC(texture2d<float, access::read> tex [[texture(0)]], device float4 *out [[buffer(0)]], uint2 gid [[thread_position_in_grid]]) { if (gid.x < 4 && gid.y < 4) out[gid.y * 4 + gid.x] = tex.read(gid); }\n";
    NSError *error = nil;
    id<MTLLibrary> library = [dev newLibraryWithSource:msl options:nil error:&error];
    if (!library) return [NSString stringWithFormat:@"ASTC GPU decode: FAIL (shader compile: %@)", error.localizedDescription ?: @"unknown"];
    id<MTLFunction> function = [library newFunctionWithName:@"readASTC"];
    id<MTLComputePipelineState> pipeline = [dev newComputePipelineStateWithFunction:function error:&error];
    if (!pipeline) return [NSString stringWithFormat:@"ASTC GPU decode: FAIL (pipeline: %@)", error.localizedDescription ?: @"unknown"];
    id<MTLCommandQueue> queue = [dev newCommandQueue];
    if (!queue) return @"ASTC GPU decode: FAIL (command queue)";
    id<MTLBuffer> output = [dev newBufferWithLength:16 * 4 * sizeof(float) options:MTLResourceStorageModeShared];
    if (!output) return @"ASTC GPU decode: FAIL (readback buffer)";

    NSMutableArray<NSString *> *results = [NSMutableArray array];
    BOOL allPassed = YES;
    for (NSUInteger test = 0; test < 3; test++) {
        uint8_t bc[16] = {0};
        // Construct valid deterministic blocks. BC1 is solid red; BC2 uses
        // explicit opaque alpha; BC3 uses equal opaque alpha endpoints.
        const NSUInteger colorOffset = kinds[test] == 1 ? 0 : 8;
        bc[colorOffset + 0] = 0x00; bc[colorOffset + 1] = 0xF8;
        bc[colorOffset + 2] = 0x00; bc[colorOffset + 3] = 0xF8;
        if (kinds[test] == 2) {
            for (NSUInteger i = 0; i < 8; i++) bc[i] = 0xFF;
        } else if (kinds[test] == 3) {
            bc[0] = 0xFF; bc[1] = 0xFF;
            for (NSUInteger i = 2; i < 8; i++) bc[i] = 0;
        }
        uint8_t astc[16] = {0};
        uint32_t pixelFormat = 0; int mappedKind = 0;
        if (!nvn_bc_astc_fmt(formats[test], &pixelFormat, &mappedKind) || mappedKind != kinds[test]) {
            allPassed = NO;
            [results addObject:[NSString stringWithFormat:@"%s format mapping: FAIL", names[test]]];
            continue;
        }
        nvn_bc2astc_block(kinds[test], bc, astc);

        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatASTC_4x4_LDR width:4 height:4 mipmapped:NO];
        td.storageMode = MTLStorageModeShared;
        td.usage = MTLTextureUsageShaderRead;
        id<MTLTexture> texture = [dev newTextureWithDescriptor:td];
        if (!texture) {
            allPassed = NO;
            [results addObject:[NSString stringWithFormat:@"%s ASTC texture allocation: FAIL", names[test]]];
            continue;
        }
        [texture replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:astc bytesPerRow:16];
        id<MTLCommandBuffer> command = [queue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [command computeCommandEncoder];
        [encoder setComputePipelineState:pipeline];
        [encoder setTexture:texture atIndex:0];
        [encoder setBuffer:output offset:0 atIndex:0];
        [encoder dispatchThreads:MTLSizeMake(4, 4, 1) threadsPerThreadgroup:MTLSizeMake(4, 4, 1)];
        [encoder endEncoding];
        [command commit];
        [command waitUntilCompleted];
        if (command.status != MTLCommandBufferStatusCompleted) {
            allPassed = NO;
            [results addObject:[NSString stringWithFormat:@"%s ASTC GPU sample: FAIL (%@)", names[test], command.error.localizedDescription ?: @"command not completed"]];
            continue;
        }
        const float *pixels = (const float *)output.contents;
        BOOL valid = YES;
        float minValue = 1.0f, maxValue = 0.0f;
        for (NSUInteger i = 0; i < 16 * 4; i++) {
            float v = pixels[i];
            if (!isfinite(v) || v < -0.02f || v > 1.02f) valid = NO;
            if (v < minValue) minValue = v;
            if (v > maxValue) maxValue = v;
        }
        if (!valid || maxValue - minValue < 0.01f) allPassed = NO;
        [results addObject:[NSString stringWithFormat:@"%s ASTC upload/sample/readback: %@ (16 texels, range %.4f..%.4f)", names[test], valid && maxValue - minValue >= 0.01f ? @"PASS" : @"FAIL", minValue, maxValue]];
    }
    return [NSString stringWithFormat:@"ASTC hardware decode suite: %@\n%@", allPassed ? @"PASS" : @"FAIL", [results componentsJoinedByString:@"\n"]];
}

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
        BOOL residencyOK = NO;
        BOOL queueOK = NO;
        BOOL allocatorOK = NO;
        if (metal4) {
            MTLResidencySetDescriptor *rd = [MTLResidencySetDescriptor new];
            rd.initialCapacity = 8;
            id<MTLResidencySet> residency = [dev newResidencySetWithDescriptor:rd error:&error];
            residencyOK = (residency != nil);
            record([NSString stringWithFormat:@"Residency set: %@", residencyOK ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);

            error = nil;
            MTL4CommandQueueDescriptor *qd = [MTL4CommandQueueDescriptor new];
            id<MTL4CommandQueue> queue = [dev newMTL4CommandQueueWithDescriptor:qd error:&error];
            queueOK = (queue != nil);
            record([NSString stringWithFormat:@"MTL4 command queue: %@", queueOK ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);

            error = nil;
            MTL4CommandAllocatorDescriptor *ad = [MTL4CommandAllocatorDescriptor new];
            id<MTL4CommandAllocator> allocator = [dev newCommandAllocatorWithDescriptor:ad error:&error];
            allocatorOK = (allocator != nil);
            record([NSString stringWithFormat:@"MTL4 command allocator: %@", allocatorOK ? @"CREATED" : [NSString stringWithFormat:@"FAILED (%@)", error.localizedDescription ?: @"no error detail"]]);
        } else {
            record(@"SKIP: Metal 4 objects require Metal 4 family");
        }

        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatASTC_4x4_LDR width:4 height:4 mipmapped:NO];
        td.storageMode = MTLStorageModeShared;
        td.usage = MTLTextureUsageShaderRead;
        id<MTLTexture> astc = [dev newTextureWithDescriptor:td];
        BOOL astcAllocationOK = (astc != nil);
        record([NSString stringWithFormat:@"ASTC 4x4 LDR texture allocation: %@", astcAllocationOK ? @"PASS" : @"FAIL"]);
        NSString *decodeResult = runASTCDecodeTest(dev);
        BOOL astcDecodeOK = [decodeResult hasPrefix:@"ASTC GPU decode/sample/readback: PASS"];
        record(decodeResult);

        BOOL all = dev.hasUnifiedMemory && metal4 && residencyOK && queueOK && allocatorOK && astcAllocationOK && astcDecodeOK;
        record([NSString stringWithFormat:@"Overall Metal 4 + ASTC hardware check: %@", all ? @"PASS" : @"FAIL"]);
    }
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
