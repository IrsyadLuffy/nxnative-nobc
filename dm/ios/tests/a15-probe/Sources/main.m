#import <UIKit/UIKit.h>
#import <Metal/Metal.h>
#import <math.h>
#import "../../../../gfx/tex/nvn_bc2astc.h"

static NSString *runASTCDecodeTest(id<MTLDevice> dev) {
    if (!dev) return @"ASTC GPU decode: SKIP (no Metal device)";

    // A BC1 block with identical red endpoints and zero indices transcodes
    // to a valid constant-colour ASTC 4x4 LDR void-extent block.
    uint8_t bc[16] = {0};
    bc[0] = 0x00; bc[1] = 0xF8; // RGB565 red endpoint
    bc[2] = 0x00; bc[3] = 0xF8; // same endpoint
    uint8_t astc[16] = {0};
    nvn_bc2astc_block(1, bc, astc);

    MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatASTC_4x4_LDR width:4 height:4 mipmapped:NO];
    td.storageMode = MTLStorageModeShared;
    td.usage = MTLTextureUsageShaderRead;
    id<MTLTexture> texture = [dev newTextureWithDescriptor:td];
    if (!texture) return @"ASTC GPU decode: FAIL (texture creation)";
    [texture replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:astc bytesPerRow:16];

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
    id<MTLCommandBuffer> command = [queue commandBuffer];
    id<MTLComputeCommandEncoder> encoder = [command computeCommandEncoder];
    [encoder setComputePipelineState:pipeline];
    [encoder setTexture:texture atIndex:0];
    [encoder setBuffer:output offset:0 atIndex:0];
    [encoder dispatchThreads:MTLSizeMake(4, 4, 1) threadsPerThreadgroup:MTLSizeMake(4, 4, 1)];
    [encoder endEncoding];
    [command commit];
    [command waitUntilCompleted];
    if (command.status != MTLCommandBufferStatusCompleted)
        return [NSString stringWithFormat:@"ASTC GPU decode: FAIL (GPU command: %@)", command.error.localizedDescription ?: @"not completed"];

    const float *pixels = (const float *)output.contents;
    float maxError = 0.0f;
    for (NSUInteger i = 0; i < 16; i++) {
        const float expected[4] = {1.0f, 0.0f, 0.0f, 1.0f};
        for (NSUInteger channel = 0; channel < 4; channel++) {
            float delta = fabsf(pixels[i * 4 + channel] - expected[channel]);
            if (delta > maxError) maxError = delta;
        }
    }
    if (maxError > 0.02f)
        return [NSString stringWithFormat:@"ASTC GPU decode: FAIL (red-block max error %.5f)", maxError];
    return [NSString stringWithFormat:@"ASTC GPU decode/sample/readback: PASS (16/16 texels, max error %.5f)", maxError];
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
    } else {
        record(@"Overall Metal 4 + ASTC hardware check: FAIL (no Metal device)");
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
