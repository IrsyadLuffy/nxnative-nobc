#import <UIKit/UIKit.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <libkern/OSCacheControl.h>

static NSString *run_probe(const char *name, int use_map_jit) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 16384;
    int map_flags = MAP_PRIVATE | MAP_ANON;
#ifdef MAP_JIT
    if (use_map_jit) map_flags |= MAP_JIT;
#else
    if (use_map_jit) return [NSString stringWithFormat:@"%s: MAP_JIT unavailable in SDK headers", name];
#endif
    void *p = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, map_flags, -1, 0);
    if (p == MAP_FAILED) return [NSString stringWithFormat:@"%s: mmap failed errno=%d (%s)", name, errno, strerror(errno)];
#if defined(__aarch64__) || defined(__arm64__)
    const uint32_t code[] = { 0x52800540u, 0xD65F03C0u }; // mov w0,#42; ret
    memcpy(p, code, sizeof(code));
#else
    munmap(p, (size_t)page);
    return [NSString stringWithFormat:@"%s: device is not arm64", name];
#endif
    if (mprotect(p, (size_t)page, PROT_READ | PROT_EXEC) != 0) {
        int e = errno; munmap(p, (size_t)page);
        return [NSString stringWithFormat:@"%s: mprotect(RX) failed errno=%d (%s)", name, e, strerror(e)];
    }
    sys_icache_invalidate(p, 8);
    int (*fn)(void) = (int (*)(void))p;
    int value = fn();
    munmap(p, (size_t)page);
    return [NSString stringWithFormat:@"%s: EXECUTED, returned %d%@", name, value,
            value == 42 ? @" (PASS)" : @" (unexpected result)"];
}

@interface ProbeViewController : UIViewController
@property(nonatomic, strong) UILabel *resultLabel;
@end
@implementation ProbeViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UIStackView *stack = [[UIStackView alloc] initWithFrame:CGRectZero];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 18;
    self.resultLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.resultLabel.numberOfLines = 0;
    self.resultLabel.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightRegular];
    self.resultLabel.textColor = UIColor.labelColor;
    self.resultLabel.text = @"NXNative iOS 27 executable-memory probe\n\nNo code has executed yet. Run each test separately.";
    UIButton *(^makeButton)(NSString *, SEL) = ^UIButton *(NSString *title, SEL action) {
        UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
        [button setTitle:title forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
        [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
        return button;
    };
    [stack addArrangedSubview:self.resultLabel];
    [stack addArrangedSubview:makeButton(@"Test MAP_JIT execution", @selector(testMapJit))];
    [stack addArrangedSubview:makeButton(@"Test ordinary RW → RX", @selector(testOrdinary))];
    [stack addArrangedSubview:makeButton(@"Reset results", @selector(resetResults))];
    [self.view addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
      [stack.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20],
      [stack.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20],
      [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor]
    ]];
}
- (void)testMapJit {
    self.resultLabel.text = [NSString stringWithFormat:@"%@\n\n%@", self.resultLabel.text, run_probe("MAP_JIT RW → RX", 1)];
}
- (void)testOrdinary {
    self.resultLabel.text = [NSString stringWithFormat:@"%@\n\n%@", self.resultLabel.text, run_probe("ordinary RW → RX", 0)];
}
- (void)resetResults {
    self.resultLabel.text = @"NXNative iOS 27 executable-memory probe\n\nNo code has executed yet. Run each test separately.";
}
@end

@interface ProbeAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation ProbeAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [ProbeViewController new];
    [self.window makeKeyAndVisible];
    return YES;
}
@end
int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(ProbeAppDelegate.class)); }
}
