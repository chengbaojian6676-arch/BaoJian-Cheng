#import "AppDelegate.h"
#import "ViewController.h"
#import "CBNTrace.h"

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    CBNTraceLog(@"didFinishLaunching enter");
    // 本工具仅使用 hotd0g 路线：避免 worse_query 在无 App Group 的自签环境下操作 Caches 交换
    [[NSUserDefaults standardUserDefaults] setInteger:3 forKey:@"WQAccessRoute"];
    [[NSUserDefaults standardUserDefaults] synchronize];

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    self.window.backgroundColor = [UIColor colorWithRed:0.96 green:0.97 blue:0.98 alpha:1.0];
    self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[[ViewController alloc] init]];
    [self.window makeKeyAndVisible];
    CBNTraceLog(@"didFinishLaunching done (window visible)");
    return YES;
}
@end
