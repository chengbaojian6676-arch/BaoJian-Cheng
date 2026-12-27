#import <UIKit/UIKit.h>
#import "AppDelegate.h"
#import "CBNTrace.h"

int main(int argc, char * argv[]) {
    CBNTraceInit();
    CBNTraceLog(@"main() calling UIApplicationMain");
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
    }
}
