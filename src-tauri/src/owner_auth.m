#import <LocalAuthentication/LocalAuthentication.h>

// The blocking prompt runs on a worker thread. The OS owns both the prompt and verification.
int vaultmerge_owner_auth(int prompt) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;
        if (![context canEvaluatePolicy:policy error:NULL]) return 0;
        if (!prompt) return 1;
        dispatch_semaphore_t ready = dispatch_semaphore_create(0);
        __block BOOL verified = NO;
        [context evaluatePolicy:policy localizedReason:@"解锁 VaultMerge 密码库"
            reply:^(BOOL success, NSError *error) {
                (void)error;
                verified = success;
                dispatch_semaphore_signal(ready);
            }];
        if (dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, 90 * NSEC_PER_SEC))) {
            [context invalidate];
            return 0;
        }
        return verified ? 1 : 0;
    }
}
