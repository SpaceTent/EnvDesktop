//go:build darwin && cgo

package deviceauth

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdlib.h>

// 0 success, 1 cancelled, 2 failed, 3 unavailable.
static int envdesktop_authenticate(const char *reason) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		NSError *err = nil;
		if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
			return 3;
		}
		__block int result = 2;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
		    localizedReason:[NSString stringWithUTF8String:reason]
		              reply:^(BOOL ok, NSError *e) {
			if (ok) {
				result = 0;
			} else if (e.code == LAErrorUserCancel || e.code == LAErrorSystemCancel || e.code == LAErrorAppCancel) {
				result = 1;
			}
			dispatch_semaphore_signal(done);
		}];
		dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
		return result;
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

type localAuth struct{}

// Default uses LocalAuthentication: Touch ID, Apple Watch or the password.
func Default() Authenticator { return localAuth{} }

// Authenticate blocks until the person answers. Call it off the UI thread.
func (localAuth) Authenticate(reason string) error {
	cs := C.CString(reason)
	defer C.free(unsafe.Pointer(cs))
	switch C.envdesktop_authenticate(cs) {
	case 0:
		return nil
	case 1:
		return ErrCancelled
	case 3:
		return errors.New("this Mac cannot verify its owner: set a login password")
	default:
		return errors.New("authentication failed")
	}
}
