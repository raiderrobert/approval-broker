#include "session.h"
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

static int is_true(CFTypeRef v) {
	return v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue(v);
}

static int number(CFTypeRef v, int *out) {
	return v && CFGetTypeID(v) == CFNumberGetTypeID() && CFNumberGetValue(v, kCFNumberIntType, out);
}

int read_session(int *locked, int *user, int *session) {
	int found = 0, ok = 0;
	io_registry_entry_t root = IORegistryGetRootEntry(kIOMainPortDefault);
	if (!root) return 0;
	CFTypeRef lock = IORegistryEntryCreateCFProperty(root, CFSTR("IOConsoleLocked"), NULL, 0);
	CFTypeRef users = IORegistryEntryCreateCFProperty(root, CFSTR("IOConsoleUsers"), NULL, 0);
	IOObjectRelease(root);
	if (lock && CFGetTypeID(lock) == CFBooleanGetTypeID() && users && CFGetTypeID(users) == CFArrayGetTypeID()) {
		*locked = CFBooleanGetValue(lock);
		ok = 1;
		for (CFIndex i = 0; i < CFArrayGetCount(users); i++) {
			CFDictionaryRef u = CFArrayGetValueAtIndex(users, i);
			if (CFGetTypeID(u) != CFDictionaryGetTypeID() || !is_true(CFDictionaryGetValue(u, CFSTR("kCGSSessionOnConsoleKey")))) continue;
			found++;
			if (is_true(CFDictionaryGetValue(u, CFSTR("CGSSessionScreenIsLocked")))) *locked = 1;
			ok = ok && number(CFDictionaryGetValue(u, CFSTR("kCGSSessionUserIDKey")), user) && number(CFDictionaryGetValue(u, CFSTR("kCGSSessionIDKey")), session);
		}
	}
	if (lock) CFRelease(lock);
	if (users) CFRelease(users);
	return ok && found == 1;
}
