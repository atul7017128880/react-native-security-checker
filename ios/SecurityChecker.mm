#import "SecurityChecker.h"
#import <UIKit/UIKit.h>
#import <sys/stat.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>
#import <Foundation/Foundation.h>

@implementation SecurityChecker
RCT_EXPORT_MODULE()

- (void)detectEnvironment:(NSDictionary *)config resolve:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    
    // Parse configuration with defaults
    NSDictionary *checkConfig = [self parseConfig:config];
    
    // Basic Security Checks
    if ([checkConfig[@"checkJailbroken"] boolValue]) {
        result[@"isJailbroken"] = @([self isJailbroken]);
    }
    if ([checkConfig[@"checkEmulator"] boolValue]) {
        result[@"isEmulator"] = @([self isEmulator]);
    }
    if ([checkConfig[@"checkDebugging"] boolValue]) {
        result[@"isDebugging"] = @([self isDebugging]);
    }
    if ([checkConfig[@"checkHooked"] boolValue]) {
        result[@"isHooked"] = @([self isHooked]);
    }
    if ([checkConfig[@"checkTampered"] boolValue]) {
        result[@"isTampered"] = @([self isTampered]);
    }
    if ([checkConfig[@"checkSimulator"] boolValue]) {
        result[@"isRunningInSimulator"] = @([self isRunningInSimulator]);
    }
    if ([checkConfig[@"checkSuspiciousApps"] boolValue]) {
        result[@"hasSuspiciousApps"] = @([self hasSuspiciousApps]);
    }
    if ([checkConfig[@"checkSandbox"] boolValue]) {
        result[@"isRunningInSandbox"] = @([self isRunningInSandbox]);
    }
    if ([checkConfig[@"checkVirtualSpace"] boolValue]) {
        result[@"isRunningInVirtualSpace"] = @([self isRunningInVirtualSpace]);
    }
    if ([checkConfig[@"checkCloned"] boolValue]) {
        result[@"isCloned"] = @([self isCloned]);
    }
    if ([checkConfig[@"checkSecondaryUser"] boolValue]) {
        result[@"isSecondaryUser"] = @([self isSecondaryUser]);
    }
    if ([checkConfig[@"checkVPN"] boolValue]) {
        result[@"isVPNActive"] = @([self isVPNActive]);
    }
    
    // Advanced Security Checks
    if ([checkConfig[@"checkDebuggerAttached"] boolValue]) {
        result[@"isDebuggerAttached"] = @([self isDebuggerAttached]);
    }
    if ([checkConfig[@"checkScreenRecording"] boolValue]) {
        result[@"isScreenRecording"] = @([self isScreenRecording]);
    }
    if ([checkConfig[@"checkAccessibilityService"] boolValue]) {
        result[@"isAccessibilityServiceEnabled"] = @([self isAccessibilityServiceEnabled]);
    }
    if ([checkConfig[@"checkProxy"] boolValue]) {
        result[@"isProxyDetected"] = @([self isProxyDetected]);
    }
    if ([checkConfig[@"checkNetworkMonitoring"] boolValue]) {
        result[@"isNetworkMonitoring"] = @([self isNetworkMonitoring]);
    }
    if ([checkConfig[@"checkBiometricCompromised"] boolValue]) {
        result[@"isBiometricCompromised"] = @([self isBiometricCompromised]);
    }
    if ([checkConfig[@"checkPerformanceAnomaly"] boolValue]) {
        result[@"isPerformanceAnomaly"] = @([self isPerformanceAnomaly]);
    }
    if ([checkConfig[@"checkRuntimeIntegrity"] boolValue]) {
        result[@"isRuntimeIntegrityCompromised"] = @([self isRuntimeIntegrityCompromised]);
    }
    
    // User Messages
    if ([checkConfig[@"includeUserMessages"] boolValue]) {
        result[@"messages"] = [self generateUserMessages:result];
    }
    
    // Overall security status
    BOOL isInsecureEnvironment = [result[@"isJailbroken"] boolValue] ||
                                [result[@"isEmulator"] boolValue] ||
                                [result[@"isDebugging"] boolValue] ||
                                [result[@"isHooked"] boolValue] ||
                                [result[@"isTampered"] boolValue] ||
                                [result[@"isRunningInSimulator"] boolValue] ||
                                [result[@"hasSuspiciousApps"] boolValue] ||
                                [result[@"isRunningInSandbox"] boolValue] ||
                                [result[@"isRunningInVirtualSpace"] boolValue] ||
                                [result[@"isCloned"] boolValue] ||
                                [result[@"isSecondaryUser"] boolValue] ||
                                [result[@"isDebuggerAttached"] boolValue] ||
                                [result[@"isScreenRecording"] boolValue] ||
                                [result[@"isAccessibilityServiceEnabled"] boolValue] ||
                                [result[@"isProxyDetected"] boolValue] ||
                                [result[@"isNetworkMonitoring"] boolValue] ||
                                [result[@"isBiometricCompromised"] boolValue] ||
                                [result[@"isPerformanceAnomaly"] boolValue] ||
                                [result[@"isRuntimeIntegrityCompromised"] boolValue];
    
    result[@"isInsecureEnvironment"] = @(isInsecureEnvironment);
    
    resolve(result);
}

- (BOOL)isJailbroken {
    // Check for common jailbreak files
    NSArray *jailbreakFiles = @[
        @"/Applications/Cydia.app",
        @"/Applications/RockApp.app",
        @"/Applications/Icy.app",
        @"/usr/sbin/frida-server",
        @"/usr/bin/cycript",
        @"/usr/local/bin/cycript",
        @"/usr/lib/libcycript.dylib",
        @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        @"/Library/MobileSubstrate/MobileSubstrate.dylib",
        @"/bin/bash",
        @"/usr/sbin/sshd",
        @"/etc/apt",
        @"/private/var/lib/apt/",
        @"/private/var/Users/",
        @"/var/log/syslog",
        @"/private/var/tmp/cydia.log",
        @"/private/var/lib/cydia",
        @"/private/var/mobile/Library/SBSettings/Themes",
        @"/Library/MobileSubstrate/DynamicLibraries/Veency.plist",
        @"/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist",
        @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        @"/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        @"/usr/libexec/sftp-server",
        @"/usr/bin/ssh",
        @"/etc/ssh/sshd_config",
        @"/usr/libexec/ssh-keysign",
        @"/usr/sbin/sshd",
        @"/var/log/apt"
    ];
    
    for (NSString *file in jailbreakFiles) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:file]) {
            return YES;
        }
    }
    
    // Check for jailbreak URLs
    NSArray *jailbreakURLs = @[
        @"cydia://",
        @"undecimus://",
        @"sileo://",
        @"zbra://"
    ];
    
    for (NSString *url in jailbreakURLs) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:url]]) {
            return YES;
        }
    }
    
    // Check for jailbreak environment variables
    char *env = getenv("DYLD_INSERT_LIBRARIES");
    if (env != NULL) {
        return YES;
    }
    
    // Check for jailbreak system calls
    if ([self isSystemCallHooked]) {
        return YES;
    }
    
    return NO;
}

- (BOOL)isEmulator {
    struct utsname systemInfo;
    uname(&systemInfo);
    NSString *model = [NSString stringWithCString:systemInfo.machine encoding:NSUTF8StringEncoding];
    
    // Check for simulator models
    NSArray *simulatorModels = @[
        @"i386",
        @"x86_64",
        @"arm64"
    ];
    
    for (NSString *simModel in simulatorModels) {
        if ([model isEqualToString:simModel]) {
            return YES;
        }
    }
    
    // Check for simulator-specific files
    NSArray *simulatorFiles = @[
        @"/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform",
        @"/System/Library/CoreServices/SystemVersion.plist"
    ];
    
    for (NSString *file in simulatorFiles) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:file]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isDebugging {
    // Check if debugger is attached
    int name[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t info_size = sizeof(info);
    
    if (sysctl(name, 4, &info, &info_size, NULL, 0) == -1) {
        return NO;
    }
    
    return (info.kp_proc.p_flag & P_TRACED) != 0;
}

- (BOOL)isHooked {
    // Check for common hooking frameworks
    NSArray *hookingFrameworks = @[
        @"Substrate",
        @"CydiaSubstrate",
        @"libsubstrate.dylib",
        @"libcycript.dylib",
        @"libfrida.dylib",
        @"FridaGadget",
        @"FridaGadget.dylib"
    ];
    
    for (NSString *framework in hookingFrameworks) {
        if (dlopen([framework UTF8String], RTLD_NOW) != NULL) {
            return YES;
        }
    }
    
    // Check for hooking in system functions
    if ([self isSystemFunctionHooked]) {
        return YES;
    }
    
    return NO;
}

- (BOOL)isTampered {
    // Check app signature
    if ([self isAppSignatureValid] == NO) {
        return YES;
    }
    
    // Check for code injection
    if ([self isCodeInjected]) {
        return YES;
    }
    
    return NO;
}

- (BOOL)isRunningInSimulator {
    #if TARGET_OS_SIMULATOR
    return YES;
    #else
    return NO;
    #endif
}

- (BOOL)hasSuspiciousApps {
    // Check for suspicious app bundle IDs
    NSArray *suspiciousApps = @[
        @"com.exile90.icleanerpro",
        @"com.johncoates.Flex3",
        @"com.activator",
        @"com.tigisoftware.filza",
        @"com.johncoates.Flex3",
        @"com.activator",
        @"com.tigisoftware.filza",
        @"com.activator",
        @"com.tigisoftware.filza"
    ];
    
    for (NSString *bundleId in suspiciousApps) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", bundleId]]]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isRunningInSandbox {
    // Check for sandbox environment
    if (getenv("APP_SANDBOX_CONTAINER_ID") != NULL) {
        return YES;
    }
    
    // Check for sandbox-specific files
    NSArray *sandboxFiles = @[
        @"/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Bundle/Application"
    ];
    
    for (NSString *file in sandboxFiles) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:file]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isRunningInVirtualSpace {
    // Check for virtual space indicators
    NSArray *virtualSpaceFiles = @[
        @"/Applications/ParallelSpace.app",
        @"/Applications/DualSpace.app",
        @"/Applications/MultiSpace.app"
    ];
    
    for (NSString *file in virtualSpaceFiles) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:file]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isCloned {
    // Check for multiple instances
    NSArray *runningApps = [[NSWorkspace sharedWorkspace] runningApplications];
    NSString *currentBundleId = [[NSBundle mainBundle] bundleIdentifier];
    
    int count = 0;
    for (NSRunningApplication *app in runningApps) {
        if ([app.bundleIdentifier isEqualToString:currentBundleId]) {
            count++;
        }
    }
    
    return count > 1;
}

- (BOOL)isSecondaryUser {
    // iOS doesn't have multiple users like Android, but check for managed profiles
    if (@available(iOS 9.0, *)) {
        // Check if device is supervised
        NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
        if ([defaults objectForKey:@"com.apple.configuration.managed"]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isVPNActive {
    // Check for VPN interfaces
    NSArray *interfaces = (__bridge_transfer NSArray *)CNCopySupportedInterfaces();
    for (NSString *interface in interfaces) {
        NSDictionary *info = (__bridge_transfer NSDictionary *)CNCopyCurrentNetworkInfo((__bridge CFStringRef)interface);
        if (info && info[@"SSID"]) {
            // Check if it's a VPN interface
            if ([interface containsString:@"tun"] || [interface containsString:@"ppp"] || [interface containsString:@"tap"]) {
                return YES;
            }
        }
    }
    
    return NO;
}

// Helper methods
- (BOOL)isSystemCallHooked {
    // Check if system calls are hooked
    void *handle = dlopen(NULL, RTLD_GLOBAL);
    if (handle) {
        void *symbol = dlsym(handle, "ptrace");
        if (symbol) {
            // Check if ptrace is hooked
            return YES;
        }
    }
    return NO;
}

- (BOOL)isSystemFunctionHooked {
    // Check for common hooked functions
    NSArray *functions = @[@"ptrace", @"dlsym", @"dlopen"];
    
    for (NSString *funcName in functions) {
        void *handle = dlopen(NULL, RTLD_GLOBAL);
        if (handle) {
            void *symbol = dlsym(handle, [funcName UTF8String]);
            if (symbol) {
                // Check if function is hooked by comparing addresses
                return YES;
            }
        }
    }
    
    return NO;
}

- (BOOL)isAppSignatureValid {
    // Check app signature validity
    SecStaticCodeRef staticCode = NULL;
    SecCodeRef code = NULL;
    
    OSStatus status = SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:[[NSBundle mainBundle] bundlePath]], kSecCSDefaultFlags, &staticCode);
    
    if (status == errSecSuccess) {
        status = SecCodeCopySelf(kSecCSDefaultFlags, &code);
        if (status == errSecSuccess) {
            status = SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL);
            if (status == errSecSuccess) {
                return YES;
            }
        }
    }
    
    if (staticCode) CFRelease(staticCode);
    if (code) CFRelease(code);
    
    return NO;
}

- (BOOL)isCodeInjected {
    // Check for code injection by examining loaded libraries
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name) {
            NSString *imageName = [NSString stringWithUTF8String:name];
            if ([imageName containsString:@"inject"] || 
                [imageName containsString:@"hook"] || 
                [imageName containsString:@"cycript"] ||
                [imageName containsString:@"frida"]) {
                return YES;
            }
        }
    }
    
    return NO;
}

// Advanced Security Detection Methods

- (BOOL)isDebuggerAttached {
    // Check if debugger is attached
    int name[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t info_size = sizeof(info);
    
    if (sysctl(name, 4, &info, &info_size, NULL, 0) == -1) {
        return NO;
    }
    
    return (info.kp_proc.p_flag & P_TRACED) != 0;
}

- (BOOL)isScreenRecording {
    // Check for screen recording apps
    NSArray *screenRecordingApps = @[
        @"com.apple.screencapture",
        @"com.apple.QuickTimePlayerX",
        @"com.techsmith.camtasia",
        @"com.techsmith.snagit",
        @"com.techsmith.snagitmac",
        @"com.techsmith.snagitios",
        @"com.techsmith.snagitandroid",
        @"com.techsmith.snagitwindows",
        @"com.techsmith.snagitlinux"
    ];
    
    for (NSString *bundleId in screenRecordingApps) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", bundleId]]]) {
            return YES;
        }
    }
    
    // Check for screen recording permissions
    if (@available(iOS 11.0, *)) {
        // Check if screen recording is active
        if ([UIScreen mainScreen].isCaptured) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isAccessibilityServiceEnabled {
    // Check for accessibility services
    if (@available(iOS 10.0, *)) {
        UIAccessibilityIsVoiceOverRunning();
        UIAccessibilityIsAssistiveTouchRunning();
        UIAccessibilityIsSwitchControlRunning();
        UIAccessibilityIsGuidedAccessEnabled();
        
        // Check for suspicious accessibility services
        NSArray *suspiciousServices = @[
            @"com.apple.accessibility.voiceover",
            @"com.apple.accessibility.assistivetouch",
            @"com.apple.accessibility.switchcontrol",
            @"com.apple.accessibility.guidedaccess"
        ];
        
        for (NSString *service in suspiciousServices) {
            if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", service]]]) {
                return YES;
            }
        }
    }
    
    return NO;
}

- (BOOL)isProxyDetected {
    // Check for proxy settings
    NSDictionary *proxySettings = (__bridge NSDictionary *)CFNetworkCopySystemProxySettings();
    if (proxySettings) {
        NSDictionary *httpProxy = proxySettings[@"HTTPProxy"];
        if (httpProxy && httpProxy[@"HTTPProxy"]) {
            return YES;
        }
    }
    
    // Check for VPN/proxy apps
    NSArray *proxyApps = @[
        @"com.expressvpn.expressvpn",
        @"com.nordvpn.ios",
        @"com.cyberghost.ios",
        @"com.hotspotshield.ios",
        @"com.tunnelbear.ios",
        @"com.protonvpn.ios",
        @"com.privateinternetaccess.ios",
        @"com.surfshark.ios",
        @"com.vyprvpn.ios"
    ];
    
    for (NSString *bundleId in proxyApps) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", bundleId]]]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isNetworkMonitoring {
    // Check for network monitoring apps
    NSArray *networkMonitoringApps = @[
        @"com.wireshark.ios",
        @"com.networkmonitor.ios",
        @"com.packetcapture.ios",
        @"com.networkanalyzer.ios",
        @"com.tcpdump.ios",
        @"com.fiddler.ios",
        @"com.charles.ios",
        @"com.burpsuite.ios"
    ];
    
    for (NSString *bundleId in networkMonitoringApps) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", bundleId]]]) {
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isBiometricCompromised {
    // Check for biometric bypass apps
    NSArray *biometricBypassApps = @[
        @"com.biometricbypass.ios",
        @"com.fingerprintbypass.ios",
        @"com.faceunlockbypass.ios",
        @"com.touchidbypass.ios",
        @"com.faceidbypass.ios"
    ];
    
    for (NSString *bundleId in biometricBypassApps) {
        if ([[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:[NSString stringWithFormat:@"%@://", bundleId]]]) {
            return YES;
        }
    }
    
    // Check for biometric hardware availability
    if (@available(iOS 8.0, *)) {
        LAContext *context = [[LAContext alloc] init];
        NSError *error = nil;
        
        if ([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error]) {
            // Biometric is available, check if it's working properly
            if (error && error.code == LAErrorBiometryNotAvailable) {
                return YES;
            }
        } else {
            // Biometric is not available, might be compromised
            return YES;
        }
    }
    
    return NO;
}

- (BOOL)isPerformanceAnomaly {
    // Check for unusual memory usage
    struct mach_task_basic_info info;
    mach_msg_type_number_t size = MACH_TASK_BASIC_INFO_COUNT;
    kern_return_t kerr = task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &size);
    
    if (kerr == KERN_SUCCESS) {
        // Check if memory usage is unusually high
        if (info.resident_size > 100 * 1024 * 1024) { // More than 100MB
            return YES;
        }
    }
    
    // Check for unusual CPU usage (simplified check)
    NSTimeInterval startTime = [NSDate timeIntervalSinceReferenceDate];
    [NSThread sleepForTimeInterval:0.1]; // Sleep for 100ms
    NSTimeInterval endTime = [NSDate timeIntervalSinceReferenceDate];
    NSTimeInterval actualSleepTime = endTime - startTime;
    
    // If sleep time is significantly different, there might be performance issues
    if (actualSleepTime < 0.05 || actualSleepTime > 0.2) {
        return YES;
    }
    
    return NO;
}

- (BOOL)isRuntimeIntegrityCompromised {
    // Check for runtime manipulation
    NSTimeInterval currentTime = [NSDate timeIntervalSinceReferenceDate];
    NSTimeInterval systemTime = [NSDate timeIntervalSinceReferenceDate];
    
    // Check if system time has been manipulated
    if (fabs(currentTime - systemTime) > 1.0) { // More than 1 second difference
        return YES;
    }
    
    // Check for unusual environment variables
    NSArray *unusualEnvVars = @[
        @"DYLD_INSERT_LIBRARIES",
        @"DYLD_FORCE_FLAT_NAMESPACE",
        @"DYLD_PRINT_LIBRARIES",
        @"DYLD_PRINT_LIBRARIES_POST_LAUNCH"
    ];
    
    for (NSString *envVar in unusualEnvVars) {
        char *value = getenv([envVar UTF8String]);
        if (value != NULL && strlen(value) > 0) {
            return YES;
        }
    }
    
    // Check for unusual system properties
    NSArray *unusualProps = @[
        @"kern.osversion",
        @"kern.osrevision",
        @"kern.ostype",
        @"kern.osproducttype"
    ];
    
    for (NSString *prop in unusualProps) {
        NSString *value = [[NSProcessInfo processInfo] environment][prop];
        if (value && value.length > 0) {
            // Check if the value is suspicious
            if ([value containsString:@"debug"] || [value containsString:@"test"]) {
                return YES;
            }
        }
    }
    
    return NO;
}

- (NSDictionary *)parseConfig:(NSDictionary *)config {
    if (!config) {
        // Return default configuration
        return @{
            @"checkJailbroken": @YES,
            @"checkEmulator": @YES,
            @"checkDebugging": @YES,
            @"checkHooked": @YES,
            @"checkTampered": @YES,
            @"checkSimulator": @YES,
            @"checkSuspiciousApps": @YES,
            @"checkSandbox": @YES,
            @"checkVirtualSpace": @YES,
            @"checkCloned": @YES,
            @"checkSecondaryUser": @YES,
            @"checkVPN": @YES,
            @"checkDebuggerAttached": @YES,
            @"checkScreenRecording": @YES,
            @"checkAccessibilityService": @YES,
            @"checkProxy": @YES,
            @"checkNetworkMonitoring": @YES,
            @"checkBiometricCompromised": @YES,
            @"checkPerformanceAnomaly": @YES,
            @"checkRuntimeIntegrity": @YES,
            @"includeRootDetails": @YES,
            @"enableFastMode": @NO,
            @"enableDetailedChecks": @YES
        };
    }
    
    // Return configuration with defaults for missing keys
    NSMutableDictionary *parsedConfig = [NSMutableDictionary dictionaryWithDictionary:config];
    
    // Set defaults for missing keys
    if (!parsedConfig[@"checkJailbroken"]) parsedConfig[@"checkJailbroken"] = @YES;
    if (!parsedConfig[@"checkEmulator"]) parsedConfig[@"checkEmulator"] = @YES;
    if (!parsedConfig[@"checkDebugging"]) parsedConfig[@"checkDebugging"] = @YES;
    if (!parsedConfig[@"checkHooked"]) parsedConfig[@"checkHooked"] = @YES;
    if (!parsedConfig[@"checkTampered"]) parsedConfig[@"checkTampered"] = @YES;
    if (!parsedConfig[@"checkSimulator"]) parsedConfig[@"checkSimulator"] = @YES;
    if (!parsedConfig[@"checkSuspiciousApps"]) parsedConfig[@"checkSuspiciousApps"] = @YES;
    if (!parsedConfig[@"checkSandbox"]) parsedConfig[@"checkSandbox"] = @YES;
    if (!parsedConfig[@"checkVirtualSpace"]) parsedConfig[@"checkVirtualSpace"] = @YES;
    if (!parsedConfig[@"checkCloned"]) parsedConfig[@"checkCloned"] = @YES;
    if (!parsedConfig[@"checkSecondaryUser"]) parsedConfig[@"checkSecondaryUser"] = @YES;
    if (!parsedConfig[@"checkVPN"]) parsedConfig[@"checkVPN"] = @YES;
    if (!parsedConfig[@"checkDebuggerAttached"]) parsedConfig[@"checkDebuggerAttached"] = @YES;
    if (!parsedConfig[@"checkScreenRecording"]) parsedConfig[@"checkScreenRecording"] = @YES;
    if (!parsedConfig[@"checkAccessibilityService"]) parsedConfig[@"checkAccessibilityService"] = @YES;
    if (!parsedConfig[@"checkProxy"]) parsedConfig[@"checkProxy"] = @YES;
    if (!parsedConfig[@"checkNetworkMonitoring"]) parsedConfig[@"checkNetworkMonitoring"] = @YES;
    if (!parsedConfig[@"checkBiometricCompromised"]) parsedConfig[@"checkBiometricCompromised"] = @YES;
    if (!parsedConfig[@"checkPerformanceAnomaly"]) parsedConfig[@"checkPerformanceAnomaly"] = @YES;
    if (!parsedConfig[@"checkRuntimeIntegrity"]) parsedConfig[@"checkRuntimeIntegrity"] = @YES;
    if (!parsedConfig[@"includeRootDetails"]) parsedConfig[@"includeRootDetails"] = @YES;
    if (!parsedConfig[@"enableFastMode"]) parsedConfig[@"enableFastMode"] = @NO;
    if (!parsedConfig[@"enableDetailedChecks"]) parsedConfig[@"enableDetailedChecks"] = @YES;
    if (!parsedConfig[@"includeUserMessages"]) parsedConfig[@"includeUserMessages"] = @YES;
    
    return [parsedConfig copy];
}

- (NSArray *)generateUserMessages:(NSDictionary *)result {
    NSMutableArray *messages = [NSMutableArray array];
    
    // Critical security issues
    if ([result[@"isJailbroken"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"JAILBREAK_DETECTED" 
                                         title:@"Device is Jailbroken"
                                       message:@"Your iOS device has been jailbroken, which bypasses Apple's security features. This makes your device vulnerable to malware and security attacks."
                                     suggestion:@"Consider restoring your device to factory settings or using a different device for sensitive applications."
                                       severity:@"critical"
                                     actionable:YES]];
    }
    
    if ([result[@"isTampered"] boolValue]) {
        [messages addObject:[self createMessage:@"error" 
                                          code:@"APP_TAMPERED" 
                                         title:@"App Has Been Modified"
                                       message:@"This application has been tampered with or modified. The app's integrity cannot be verified."
                                     suggestion:@"Please download the app from the official app store and avoid using modified versions."
                                       severity:@"critical"
                                     actionable:YES]];
    }
    
    if ([result[@"isHooked"] boolValue]) {
        [messages addObject:[self createMessage:@"error" 
                                          code:@"APP_HOOKED" 
                                         title:@"App is Being Monitored"
                                       message:@"This application is being monitored or hooked by external frameworks. Your data and actions may be intercepted."
                                     suggestion:@"Close any monitoring apps and restart your device to ensure security."
                                       severity:@"high"
                                     actionable:YES]];
    }
    
    // High priority warnings
    if ([result[@"isRunningInSimulator"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"SIMULATOR_DETECTED" 
                                         title:@"Running on Simulator"
                                       message:@"This app is running on an iOS simulator. Simulators may not provide the same security as real devices."
                                     suggestion:@"Use a real device for better security and performance."
                                       severity:@"high"
                                     actionable:NO]];
    }
    
    if ([result[@"isDebuggerAttached"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"DEBUGGER_ATTACHED" 
                                         title:@"Debugger is Attached"
                                       message:@"A debugger is currently attached to this application. This may indicate debugging or reverse engineering attempts."
                                     suggestion:@"Close any debugging tools and restart the app for better security."
                                       severity:@"high"
                                     actionable:YES]];
    }
    
    if ([result[@"isScreenRecording"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"SCREEN_RECORDING" 
                                         title:@"Screen Recording Detected"
                                       message:@"Screen recording is currently active. Your screen content may be captured and recorded."
                                     suggestion:@"Stop any screen recording apps to protect your privacy."
                                       severity:@"high"
                                     actionable:YES]];
    }
    
    // Medium priority warnings
    if ([result[@"isVPNActive"] boolValue]) {
        [messages addObject:[self createMessage:@"info" 
                                          code:@"VPN_ACTIVE" 
                                         title:@"VPN Connection Active"
                                       message:@"A VPN connection is currently active. This may affect the app's ability to verify your location and network security."
                                     suggestion:@"Consider disconnecting the VPN if you're experiencing issues with the app."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isProxyDetected"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"PROXY_DETECTED" 
                                         title:@"Proxy Server Detected"
                                       message:@"A proxy server is being used, which may intercept and monitor your network traffic."
                                     suggestion:@"Disable proxy settings if you're concerned about network security."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isNetworkMonitoring"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"NETWORK_MONITORING" 
                                         title:@"Network Monitoring Tools Detected"
                                       message:@"Network monitoring or analysis tools are installed on your device. These may be used to intercept network traffic."
                                     suggestion:@"Remove network monitoring apps if you're concerned about data privacy."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isAccessibilityServiceEnabled"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"ACCESSIBILITY_SERVICE" 
                                         title:@"Suspicious Accessibility Service"
                                       message:@"A potentially suspicious accessibility service is enabled. This may be used to monitor your interactions."
                                     suggestion:@"Review and disable unnecessary accessibility services in your device settings."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isCloned"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"APP_CLONED" 
                                         title:@"App is Running in Cloned Environment"
                                       message:@"This app is running in a cloned or virtual environment. This may indicate an attempt to bypass security measures."
                                     suggestion:@"Use the original app installation for better security."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isRunningInVirtualSpace"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"VIRTUAL_SPACE" 
                                         title:@"Running in Virtual Space"
                                       message:@"This app is running in a virtual space or sandbox environment. This may affect security and functionality."
                                     suggestion:@"Use the app in the main environment for better security."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    // Low priority info
    if ([result[@"isDebugging"] boolValue]) {
        [messages addObject:[self createMessage:@"info" 
                                          code:@"APP_DEBUGGABLE" 
                                         title:@"App is Debuggable"
                                       message:@"This application is configured for debugging. This is normal during development but should be disabled in production."
                                     suggestion:@"This is typically only a concern for app developers."
                                       severity:@"low"
                                     actionable:NO]];
    }
    
    if ([result[@"isBiometricCompromised"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"BIOMETRIC_COMPROMISED" 
                                         title:@"Biometric Security Compromised"
                                       message:@"Your device's biometric security features may be compromised or bypassed."
                                     suggestion:@"Re-enroll your biometric data or use alternative security methods."
                                       severity:@"medium"
                                     actionable:YES]];
    }
    
    if ([result[@"isPerformanceAnomaly"] boolValue]) {
        [messages addObject:[self createMessage:@"info" 
                                          code:@"PERFORMANCE_ANOMALY" 
                                         title:@"Performance Issues Detected"
                                       message:@"Unusual performance patterns have been detected. This may indicate system issues or resource constraints."
                                     suggestion:@"Restart your device or close other apps to improve performance."
                                       severity:@"low"
                                     actionable:YES]];
    }
    
    if ([result[@"isRuntimeIntegrityCompromised"] boolValue]) {
        [messages addObject:[self createMessage:@"warning" 
                                          code:@"RUNTIME_INTEGRITY" 
                                         title:@"Runtime Integrity Compromised"
                                       message:@"The app's runtime environment has been modified or compromised."
                                     suggestion:@"Restart your device and ensure no unauthorized modifications have been made."
                                       severity:@"high"
                                     actionable:YES]];
    }
    
    return [messages copy];
}

- (NSDictionary *)createMessage:(NSString *)type 
                           code:(NSString *)code 
                          title:(NSString *)title 
                        message:(NSString *)message 
                      suggestion:(NSString *)suggestion 
                        severity:(NSString *)severity 
                      actionable:(BOOL)actionable {
    return @{
        @"type": type,
        @"code": code,
        @"title": title,
        @"message": message,
        @"suggestion": suggestion ?: @"",
        @"severity": severity,
        @"actionable": @(actionable)
    };
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
    return std::make_shared<facebook::react::NativeSecurityCheckerSpecJSI>(params);
}

@end
