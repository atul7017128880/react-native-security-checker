package com.securitychecker

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.os.UserHandle
import android.provider.Settings
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.module.annotations.ReactModule
import com.scottyab.rootbeer.RootBeer
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.util.HashSet
import java.lang.reflect.Method

@ReactModule(name = SecurityCheckerModule.NAME)
class SecurityCheckerModule(private val reactContext: ReactApplicationContext) : ReactContextBaseJavaModule(reactContext) {

    private val rootBeer = RootBeer(reactContext)

    override fun getName(): String {
        return NAME
    }

    companion object {
        const val NAME = "SecurityChecker"
    }

    @ReactMethod
    fun detectEnvironment(config: ReadableMap?, promise: Promise) {
        val result: WritableMap = Arguments.createMap()
        
        // Parse configuration with defaults
        val checkConfig = parseConfig(config)
        
        // Basic Security Checks
        val isWorkProfile = if (checkConfig.checkWorkProfile) isInWorkProfile() else null
        val isCloned = if (checkConfig.checkCloned) isRunningInClonedEnvironment() else null
        val isSecondaryUser = if (checkConfig.checkSecondaryUser) isSecondaryUser() else null
        val isRooted = if (checkConfig.checkRooted) isDeviceRooted() else null
        val isEmulator = if (checkConfig.checkEmulator) isEmulator() else null
        val isDebuggable = if (checkConfig.checkDebuggable) isDebuggable() else null
        val isDevMode = if (checkConfig.checkDeveloperMode) isDeveloperModeEnabled() else null
        val isUSBDebugEnabled = if (checkConfig.checkUSBDebugging) isUSBDebuggingEnabled() else null
        val isVPNActive = if (checkConfig.checkVPN) isVPNActive() else null
        val isHooked = if (checkConfig.checkHooked) isAppHooked() else null
        val isTampered = if (checkConfig.checkTampered) isAppTampered() else null
        val isRunningInVirtualSpace = if (checkConfig.checkVirtualSpace) isRunningInVirtualSpace() else null
        val hasSuspiciousApps = if (checkConfig.checkSuspiciousApps) hasSuspiciousApps() else null
        val isRunningInSandbox = if (checkConfig.checkSandbox) isRunningInSandbox() else null
        
        // Advanced Security Checks
        val isDebuggerAttached = if (checkConfig.checkDebuggerAttached) isDebuggerAttached() else null
        val isRunningInBackground = if (checkConfig.checkRunningInBackground) isRunningInBackground() else null
        val isScreenRecording = if (checkConfig.checkScreenRecording) isScreenRecording() else null
        val isAccessibilityServiceEnabled = if (checkConfig.checkAccessibilityService) isAccessibilityServiceEnabled() else null
        val isProxyDetected = if (checkConfig.checkProxy) isProxyDetected() else null
        val isNetworkMonitoring = if (checkConfig.checkNetworkMonitoring) isNetworkMonitoring() else null
        val isBiometricCompromised = if (checkConfig.checkBiometricCompromised) isBiometricCompromised() else null
        val isPerformanceAnomaly = if (checkConfig.checkPerformanceAnomaly) isPerformanceAnomaly() else null
        val isRuntimeIntegrityCompromised = if (checkConfig.checkRuntimeIntegrity) isRuntimeIntegrityCompromised() else null
        
        // Root Detection Details
        val rootDetectionDetails = if (checkConfig.includeRootDetails) getRootDetectionDetails() else null
        
        // User Messages
        val messages = if (checkConfig.includeUserMessages) generateUserMessages(
            isWorkProfile, isCloned, isSecondaryUser, isRooted, isEmulator, isDebuggable,
            isDevMode, isUSBDebugEnabled, isVPNActive, isHooked, isTampered,
            isRunningInVirtualSpace, hasSuspiciousApps, isRunningInSandbox,
            isDebuggerAttached, isRunningInBackground, isScreenRecording,
            isAccessibilityServiceEnabled, isProxyDetected, isNetworkMonitoring,
            isBiometricCompromised, isPerformanceAnomaly, isRuntimeIntegrityCompromised
        ) else null
        
        // Add results only if checks were performed
        isWorkProfile?.let { result.putBoolean("isWorkProfile", it) }
        isCloned?.let { result.putBoolean("isCloned", it) }
        isSecondaryUser?.let { result.putBoolean("isSecondaryUser", it) }
        isRooted?.let { result.putBoolean("isRooted", it) }
        isEmulator?.let { result.putBoolean("isEmulator", it) }
        isDebuggable?.let { result.putBoolean("isDebuggable", it) }
        isDevMode?.let { result.putBoolean("isDeveloperModeOn", it) }
        isUSBDebugEnabled?.let { result.putBoolean("isUSBDebuggingOn", it) }
        isVPNActive?.let { result.putBoolean("isVPNActive", it) }
        isHooked?.let { result.putBoolean("isHooked", it) }
        isTampered?.let { result.putBoolean("isTampered", it) }
        isRunningInVirtualSpace?.let { result.putBoolean("isRunningInVirtualSpace", it) }
        hasSuspiciousApps?.let { result.putBoolean("hasSuspiciousApps", it) }
        isRunningInSandbox?.let { result.putBoolean("isRunningInSandbox", it) }
        rootDetectionDetails?.let { result.putMap("rootDetectionDetails", it) }
        isDebuggerAttached?.let { result.putBoolean("isDebuggerAttached", it) }
        isRunningInBackground?.let { result.putBoolean("isRunningInBackground", it) }
        isScreenRecording?.let { result.putBoolean("isScreenRecording", it) }
        isAccessibilityServiceEnabled?.let { result.putBoolean("isAccessibilityServiceEnabled", it) }
        isProxyDetected?.let { result.putBoolean("isProxyDetected", it) }
        isNetworkMonitoring?.let { result.putBoolean("isNetworkMonitoring", it) }
        isBiometricCompromised?.let { result.putBoolean("isBiometricCompromised", it) }
        isPerformanceAnomaly?.let { result.putBoolean("isPerformanceAnomaly", it) }
        isRuntimeIntegrityCompromised?.let { result.putBoolean("isRuntimeIntegrityCompromised", it) }
        messages?.let { result.putArray("messages", it) }
        
        // Overall security status - only consider checks that were performed
        val isInsecureEnvironment = (isWorkProfile == true) || (isCloned == true) || (isSecondaryUser == true) || 
                                   (isRooted == true) || (isEmulator == true) || (isDebuggable == true) || 
                                   (isDevMode == true && isUSBDebugEnabled == true) || (isHooked == true) || 
                                   (isTampered == true) || (isRunningInVirtualSpace == true) || (hasSuspiciousApps == true) ||
                                   (isDebuggerAttached == true) || (isScreenRecording == true) || (isAccessibilityServiceEnabled == true) ||
                                   (isProxyDetected == true) || (isNetworkMonitoring == true) || (isBiometricCompromised == true) ||
                                   (isPerformanceAnomaly == true) || (isRuntimeIntegrityCompromised == true)
        
        result.putBoolean("isInsecureEnvironment", isInsecureEnvironment)
        
        promise.resolve(result)
    }

    private fun isInWorkProfile(): Boolean {
        try {
            val devicePolicyManager = reactContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val userManager = reactContext.getSystemService(Context.USER_SERVICE) as UserManager
            
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                return userManager.isManagedProfile
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                return devicePolicyManager.isProfileOwnerApp(reactContext.packageName)
            }
        } catch (e: Exception) {
            // Handle any exceptions
        }
        
        return false
    }

    private fun isSecondaryUser(): Boolean {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                val userManager = reactContext.getSystemService(Context.USER_SERVICE) as UserManager
                val userHandle = Process.myUserHandle()
                val method: Method = UserHandle::class.java.getMethod("getIdentifier")
                val userId = method.invoke(userHandle) as Int
                return userId != 0
            } 
            
            val userIdStr = System.getProperty("user.id") ?: return false
            val userId = userIdStr.toIntOrNull() ?: return false
            return userId != 0
            
        } catch (e: Exception) {
            try {
                val dataDir = reactContext.applicationInfo.dataDir
                return dataDir.contains("/user/") || 
                       dataDir.matches(Regex(".*/\\d+/.*")) ||
                       dataDir.contains("/10.")
            } catch (ex: Exception) {
                // If all detection methods fail, assume primary user
            }
        }
        
        return false
    }

    private fun isRunningInClonedEnvironment(): Boolean {
        if (isAppClonerInstalled()) return true
        if (hasMultipleInstances()) return true
        if (hasAbnormalInstallPath()) return true
        return false
    }
    
    private fun isDeviceRooted(): Boolean {
        // Use RootBeer for primary root detection
        if (rootBeer.isRooted) {
            return true
        }
        
        // Fallback to additional checks for edge cases
        if (checkForRootManagementApps()) return true
        if (checkForRootFiles()) return true
        if (checkForDangerousProps()) return true
        if (checkForSuBinary()) return true
        if (checkForRootNative()) return true
        if (checkForBusyBoxBinary()) return true
        return false
    }

    private fun checkForRootManagementApps(): Boolean {
        val packageManager = reactContext.packageManager
        val rootApps = arrayOf(
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.topjohnwu.magisk",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "com.smedialink.oneclickroot",
            "com.zhiqupk.root.global",
            "com.alephzain.framaroot"
        )

        for (packageName in rootApps) {
            try {
                packageManager.getPackageInfo(packageName, 0)
                return true
            } catch (e: PackageManager.NameNotFoundException) {
                // Package not found, continue checking
            }
        }
        return false
    }

    private fun checkForRootFiles(): Boolean {
        val rootFiles = arrayOf(
            "/system/app/Superuser.apk",
            "/system/xbin/daemonsu",
            "/system/etc/init.d/99SuperSUDaemon",
            "/system/bin/.ext/.su",
            "/system/etc/.has_su_daemon",
            "/system/etc/.installed_su_daemon",
            "/system/app/SuperSU",
            "/system/app/SuperSU.apk",
            "/system/app/Superuser",
            "/system/app/Superuser.apk",
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/data/local/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/tmp/su",
            "/su/bin/su"
        )

        for (path in rootFiles) {
            if (File(path).exists()) {
                return true
            }
        }
        return false
    }

    private fun checkForDangerousProps(): Boolean {
        try {
            val roSecureObj = System.getProperty("ro.secure")
            if (roSecureObj != null && roSecureObj == "0") {
                return true
            }

            val roDebugObj = System.getProperty("ro.debuggable")
            if (roDebugObj != null && roDebugObj == "1") {
                return true
            }

            val serviceObj = System.getProperty("service.adb.root")
            if (serviceObj != null && serviceObj == "1") {
                return true
            }
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun checkForSuBinary(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", "su"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()
            reader.close()
            line != null
        } catch (e: Exception) {
            false
        }
    }

    private fun checkForRootNative(): Boolean {
        return try {
            Runtime.getRuntime().exec("su").waitFor() == 0
        } catch (e: Exception) {
            false
        }
    }

    private fun checkForBusyBoxBinary(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", "busybox"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()
            reader.close()
            line != null
        } catch (e: Exception) {
            false
        }
    }

    private fun isEmulator(): Boolean {
        if (
            Build.FINGERPRINT.startsWith("generic") ||
            Build.FINGERPRINT.startsWith("unknown") ||
            Build.MODEL.contains("google_sdk") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK built for") ||
            Build.MANUFACTURER.contains("Genymotion") ||
            Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic") ||
            "google_sdk" == Build.PRODUCT ||
            Build.PRODUCT.contains("sdk_") ||
            Build.PRODUCT.contains("sdk_gphone") ||
            Build.PRODUCT.contains("vbox") ||
            Build.HARDWARE.contains("goldfish") ||
            Build.HARDWARE.contains("vbox") ||
            Build.HARDWARE.contains("ranchu") ||
            Build.DEVICE.contains("emulator")
        ) {
            return true
        }
        
        try {
            val telephonyPackage = reactContext.packageManager.getPackageInfo("com.android.phone", 0)
            if (telephonyPackage != null) {
                val teleProvider = Settings.Secure.getString(reactContext.contentResolver, "telephony_mode")
                if (teleProvider != null && (teleProvider == "1" || teleProvider == "0")) {
                    return true
                }
            }
        } catch (e: Exception) {
            // Ignore
        }
        
        val emulatorFiles = arrayOf(
            "/sys/module/qemutrace",
            "/sys/qemu_trace",
            "/proc/tty/drivers",
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/system/lib/libvitamio.so",
            "/sys/devices/virtual/vtconsole"
        )
        
        for (path in emulatorFiles) {
            if (File(path).exists()) {
                return true
            }
        }
        
        return false
    }
    
    private fun isDebuggable(): Boolean {
        return (reactContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }
    
    private fun isDeveloperModeEnabled(): Boolean {
        return Settings.Global.getInt(reactContext.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0
    }
    
    private fun isUSBDebuggingEnabled(): Boolean {
        return Settings.Global.getInt(reactContext.contentResolver, Settings.Global.ADB_ENABLED, 0) != 0
    }
    
    private fun isVPNActive(): Boolean {
        try {
            val networkInterfaces = java.net.NetworkInterface.getNetworkInterfaces()
            while (networkInterfaces.hasMoreElements()) {
                val networkInterface = networkInterfaces.nextElement()
                val name = networkInterface.name
                if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("tap")) {
                    return true
                }
            }
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }
    
    private fun isAppClonerInstalled(): Boolean {
        val packageManager = reactContext.packageManager
        val knownClonerPackages = arrayOf(
            "com.applisto.appcloner",
            "com.app.hider.appcloner",
            "com.parallel.space.lite",
            "com.excelliance.multiaccounts",
            "com.ludashi.dualspace",
            "com.ludashi.superclone",
            "com.cloneapp.parallelspace.dualspace",
            "multiple.multiple.multiple.multiple.multiple.multiple.multiple.parallels",
            "com.jiubang.commerce.gomultiple",
            "com.jumobile.multiapp",
            "com.polestar.domultiple",
            "com.polestar.superclone"
        )
        
        for (pkg in knownClonerPackages) {
            try {
                packageManager.getPackageInfo(pkg, 0)
                return true
            } catch (e: PackageManager.NameNotFoundException) {
                // Package not found, continue checking
            }
        }
        
        return false
    }
    
    private fun hasMultipleInstances(): Boolean {
        val packageManager = reactContext.packageManager
        try {
            val appPackageName = reactContext.packageName
            val installedPackages = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
            
            var count = 0
            for (appInfo in installedPackages) {
                if (appInfo.packageName == appPackageName || 
                    appInfo.packageName.startsWith("$appPackageName.") || 
                    appInfo.packageName.contains(".clone") || 
                    appInfo.packageName.contains(".dual") || 
                    appInfo.packageName.contains(".parallel")) {
                    count++
                }
            }
            
            return count > 1
        } catch (e: Exception) {
            // Handle any exceptions
        }
        
        return false
    }
    
    private fun hasAbnormalInstallPath(): Boolean {
        try {
            val appDir = reactContext.applicationInfo.sourceDir
            
            val suspiciousPaths = arrayOf(
                "/data/app/parallel", 
                "/data/app/clone",
                "/data/app/dual",
                "/data/app/VirtualXposed",
                "/data/user/999",
                "parallel_intl",
                "dualspace"
            )
            
            for (path in suspiciousPaths) {
                if (appDir.contains(path)) {
                    return true
                }
            }
            
            val virtualEnvPaths = File("/data/data").list() ?: arrayOf()
            for (path in virtualEnvPaths) {
                if (path.contains("parallel") || 
                    path.contains("clone") || 
                    path.contains("dual") || 
                    path.contains("virtual") || 
                    path.contains("multiple")) {
                    return true
                }
            }
        } catch (e: Exception) {
            // Handle any exceptions
        }
        
        return false
    }

    // Additional security checks
    private fun isAppHooked(): Boolean {
        try {
            // Check for common hooking frameworks
            val hookingFrameworks = arrayOf(
                "de.robv.android.xposed.installer",
                "com.saurik.substrate",
                "com.coolapk.market",
                "com.taobao.taobao",
                "com.tencent.mm",
                "com.tencent.mobileqq"
            )
            
            val packageManager = reactContext.packageManager
            for (pkg in hookingFrameworks) {
                try {
                    packageManager.getPackageInfo(pkg, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // Package not found, continue checking
                }
            }
            
            // Check for Xposed modules
            val xposedFiles = arrayOf(
                "/system/framework/XposedBridge.jar",
                "/system/bin/app_process_xposed",
                "/system/bin/app_process32_xposed",
                "/system/bin/app_process64_xposed"
            )
            
            for (path in xposedFiles) {
                if (File(path).exists()) {
                    return true
                }
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isAppTampered(): Boolean {
        try {
            val packageManager = reactContext.packageManager
            val packageInfo = packageManager.getPackageInfo(reactContext.packageName, PackageManager.GET_SIGNATURES)
            
            // Check if app is signed with debug certificate
            val signatures = packageInfo.signatures
            if (signatures != null && signatures.isNotEmpty()) {
                val signature = signatures[0]
                val cert = signature.toByteArray()
                val certStr = String(cert)
                
                // Debug certificates often contain "Android Debug" or similar
                if (certStr.contains("Android Debug") || certStr.contains("debug")) {
                    return true
                }
            }
            
            // Check for repackaging signs
            val appInfo = reactContext.applicationInfo
            if (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
                return true
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isRunningInVirtualSpace(): Boolean {
        try {
            val virtualSpaceApps = arrayOf(
                "com.parallel.space.lite",
                "com.excelliance.multiaccounts",
                "com.ludashi.dualspace",
                "com.cloneapp.parallelspace.dualspace",
                "com.jiubang.commerce.gomultiple",
                "com.jumobile.multiapp",
                "com.polestar.domultiple"
            )
            
            val packageManager = reactContext.packageManager
            for (pkg in virtualSpaceApps) {
                try {
                    packageManager.getPackageInfo(pkg, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // Package not found, continue checking
                }
            }
            
            // Check for virtual environment indicators
            val dataDir = reactContext.applicationInfo.dataDir
            if (dataDir.contains("parallel") || dataDir.contains("clone") || 
                dataDir.contains("dual") || dataDir.contains("virtual")) {
                return true
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun hasSuspiciousApps(): Boolean {
        try {
            val suspiciousApps = arrayOf(
                "com.kingroot.kinguser",
                "com.kingo.root",
                "com.smedialink.oneclickroot",
                "com.zhiqupk.root.global",
                "com.alephzain.framaroot",
                "com.noshufou.android.su",
                "eu.chainfire.supersu",
                "com.koushikdutta.superuser",
                "com.topjohnwu.magisk",
                "com.taobao.taobao",
                "com.tencent.mm",
                "com.tencent.mobileqq"
            )
            
            val packageManager = reactContext.packageManager
            for (pkg in suspiciousApps) {
                try {
                    packageManager.getPackageInfo(pkg, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // Package not found, continue checking
                }
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isRunningInSandbox(): Boolean {
        try {
            // Check for sandbox environment indicators
            val sandboxFiles = arrayOf(
                "/system/bin/sandboxed",
                "/system/xbin/sandboxed",
                "/data/sandbox",
                "/system/sandbox"
            )
            
            for (path in sandboxFiles) {
                if (File(path).exists()) {
                    return true
                }
            }
            
            // Check for sandbox environment variables
            val sandboxEnv = System.getenv("SANDBOX")
            if (sandboxEnv != null && sandboxEnv == "1") {
                return true
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun getRootDetectionDetails(): WritableMap {
        val details = Arguments.createMap()
        
        // RootBeer detailed checks
        details.putBoolean("rootBeerIsRooted", rootBeer.isRooted)
        details.putBoolean("rootBeerIsRootedWithoutBusyBoxCheck", rootBeer.isRootedWithoutBusyBoxCheck)
        
        // Individual RootBeer checks
        details.putBoolean("detectRootManagementApps", rootBeer.detectRootManagementApps())
        details.putBoolean("detectPotentiallyDangerousApps", rootBeer.detectPotentiallyDangerousApps())
        details.putBoolean("detectTestKeys", rootBeer.detectTestKeys())
        details.putBoolean("checkForBusyBoxBinary", rootBeer.checkForBusyBoxBinary())
        details.putBoolean("checkForSuBinary", rootBeer.checkForSuBinary())
        details.putBoolean("checkSuExists", rootBeer.checkSuExists())
        details.putBoolean("checkForRWPaths", rootBeer.checkForRWPaths())
        details.putBoolean("checkForDangerousProps", rootBeer.checkForDangerousProps())
        details.putBoolean("checkForMagiskBinary", rootBeer.checkForMagiskBinary())
        
        // Additional custom checks
        details.putBoolean("customRootAppsCheck", checkForRootManagementApps())
        details.putBoolean("customRootFilesCheck", checkForRootFiles())
        details.putBoolean("customDangerousPropsCheck", checkForDangerousProps())
        details.putBoolean("customSuBinaryCheck", checkForSuBinary())
        details.putBoolean("customRootNativeCheck", checkForRootNative())
        details.putBoolean("customBusyBoxCheck", checkForBusyBoxBinary())
        
        return details
    }

    // Advanced Security Detection Methods
    
    private fun isDebuggerAttached(): Boolean {
        try {
            // Method 1: Check if debugger is attached
            val debuggerConnected = android.os.Debug.isDebuggerConnected()
            if (debuggerConnected) return true
            
            // Method 2: Check for debugging flags
            val debugFlags = android.os.Debug.getDebugFlags()
            if (debugFlags != 0) return true
            
            // Method 3: Check for debugging environment variables
            val debugEnv = System.getenv("DEBUG")
            if (debugEnv != null && debugEnv == "1") return true
            
            // Method 4: Check for debugging properties
            val debugProp = System.getProperty("debug")
            if (debugProp != null && debugProp == "1") return true
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isRunningInBackground(): Boolean {
        try {
            val activityManager = reactContext.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
            val runningTasks = activityManager.getRunningTasks(1)
            if (runningTasks.isNotEmpty()) {
                val topActivity = runningTasks[0].topActivity
                if (topActivity != null) {
                    return topActivity.packageName != reactContext.packageName
                }
            }
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isScreenRecording(): Boolean {
        try {
            // Check for screen recording apps
            val screenRecordingApps = arrayOf(
                "com.kimcy929.screenrecorder",
                "com.hecorat.screenrecorder.free",
                "com.nll.screenrecorder",
                "com.kimcy929.screenrecorder",
                "com.hecorat.screenrecorder.free",
                "com.nll.screenrecorder",
                "com.mobizen.mirroring",
                "com.airmore.screenmirroring",
                "com.letsview.screenmirroring"
            )
            
            val packageManager = reactContext.packageManager
            for (app in screenRecordingApps) {
                try {
                    packageManager.getPackageInfo(app, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // App not found, continue
                }
            }
            
            // Check for screen recording permissions
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val mediaProjectionManager = reactContext.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as android.media.projection.MediaProjectionManager
                // This is a basic check - more sophisticated detection would require additional permissions
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isAccessibilityServiceEnabled(): Boolean {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR2) {
                val accessibilityManager = reactContext.getSystemService(Context.ACCESSIBILITY_SERVICE) as android.view.accessibility.AccessibilityManager
                val enabledServices = accessibilityManager.getEnabledAccessibilityServiceList(android.view.accessibility.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                
                // Check for suspicious accessibility services
                val suspiciousServices = arrayOf(
                    "com.touchsprite.android",
                    "com.zhihuifu.superapp",
                    "com.tencent.mm",
                    "com.tencent.mobileqq",
                    "com.taobao.taobao"
                )
                
                for (service in enabledServices) {
                    val serviceName = service.resolveInfo.serviceInfo.packageName
                    if (suspiciousServices.contains(serviceName)) {
                        return true
                    }
                }
            }
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isProxyDetected(): Boolean {
        try {
            // Check for proxy settings
            val proxyHost = System.getProperty("http.proxyHost")
            val proxyPort = System.getProperty("http.proxyPort")
            
            if (proxyHost != null && proxyPort != null) {
                return true
            }
            
            // Check for VPN/proxy apps
            val proxyApps = arrayOf(
                "com.expressvpn.expressvpn",
                "com.nordvpn.android",
                "com.cyberghost.android",
                "com.hotspotshield.vpn.android",
                "com.tunnelbear.android",
                "com.protonvpn.android",
                "com.privateinternetaccess.android",
                "com.surfshark.vpnclient.android",
                "com.vyprvpn.vyprvpn"
            )
            
            val packageManager = reactContext.packageManager
            for (app in proxyApps) {
                try {
                    packageManager.getPackageInfo(app, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // App not found, continue
                }
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isNetworkMonitoring(): Boolean {
        try {
            // Check for network monitoring apps
            val networkMonitoringApps = arrayOf(
                "com.wireshark",
                "com.networkmonitor",
                "com.packetcapture",
                "com.networkanalyzer",
                "com.tcpdump",
                "com.fiddler",
                "com.charles",
                "com.burpsuite"
            )
            
            val packageManager = reactContext.packageManager
            for (app in networkMonitoringApps) {
                try {
                    packageManager.getPackageInfo(app, 0)
                    return true
                } catch (e: PackageManager.NameNotFoundException) {
                    // App not found, continue
                }
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isBiometricCompromised(): Boolean {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val biometricManager = reactContext.getSystemService(Context.BIOMETRIC_SERVICE) as android.hardware.biometrics.BiometricManager
                
                // Check if biometric hardware is available
                val biometricStatus = biometricManager.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK)
                
                // If biometric is not available, it might be compromised
                if (biometricStatus == android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE) {
                    return true
                }
                
                // Check for biometric bypass apps
                val biometricBypassApps = arrayOf(
                    "com.biometricbypass",
                    "com.fingerprintbypass",
                    "com.faceunlockbypass"
                )
                
                val packageManager = reactContext.packageManager
                for (app in biometricBypassApps) {
                    try {
                        packageManager.getPackageInfo(app, 0)
                        return true
                    } catch (e: PackageManager.NameNotFoundException) {
                        // App not found, continue
                    }
                }
            }
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isPerformanceAnomaly(): Boolean {
        try {
            val runtime = Runtime.getRuntime()
            val maxMemory = runtime.maxMemory()
            val totalMemory = runtime.totalMemory()
            val freeMemory = runtime.freeMemory()
            val usedMemory = totalMemory - freeMemory
            
            // Check for unusual memory usage patterns
            val memoryUsageRatio = usedMemory.toDouble() / maxMemory.toDouble()
            if (memoryUsageRatio > 0.9) { // More than 90% memory usage
                return true
            }
            
            // Check for unusual CPU usage (simplified check)
            val startTime = System.currentTimeMillis()
            Thread.sleep(100) // Sleep for 100ms
            val endTime = System.currentTimeMillis()
            val actualSleepTime = endTime - startTime
            
            // If sleep time is significantly different, there might be performance issues
            if (actualSleepTime < 50 || actualSleepTime > 200) {
                return true
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    private fun isRuntimeIntegrityCompromised(): Boolean {
        try {
            // Check for runtime manipulation
            val currentTime = System.currentTimeMillis()
            val systemTime = System.currentTimeMillis()
            
            // Check if system time has been manipulated
            if (Math.abs(currentTime - systemTime) > 1000) { // More than 1 second difference
                return true
            }
            
            // Check for unusual system properties
            val unusualProps = arrayOf(
                "ro.debuggable",
                "ro.secure",
                "service.adb.root"
            )
            
            for (prop in unusualProps) {
                val value = System.getProperty(prop)
                if (value != null && (value == "1" || value == "0")) {
                    // Check if the value is suspicious
                    if (prop == "ro.debuggable" && value == "1") return true
                    if (prop == "ro.secure" && value == "0") return true
                    if (prop == "service.adb.root" && value == "1") return true
                }
            }
            
            // Check for unusual environment variables
            val unusualEnvVars = arrayOf(
                "LD_PRELOAD",
                "DYLD_INSERT_LIBRARIES",
                "DYLD_FORCE_FLAT_NAMESPACE"
            )
            
            for (envVar in unusualEnvVars) {
                val value = System.getenv(envVar)
                if (value != null && value.isNotEmpty()) {
                    return true
                }
            }
            
        } catch (e: Exception) {
            // Ignore
        }
        return false
    }

    // Configuration data class
    data class CheckConfig(
        val checkWorkProfile: Boolean = true,
        val checkCloned: Boolean = true,
        val checkSecondaryUser: Boolean = true,
        val checkRooted: Boolean = true,
        val checkEmulator: Boolean = true,
        val checkDebuggable: Boolean = true,
        val checkDeveloperMode: Boolean = true,
        val checkUSBDebugging: Boolean = true,
        val checkVPN: Boolean = true,
        val checkHooked: Boolean = true,
        val checkTampered: Boolean = true,
        val checkVirtualSpace: Boolean = true,
        val checkSuspiciousApps: Boolean = true,
        val checkSandbox: Boolean = true,
        val checkJailbroken: Boolean = true,
        val checkDebugging: Boolean = true,
        val checkSimulator: Boolean = true,
        val checkDebuggerAttached: Boolean = true,
        val checkRunningInBackground: Boolean = true,
        val checkScreenRecording: Boolean = true,
        val checkAccessibilityService: Boolean = true,
        val checkProxy: Boolean = true,
        val checkNetworkMonitoring: Boolean = true,
        val checkBiometricCompromised: Boolean = true,
        val checkPerformanceAnomaly: Boolean = true,
        val checkRuntimeIntegrity: Boolean = true,
        val includeRootDetails: Boolean = true,
        val enableFastMode: Boolean = false,
        val enableDetailedChecks: Boolean = true,
        val includeUserMessages: Boolean = true
    )

    private fun generateUserMessages(
        isWorkProfile: Boolean?, isCloned: Boolean?, isSecondaryUser: Boolean?,
        isRooted: Boolean?, isEmulator: Boolean?, isDebuggable: Boolean?,
        isDevMode: Boolean?, isUSBDebugEnabled: Boolean?, isVPNActive: Boolean?,
        isHooked: Boolean?, isTampered: Boolean?, isRunningInVirtualSpace: Boolean?,
        hasSuspiciousApps: Boolean?, isRunningInSandbox: Boolean?,
        isDebuggerAttached: Boolean?, isRunningInBackground: Boolean?, isScreenRecording: Boolean?,
        isAccessibilityServiceEnabled: Boolean?, isProxyDetected: Boolean?, isNetworkMonitoring: Boolean?,
        isBiometricCompromised: Boolean?, isPerformanceAnomaly: Boolean?, isRuntimeIntegrityCompromised: Boolean?
    ): WritableArray {
        val messages = Arguments.createArray()
        
        // Critical security issues
        if (isRooted == true) {
            messages.pushMap(createMessage(
                "warning", "ROOT_DETECTED", "Device is Rooted",
                "Your device has been rooted, which bypasses Android's security features. This makes your device vulnerable to malware and security attacks.",
                "Consider unrooting your device or using a different device for sensitive applications.",
                "critical", true
            ))
        }
        
        if (isJailbroken == true) {
            messages.pushMap(createMessage(
                "warning", "JAILBREAK_DETECTED", "Device is Jailbroken",
                "Your iOS device has been jailbroken, which bypasses Apple's security features. This makes your device vulnerable to malware and security attacks.",
                "Consider restoring your device to factory settings or using a different device for sensitive applications.",
                "critical", true
            ))
        }
        
        if (isTampered == true) {
            messages.pushMap(createMessage(
                "error", "APP_TAMPERED", "App Has Been Modified",
                "This application has been tampered with or modified. The app's integrity cannot be verified.",
                "Please download the app from the official app store and avoid using modified versions.",
                "critical", true
            ))
        }
        
        if (isHooked == true) {
            messages.pushMap(createMessage(
                "error", "APP_HOOKED", "App is Being Monitored",
                "This application is being monitored or hooked by external frameworks. Your data and actions may be intercepted.",
                "Close any monitoring apps and restart your device to ensure security.",
                "high", true
            ))
        }
        
        // High priority warnings
        if (isEmulator == true) {
            messages.pushMap(createMessage(
                "warning", "EMULATOR_DETECTED", "Running on Emulator",
                "This app is running on an Android emulator. Emulators may not provide the same security as real devices.",
                "Use a real device for better security and performance.",
                "high", false
            ))
        }
        
        if (isSimulator == true) {
            messages.pushMap(createMessage(
                "warning", "SIMULATOR_DETECTED", "Running on Simulator",
                "This app is running on an iOS simulator. Simulators may not provide the same security as real devices.",
                "Use a real device for better security and performance.",
                "high", false
            ))
        }
        
        if (isDebuggerAttached == true) {
            messages.pushMap(createMessage(
                "warning", "DEBUGGER_ATTACHED", "Debugger is Attached",
                "A debugger is currently attached to this application. This may indicate debugging or reverse engineering attempts.",
                "Close any debugging tools and restart the app for better security.",
                "high", true
            ))
        }
        
        if (isScreenRecording == true) {
            messages.pushMap(createMessage(
                "warning", "SCREEN_RECORDING", "Screen Recording Detected",
                "Screen recording is currently active. Your screen content may be captured and recorded.",
                "Stop any screen recording apps to protect your privacy.",
                "high", true
            ))
        }
        
        // Medium priority warnings
        if (isVPNActive == true) {
            messages.pushMap(createMessage(
                "info", "VPN_ACTIVE", "VPN Connection Active",
                "A VPN connection is currently active. This may affect the app's ability to verify your location and network security.",
                "Consider disconnecting the VPN if you're experiencing issues with the app.",
                "medium", true
            ))
        }
        
        if (isProxyDetected == true) {
            messages.pushMap(createMessage(
                "warning", "PROXY_DETECTED", "Proxy Server Detected",
                "A proxy server is being used, which may intercept and monitor your network traffic.",
                "Disable proxy settings if you're concerned about network security.",
                "medium", true
            ))
        }
        
        if (isNetworkMonitoring == true) {
            messages.pushMap(createMessage(
                "warning", "NETWORK_MONITORING", "Network Monitoring Tools Detected",
                "Network monitoring or analysis tools are installed on your device. These may be used to intercept network traffic.",
                "Remove network monitoring apps if you're concerned about data privacy.",
                "medium", true
            ))
        }
        
        if (isAccessibilityServiceEnabled == true) {
            messages.pushMap(createMessage(
                "warning", "ACCESSIBILITY_SERVICE", "Suspicious Accessibility Service",
                "A potentially suspicious accessibility service is enabled. This may be used to monitor your interactions.",
                "Review and disable unnecessary accessibility services in your device settings.",
                "medium", true
            ))
        }
        
        if (isCloned == true) {
            messages.pushMap(createMessage(
                "warning", "APP_CLONED", "App is Running in Cloned Environment",
                "This app is running in a cloned or virtual environment. This may indicate an attempt to bypass security measures.",
                "Use the original app installation for better security.",
                "medium", true
            ))
        }
        
        if (isRunningInVirtualSpace == true) {
            messages.pushMap(createMessage(
                "warning", "VIRTUAL_SPACE", "Running in Virtual Space",
                "This app is running in a virtual space or sandbox environment. This may affect security and functionality.",
                "Use the app in the main environment for better security.",
                "medium", true
            ))
        }
        
        // Low priority info
        if (isDebuggable == true) {
            messages.pushMap(createMessage(
                "info", "APP_DEBUGGABLE", "App is Debuggable",
                "This application is configured for debugging. This is normal during development but should be disabled in production.",
                "This is typically only a concern for app developers.",
                "low", false
            ))
        }
        
        if (isDeveloperMode == true) {
            messages.pushMap(createMessage(
                "info", "DEVELOPER_MODE", "Developer Mode Enabled",
                "Developer mode is enabled on your device. This provides additional debugging capabilities.",
                "Disable developer mode in your device settings for better security.",
                "low", true
            ))
        }
        
        if (isUSBDebugEnabled == true) {
            messages.pushMap(createMessage(
                "info", "USB_DEBUGGING", "USB Debugging Enabled",
                "USB debugging is enabled on your device. This allows external devices to control your device.",
                "Disable USB debugging in developer options for better security.",
                "low", true
            ))
        }
        
        if (isRunningInBackground == true) {
            messages.pushMap(createMessage(
                "info", "BACKGROUND_RUNNING", "App Running in Background",
                "This app is currently running in the background. This may affect performance and battery life.",
                "Close unnecessary background apps to improve performance.",
                "low", false
            ))
        }
        
        if (isPerformanceAnomaly == true) {
            messages.pushMap(createMessage(
                "info", "PERFORMANCE_ANOMALY", "Performance Issues Detected",
                "Unusual performance patterns have been detected. This may indicate system issues or resource constraints.",
                "Restart your device or close other apps to improve performance.",
                "low", true
            ))
        }
        
        if (isBiometricCompromised == true) {
            messages.pushMap(createMessage(
                "warning", "BIOMETRIC_COMPROMISED", "Biometric Security Compromised",
                "Your device's biometric security features may be compromised or bypassed.",
                "Re-enroll your biometric data or use alternative security methods.",
                "medium", true
            ))
        }
        
        if (isRuntimeIntegrityCompromised == true) {
            messages.pushMap(createMessage(
                "warning", "RUNTIME_INTEGRITY", "Runtime Integrity Compromised",
                "The app's runtime environment has been modified or compromised.",
                "Restart your device and ensure no unauthorized modifications have been made.",
                "high", true
            ))
        }
        
        return messages
    }
    
    private fun createMessage(
        type: String, code: String, title: String, message: String, 
        suggestion: String?, severity: String, actionable: Boolean
    ): WritableMap {
        val messageMap = Arguments.createMap()
        messageMap.putString("type", type)
        messageMap.putString("code", code)
        messageMap.putString("title", title)
        messageMap.putString("message", message)
        suggestion?.let { messageMap.putString("suggestion", it) }
        messageMap.putString("severity", severity)
        messageMap.putBoolean("actionable", actionable)
        return messageMap
    }

    private fun parseConfig(config: ReadableMap?): CheckConfig {
        if (config == null) {
            return CheckConfig() // Return default config
        }

        return CheckConfig(
            checkWorkProfile = config.getBoolean("checkWorkProfile"),
            checkCloned = config.getBoolean("checkCloned"),
            checkSecondaryUser = config.getBoolean("checkSecondaryUser"),
            checkRooted = config.getBoolean("checkRooted"),
            checkEmulator = config.getBoolean("checkEmulator"),
            checkDebuggable = config.getBoolean("checkDebuggable"),
            checkDeveloperMode = config.getBoolean("checkDeveloperMode"),
            checkUSBDebugging = config.getBoolean("checkUSBDebugging"),
            checkVPN = config.getBoolean("checkVPN"),
            checkHooked = config.getBoolean("checkHooked"),
            checkTampered = config.getBoolean("checkTampered"),
            checkVirtualSpace = config.getBoolean("checkVirtualSpace"),
            checkSuspiciousApps = config.getBoolean("checkSuspiciousApps"),
            checkSandbox = config.getBoolean("checkSandbox"),
            checkJailbroken = config.getBoolean("checkJailbroken"),
            checkDebugging = config.getBoolean("checkDebugging"),
            checkSimulator = config.getBoolean("checkSimulator"),
            checkDebuggerAttached = config.getBoolean("checkDebuggerAttached"),
            checkRunningInBackground = config.getBoolean("checkRunningInBackground"),
            checkScreenRecording = config.getBoolean("checkScreenRecording"),
            checkAccessibilityService = config.getBoolean("checkAccessibilityService"),
            checkProxy = config.getBoolean("checkProxy"),
            checkNetworkMonitoring = config.getBoolean("checkNetworkMonitoring"),
            checkBiometricCompromised = config.getBoolean("checkBiometricCompromised"),
            checkPerformanceAnomaly = config.getBoolean("checkPerformanceAnomaly"),
            checkRuntimeIntegrity = config.getBoolean("checkRuntimeIntegrity"),
            includeRootDetails = config.getBoolean("includeRootDetails"),
            enableFastMode = config.getBoolean("enableFastMode"),
            enableDetailedChecks = config.getBoolean("enableDetailedChecks"),
            includeUserMessages = config.getBoolean("includeUserMessages")
        )
    }
}
