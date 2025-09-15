import SecurityChecker, { type RootDetectionDetails, type SecurityCheckResult, type SecurityCheckConfig } from './NativeSecurityChecker';

/**
 * Detects various security threats and environment issues
 * @param config Optional configuration object to control which checks to run
 * @returns Promise<SecurityCheckResult> - Object containing security check results
 */
export function detectEnvironment(config?: SecurityCheckConfig): Promise<SecurityCheckResult> {
  return SecurityChecker.detectEnvironment(config);
}

/**
 * Creates a default configuration with all checks enabled
 * @returns SecurityCheckConfig - Default configuration
 */
export function createDefaultConfig(): SecurityCheckConfig {
  return {
    // Basic Security Checks
    checkWorkProfile: true,
    checkCloned: true,
    checkSecondaryUser: true,
    checkRooted: true,
    checkEmulator: true,
    checkDebuggable: true,
    checkDeveloperMode: true,
    checkUSBDebugging: true,
    checkVPN: true,
    checkHooked: true,
    checkTampered: true,
    checkVirtualSpace: true,
    checkSuspiciousApps: true,
    checkSandbox: true,
    checkJailbroken: true,
    checkDebugging: true,
    checkSimulator: true,
    
    // Advanced Security Checks
    checkDebuggerAttached: true,
    checkRunningInBackground: true,
    checkScreenRecording: true,
    checkAccessibilityService: true,
    checkProxy: true,
    checkNetworkMonitoring: true,
    checkBiometricCompromised: true,
    checkPerformanceAnomaly: true,
    checkRuntimeIntegrity: true,
    
    // Root Detection Details
    includeRootDetails: true,
    
    // Performance Options
    enableFastMode: false,
    enableDetailedChecks: true,
  };
}

/**
 * Creates a minimal configuration with only essential checks
 * @returns SecurityCheckConfig - Minimal configuration
 */
export function createMinimalConfig(): SecurityCheckConfig {
  return {
    checkRooted: true,
    checkJailbroken: true,
    checkEmulator: true,
    checkSimulator: true,
    checkDebuggable: true,
    checkDebugging: true,
    checkHooked: true,
    checkTampered: true,
    includeRootDetails: false,
    enableFastMode: true,
    enableDetailedChecks: false,
  };
}

/**
 * Creates a comprehensive configuration with all checks enabled
 * @returns SecurityCheckConfig - Comprehensive configuration
 */
export function createComprehensiveConfig(): SecurityCheckConfig {
  return createDefaultConfig();
}



// Re-export types for convenience
export type { SecurityCheckResult, RootDetectionDetails, SecurityCheckConfig, SecurityMessage };
