import React, { useState, useEffect } from 'react';
import { Text, View, StyleSheet, ScrollView, TouchableOpacity, Alert } from 'react-native';
import { 
  detectEnvironment, 
  SecurityCheckResult, 
  RootDetectionDetails, 
  SecurityCheckConfig,
  SecurityMessage,
  createDefaultConfig,
  createMinimalConfig,
  createComprehensiveConfig
} from 'react-native-security-checker';

export default function App() {
  const [securityResult, setSecurityResult] = useState<SecurityCheckResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [currentConfig, setCurrentConfig] = useState<SecurityCheckConfig>(createDefaultConfig());

  const runSecurityCheck = async (config?: SecurityCheckConfig) => {
    setLoading(true);
    try {
      const result = await detectEnvironment(config);
      setSecurityResult(result);
    } catch (error) {
      Alert.alert('Error', 'Failed to run security check');
      console.error('Security check error:', error);
    } finally {
      setLoading(false);
    }
  };

  const runWithMinimalConfig = () => {
    const config = createMinimalConfig();
    setCurrentConfig(config);
    runSecurityCheck(config);
  };

  const runWithDefaultConfig = () => {
    const config = createDefaultConfig();
    setCurrentConfig(config);
    runSecurityCheck(config);
  };

  const runWithComprehensiveConfig = () => {
    const config = createComprehensiveConfig();
    setCurrentConfig(config);
    runSecurityCheck(config);
  };

  const renderMessage = (message: SecurityMessage, index: number) => {
    const getSeverityColor = (severity: string) => {
      switch (severity) {
        case 'critical': return '#f44336';
        case 'high': return '#ff9800';
        case 'medium': return '#ffc107';
        case 'low': return '#4caf50';
        default: return '#9e9e9e';
      }
    };

    const getTypeIcon = (type: string) => {
      switch (type) {
        case 'error': return '❌';
        case 'warning': return '⚠️';
        case 'info': return 'ℹ️';
        default: return '📝';
      }
    };

    return (
      <View key={index} style={[styles.messageItem, { borderLeftColor: getSeverityColor(message.severity) }]}>
        <View style={styles.messageHeader}>
          <Text style={styles.messageIcon}>{getTypeIcon(message.type)}</Text>
          <Text style={styles.messageTitle}>{message.title}</Text>
          <Text style={[styles.messageSeverity, { color: getSeverityColor(message.severity) }]}>
            {message.severity.toUpperCase()}
          </Text>
        </View>
        <Text style={styles.messageText}>{message.message}</Text>
        {message.suggestion && (
          <Text style={styles.messageSuggestion}>💡 {message.suggestion}</Text>
        )}
        {message.actionable && (
          <Text style={styles.messageActionable}>✅ Actionable</Text>
        )}
      </View>
    );
  };

  const runCustomConfig = () => {
    const config: SecurityCheckConfig = {
      checkRooted: true,
      checkJailbroken: true,
      checkEmulator: true,
      checkSimulator: true,
      checkHooked: true,
      checkTampered: true,
      checkScreenRecording: true,
      checkProxy: true,
      includeRootDetails: true,
      enableFastMode: false,
      enableDetailedChecks: true,
    };
    setCurrentConfig(config);
    runSecurityCheck(config);
  };

  useEffect(() => {
    runSecurityCheck(createDefaultConfig());
  }, []);

  const getStatusColor = (value: boolean | undefined) => {
    if (value === undefined) return '#666';
    return value ? '#ff4444' : '#44ff44';
  };

  const getStatusText = (value: boolean | undefined) => {
    if (value === undefined) return 'Unknown';
    return value ? 'Detected' : 'Safe';
  };

  const renderSecurityItem = (label: string, value: boolean | undefined, description?: string) => (
    <View style={styles.securityItem} key={label}>
      <View style={styles.securityItemHeader}>
        <Text style={styles.securityLabel}>{label}</Text>
        <View style={[styles.statusBadge, { backgroundColor: getStatusColor(value) }]}>
          <Text style={styles.statusText}>{getStatusText(value)}</Text>
        </View>
      </View>
      {description && <Text style={styles.description}>{description}</Text>}
    </View>
  );

  return (
    <ScrollView style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.title}>Security Checker</Text>
        <Text style={styles.subtitle}>Comprehensive security threat detection</Text>
      </View>

      <View style={styles.configButtons}>
        <TouchableOpacity style={styles.configButton} onPress={runWithMinimalConfig} disabled={loading}>
          <Text style={styles.configButtonText}>Minimal</Text>
        </TouchableOpacity>
        <TouchableOpacity style={styles.configButton} onPress={runWithDefaultConfig} disabled={loading}>
          <Text style={styles.configButtonText}>Default</Text>
        </TouchableOpacity>
        <TouchableOpacity style={styles.configButton} onPress={runWithComprehensiveConfig} disabled={loading}>
          <Text style={styles.configButtonText}>Full</Text>
        </TouchableOpacity>
        <TouchableOpacity style={styles.configButton} onPress={runCustomConfig} disabled={loading}>
          <Text style={styles.configButtonText}>Custom</Text>
        </TouchableOpacity>
      </View>

      <TouchableOpacity style={styles.refreshButton} onPress={() => runSecurityCheck(currentConfig)} disabled={loading}>
        <Text style={styles.refreshButtonText}>
          {loading ? 'Checking...' : 'Refresh Security Check'}
        </Text>
      </TouchableOpacity>

      {securityResult && (
        <View style={styles.resultsContainer}>
          <View style={styles.overallStatus}>
            <Text style={styles.overallStatusTitle}>Overall Security Status</Text>
            <View style={[
              styles.overallStatusBadge, 
              { backgroundColor: getStatusColor(securityResult.isInsecureEnvironment) }
            ]}>
              <Text style={styles.overallStatusText}>
                {securityResult.isInsecureEnvironment ? 'INSEURE ENVIRONMENT' : 'SECURE ENVIRONMENT'}
              </Text>
            </View>
          </View>

          <Text style={styles.sectionTitle}>Android Security Checks</Text>
          {renderSecurityItem('Work Profile', securityResult.isWorkProfile, 'Device is in a work profile')}
          {renderSecurityItem('Cloned App', securityResult.isCloned, 'App is running in a cloned environment')}
          {renderSecurityItem('Secondary User', securityResult.isSecondaryUser, 'Running as secondary user')}
          {renderSecurityItem('Rooted Device', securityResult.isRooted, 'Device has root access')}
          {renderSecurityItem('Emulator', securityResult.isEmulator, 'Running on emulator')}
          {renderSecurityItem('Debuggable', securityResult.isDebuggable, 'App is debuggable')}
          {renderSecurityItem('Developer Mode', securityResult.isDeveloperModeOn, 'Developer mode is enabled')}
          {renderSecurityItem('USB Debugging', securityResult.isUSBDebuggingOn, 'USB debugging is enabled')}
          {renderSecurityItem('VPN Active', securityResult.isVPNActive, 'VPN connection is active')}
          {renderSecurityItem('App Hooked', securityResult.isHooked, 'App is hooked by frameworks')}
          {renderSecurityItem('App Tampered', securityResult.isTampered, 'App has been tampered with')}
          {renderSecurityItem('Virtual Space', securityResult.isRunningInVirtualSpace, 'Running in virtual space')}
          {renderSecurityItem('Suspicious Apps', securityResult.hasSuspiciousApps, 'Suspicious apps detected')}
          {renderSecurityItem('Sandbox', securityResult.isRunningInSandbox, 'Running in sandbox environment')}

          <Text style={styles.sectionTitle}>iOS Security Checks</Text>
          {renderSecurityItem('Jailbroken', securityResult.isJailbroken, 'Device is jailbroken')}
          {renderSecurityItem('Debugging', securityResult.isDebugging, 'Debugger is attached')}
          {renderSecurityItem('Simulator', securityResult.isRunningInSimulator, 'Running on iOS Simulator')}

          <Text style={styles.sectionTitle}>Advanced Security Checks</Text>
          {renderSecurityItem('Debugger Attached', securityResult.isDebuggerAttached, 'Debugger is currently attached')}
          {renderSecurityItem('Running in Background', securityResult.isRunningInBackground, 'App is running in background')}
          {renderSecurityItem('Screen Recording', securityResult.isScreenRecording, 'Screen recording detected')}
          {renderSecurityItem('Accessibility Service', securityResult.isAccessibilityServiceEnabled, 'Suspicious accessibility service enabled')}
          {renderSecurityItem('Proxy Detected', securityResult.isProxyDetected, 'Proxy or VPN detected')}
          {renderSecurityItem('Network Monitoring', securityResult.isNetworkMonitoring, 'Network monitoring tools detected')}
          {renderSecurityItem('Biometric Compromised', securityResult.isBiometricCompromised, 'Biometric security compromised')}
          {renderSecurityItem('Performance Anomaly', securityResult.isPerformanceAnomaly, 'Unusual performance patterns detected')}
          {renderSecurityItem('Runtime Integrity', securityResult.isRuntimeIntegrityCompromised, 'Runtime integrity compromised')}

          {securityResult.rootDetectionDetails && (
            <>
              <Text style={styles.sectionTitle}>RootBeer Detection Details</Text>
              {renderSecurityItem('RootBeer Rooted', securityResult.rootDetectionDetails.rootBeerIsRooted, 'RootBeer primary detection')}
              {renderSecurityItem('RootBeer (No BusyBox)', securityResult.rootDetectionDetails.rootBeerIsRootedWithoutBusyBoxCheck, 'RootBeer without BusyBox check')}
              {renderSecurityItem('Root Management Apps', securityResult.rootDetectionDetails.detectRootManagementApps, 'Root management apps detected')}
              {renderSecurityItem('Dangerous Apps', securityResult.rootDetectionDetails.detectPotentiallyDangerousApps, 'Potentially dangerous apps detected')}
              {renderSecurityItem('Test Keys', securityResult.rootDetectionDetails.detectTestKeys, 'Test keys detected')}
              {renderSecurityItem('BusyBox Binary', securityResult.rootDetectionDetails.checkForBusyBoxBinary, 'BusyBox binary found')}
              {renderSecurityItem('SU Binary', securityResult.rootDetectionDetails.checkForSuBinary, 'SU binary found')}
              {renderSecurityItem('SU Exists', securityResult.rootDetectionDetails.checkSuExists, 'SU command exists')}
              {renderSecurityItem('RW Paths', securityResult.rootDetectionDetails.checkForRWPaths, 'Read-write paths detected')}
              {renderSecurityItem('Dangerous Props', securityResult.rootDetectionDetails.checkForDangerousProps, 'Dangerous properties detected')}
              {renderSecurityItem('Magisk Binary', securityResult.rootDetectionDetails.checkForMagiskBinary, 'Magisk binary found')}
            </>
          )}

          {securityResult.messages && securityResult.messages.length > 0 && (
            <>
              <Text style={styles.sectionTitle}>Security Messages</Text>
              {securityResult.messages.map((message, index) => renderMessage(message, index))}
            </>
          )}
        </View>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#f5f5f5',
  },
  header: {
    backgroundColor: '#2196F3',
    padding: 20,
    paddingTop: 50,
    alignItems: 'center',
  },
  title: {
    fontSize: 24,
    fontWeight: 'bold',
    color: 'white',
    marginBottom: 5,
  },
  subtitle: {
    fontSize: 14,
    color: 'rgba(255,255,255,0.8)',
  },
  configButtons: {
    flexDirection: 'row',
    margin: 20,
    marginBottom: 10,
    justifyContent: 'space-between',
  },
  configButton: {
    backgroundColor: '#2196F3',
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 6,
    flex: 1,
    marginHorizontal: 2,
    alignItems: 'center',
  },
  configButtonText: {
    color: 'white',
    fontSize: 12,
    fontWeight: 'bold',
  },
  refreshButton: {
    backgroundColor: '#4CAF50',
    margin: 20,
    marginTop: 10,
    padding: 15,
    borderRadius: 8,
    alignItems: 'center',
  },
  refreshButtonText: {
    color: 'white',
    fontSize: 16,
    fontWeight: 'bold',
  },
  resultsContainer: {
    margin: 20,
    marginTop: 0,
  },
  overallStatus: {
    backgroundColor: 'white',
    padding: 20,
    borderRadius: 8,
    marginBottom: 20,
    alignItems: 'center',
  },
  overallStatusTitle: {
    fontSize: 18,
    fontWeight: 'bold',
    marginBottom: 10,
  },
  overallStatusBadge: {
    paddingHorizontal: 20,
    paddingVertical: 10,
    borderRadius: 20,
  },
  overallStatusText: {
    color: 'white',
    fontSize: 16,
    fontWeight: 'bold',
  },
  sectionTitle: {
    fontSize: 18,
    fontWeight: 'bold',
    marginBottom: 15,
    marginTop: 20,
    color: '#333',
  },
  securityItem: {
    backgroundColor: 'white',
    padding: 15,
    marginBottom: 10,
    borderRadius: 8,
    borderLeftWidth: 4,
    borderLeftColor: '#2196F3',
  },
  securityItemHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 5,
  },
  securityLabel: {
    fontSize: 16,
    fontWeight: '600',
    color: '#333',
    flex: 1,
  },
  statusBadge: {
    paddingHorizontal: 12,
    paddingVertical: 4,
    borderRadius: 12,
  },
  statusText: {
    color: 'white',
    fontSize: 12,
    fontWeight: 'bold',
  },
  description: {
    fontSize: 12,
    color: '#666',
    fontStyle: 'italic',
  },
  messageItem: {
    backgroundColor: 'white',
    margin: 8,
    padding: 12,
    borderRadius: 8,
    borderLeftWidth: 4,
    shadowColor: '#000',
    shadowOffset: { width: 0, height: 1 },
    shadowOpacity: 0.1,
    shadowRadius: 2,
    elevation: 2,
  },
  messageHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    marginBottom: 8,
  },
  messageIcon: {
    fontSize: 16,
    marginRight: 8,
  },
  messageTitle: {
    fontSize: 16,
    fontWeight: 'bold',
    flex: 1,
    color: '#333',
  },
  messageSeverity: {
    fontSize: 12,
    fontWeight: 'bold',
    textTransform: 'uppercase',
  },
  messageText: {
    fontSize: 14,
    color: '#666',
    lineHeight: 20,
    marginBottom: 8,
  },
  messageSuggestion: {
    fontSize: 13,
    color: '#2196F3',
    fontStyle: 'italic',
    marginBottom: 4,
  },
  messageActionable: {
    fontSize: 12,
    color: '#4CAF50',
    fontWeight: 'bold',
  },
});
