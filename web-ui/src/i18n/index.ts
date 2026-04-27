import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';

const resources = {
  en: {
    translation: {
      // App
      appTitle: 'Fscan Web UI',
      appDescription: 'Network Security Scanner',

      // Navigation
      navScan: 'Scan',
      navResults: 'Results',
      navSettings: 'Settings',

      // Scan Page
      scanTitle: 'New Scan',
      scanTarget: 'Target',
      scanTargetPlaceholder: 'IP, IP range, domain (e.g., 192.168.1.0/24)',
      scanPorts: 'Ports',
      scanPortsPlaceholder: 'Port range (e.g., 1-1000,3306,8080)',
      scanPreset: 'Preset',
      scanPresetSelect: 'Select preset...',
      scanMode: 'Scan Mode',
      scanModeAll: 'All',
      scanModeIcmp: 'ICMP Only',
      scanThreads: 'Threads',
      scanTimeout: 'Timeout (s)',
      scanAdvanced: 'Advanced Options',
      scanDisablePing: 'Disable Ping',
      scanDisableBrute: 'Disable Brute Force',
      scanAliveOnly: 'Alive Only',
      scanUsername: 'Username',
      scanPassword: 'Password',
      scanDomain: 'Domain',
      scanExcludeHosts: 'Exclude Hosts',
      scanExcludePorts: 'Exclude Ports',
      scanStartBtn: 'Start Scan',
      scanStopBtn: 'Stop Scan',
      scanRunning: 'Scan Running...',

      // Status
      statusIdle: 'Idle',
      statusRunning: 'Running',
      statusStopping: 'Stopping',

      // Stats
      statsHosts: 'Hosts',
      statsPorts: 'Ports',
      statsServices: 'Services',
      statsVulns: 'Vulnerabilities',

      // Results
      resultsTitle: 'Scan Results',
      resultsDistribution: 'Results Distribution',
      chartEmptyTitle: 'No data available',
      chartEmptyDescription: 'Statistics will be displayed here after scanning',
      resultsExport: 'Export',
      resultsClear: 'Clear',
      resultsEmpty: 'No results yet',
      resultsEmptyDescription: 'Results will appear here after scanning',
      resultsFilterAll: 'All',
      resultsFilterHosts: 'Hosts',
      resultsFilterPorts: 'Ports',
      resultsFilterServices: 'Services',
      resultsFilterVulns: 'Vulnerabilities',

      // Live Feed
      liveFeed: 'Live Feed',
      liveFeedConnected: 'Connected',
      liveFeedDisconnected: 'Disconnected',
      liveFeedEmptyDescription: 'Start a scan to see real-time results',

      // Settings
      settingsTitle: 'Settings',
      settingsLanguage: 'Language',
      settingsTheme: 'Theme',
      settingsThemeLight: 'Light',
      settingsThemeDark: 'Dark',
      settingsThemeSystem: 'System',

      // Common
      loading: 'Loading...',
      error: 'Error',
      success: 'Success',
      cancel: 'Cancel',
      confirm: 'Confirm',
      close: 'Close',
      items: 'items',
      refresh: 'Refresh',
      clearAll: 'Clear all',
      export: 'Export',
      exportJson: 'Export JSON',
      exportCsv: 'Export CSV',

      // Validation & Errors
      targetRequired: 'Target is required',
      startScanFailed: 'Failed to start scan',
      stopScanFailed: 'Failed to stop scan',
      clearConfirmTitle: 'Clear Results',
      clearConfirm: 'Are you sure you want to clear all results? This action cannot be undone.',

      // Theme
      lightMode: 'Light mode',
      darkMode: 'Dark mode',

      // Result Types
      typeHost: 'host',
      typePort: 'port',
      typeService: 'service',
      typeVuln: 'vuln',
    },
  },
  zh: {
    translation: {
      // App
      appTitle: 'Fscan Web UI',
      appDescription: '',

      // Navigation
      navScan: '',
      navResults: '',
      navSettings: '',

      // Scan Page
      scanTitle: '',
      scanTarget: '',
      scanTargetPlaceholder: 'IPIP (: 192.168.1.0/24)',
      scanPorts: '',
      scanPortsPlaceholder: ' (: 1-1000,3306,8080)',
      scanPreset: '',
      scanPresetSelect: '...',
      scanMode: '',
      scanModeAll: '',
      scanModeIcmp: 'ICMP',
      scanThreads: '',
      scanTimeout: '()',
      scanAdvanced: '',
      scanDisablePing: 'Ping',
      scanDisableBrute: '',
      scanAliveOnly: '',
      scanUsername: '',
      scanPassword: '',
      scanDomain: '',
      scanExcludeHosts: '',
      scanExcludePorts: '',
      scanStartBtn: '',
      scanStopBtn: '',
      scanRunning: '...',

      // Status
      statusIdle: '',
      statusRunning: '',
      statusStopping: '',

      // Stats
      statsHosts: '',
      statsPorts: '',
      statsServices: '',
      statsVulns: '',

      // Results
      resultsTitle: '',
      resultsDistribution: '',
      chartEmptyTitle: '',
      chartEmptyDescription: '',
      resultsExport: '',
      resultsClear: '',
      resultsEmpty: '',
      resultsEmptyDescription: '',
      resultsFilterAll: '',
      resultsFilterHosts: '',
      resultsFilterPorts: '',
      resultsFilterServices: '',
      resultsFilterVulns: '',

      // Live Feed
      liveFeed: '',
      liveFeedConnected: '',
      liveFeedDisconnected: '',
      liveFeedEmptyDescription: '',

      // Settings
      settingsTitle: '',
      settingsLanguage: '',
      settingsTheme: '',
      settingsThemeLight: '',
      settingsThemeDark: '',
      settingsThemeSystem: '',

      // Common
      loading: '...',
      error: '',
      success: '',
      cancel: '',
      confirm: '',
      close: '',
      items: '',
      refresh: '',
      clearAll: '',
      export: '',
      exportJson: ' JSON',
      exportCsv: ' CSV',

      // Validation & Errors
      targetRequired: '',
      startScanFailed: '',
      stopScanFailed: '',
      clearConfirmTitle: '',
      clearConfirm: '',

      // Theme
      lightMode: '',
      darkMode: '',

      // Result Types
      typeHost: '',
      typePort: '',
      typeService: '',
      typeVuln: '',
    },
  },
};

resources.zh.translation = resources.en.translation;

i18n
  .use(initReactI18next)
  .init({
    resources,
    lng: 'en',
    fallbackLng: 'en',
    interpolation: {
      escapeValue: false,
    },
  });

export default i18n;
