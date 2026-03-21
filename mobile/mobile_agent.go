package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"
)

// MobileDeviceInfo represents mobile device information
type MobileDeviceInfo struct {
	DeviceID      string            `json:"device_id"`
	DeviceType    string            `json:"device_type"` // "android", "ios"
	OSVersion     string            `json:"os_version"`
	AppVersion    string            `json:"app_version"`
	Manufacturer  string            `json:"manufacturer"`
	Model         string            `json:"model"`
	IsRooted     bool              `json:"is_rooted"`
	IsEncrypted  bool              `json:"is_encrypted"`
	SecurityLevel string           `json:"security_level"`
	LastSeen     time.Time         `json:"last_seen"`
	Metadata     map[string]string `json:"metadata"`
}

// MobileProcessInfo represents mobile process information
type MobileProcessInfo struct {
	PID           int32     `json:"pid"`
	Name          string    `json:"name"`
	PackageName   string    `json:"package_name"`
	UID           int32     `json:"uid"`
	CPUUsage      float64   `json:"cpu_usage"`
	MemoryUsage   float64   `json:"memory_usage"`
	StartTime     time.Time `json:"start_time"`
	IsSystem      bool      `json:"is_system"`
	Permissions   []string  `json:"permissions"`
	NetworkAccess bool      `json:"network_access"`
}

// MobileNetworkInfo represents mobile network information
type MobileNetworkInfo struct {
	InterfaceName string    `json:"interface_name"`
	Type          string    `json:"type"` // "wifi", "cellular", "bluetooth"
	State         string    `json:"state"` // "connected", "disconnected"
	SSID          string    `json:"ssid,omitempty"`
	BSSID         string    `json:"bssid,omitempty"`
	IPAddress     string    `json:"ip_address"`
	Gateway       string    `json:"gateway"`
	DNS           []string  `json:"dns"`
	SignalStrength int      `json:"signal_strength"`
	LastSeen      time.Time `json:"last_seen"`
}

// MobileAppInfo represents mobile application information
type MobileAppInfo struct {
	PackageName    string    `json:"package_name"`
	AppName        string    `json:"app_name"`
	Version        string    `json:"version"`
	InstallTime    time.Time `json:"install_time"`
	UpdateTime     time.Time `json:"update_time"`
	Permissions    []string  `json:"permissions"`
	IsSystem       bool      `json:"is_system"`
	IsMalicious    bool      `json:"is_malicious"`
	RiskScore      float64   `json:"risk_score"`
	LastScanned    time.Time `json:"last_scanned"`
}

// MobileSecurityEvent represents mobile security event
type MobileSecurityEvent struct {
	Timestamp   time.Time              `json:"timestamp"`
	DeviceID    string                 `json:"device_id"`
	EventType   string                 `json:"event_type"`
	Severity    string                 `json:"severity"`
	Description string                 `json:"description"`
	Process     MobileProcessInfo      `json:"process,omitempty"`
	App         MobileAppInfo          `json:"app,omitempty"`
	Network     MobileNetworkInfo      `json:"network,omitempty"`
	Data        map[string]interface{} `json:"data"`
}

// MobileAgent represents the mobile EDR agent
type MobileAgent struct {
	deviceInfo     MobileDeviceInfo
	processes      []MobileProcessInfo
	apps           []MobileAppInfo
	networkInfo    []MobileNetworkInfo
	securityEvents []MobileSecurityEvent
	backendURL     string
	isRunning      bool
	stopChan       chan bool
}

// NewMobileAgent creates a new mobile agent
func NewMobileAgent(backendURL string) *MobileAgent {
	return &MobileAgent{
		backendURL:     backendURL,
		processes:      make([]MobileProcessInfo, 0),
		apps:           make([]MobileAppInfo, 0),
		networkInfo:    make([]MobileNetworkInfo, 0),
		securityEvents: make([]MobileSecurityEvent, 0),
		isRunning:      false,
		stopChan:       make(chan bool),
	}
}

// Start starts the mobile agent
func (ma *MobileAgent) Start() error {
	if ma.isRunning {
		return fmt.Errorf("mobile agent is already running")
	}

	// Initialize device info
	if err := ma.initializeDeviceInfo(); err != nil {
		return fmt.Errorf("failed to initialize device info: %v", err)
	}

	ma.isRunning = true

	// Start monitoring goroutines
	go ma.processMonitoringLoop()
	go ma.networkMonitoringLoop()
	go ma.securityEventLoop()
	go ma.reportingLoop()

	return nil
}

// Stop stops the mobile agent
func (ma *MobileAgent) Stop() {
	if !ma.isRunning {
		return
	}

	ma.isRunning = false
	ma.stopChan <- true
}

// initializeDeviceInfo initializes mobile device information
func (ma *MobileAgent) initializeDeviceInfo() error {
	// This would use platform-specific APIs to get device info
	// For now, provide a simplified implementation
	
	hostname, _ := os.Hostname()
	
	ma.deviceInfo = MobileDeviceInfo{
		DeviceID:      ma.generateDeviceID(),
		DeviceType:    ma.getDeviceType(),
		OSVersion:     runtime.GOOS,
		AppVersion:    "1.0.0",
		Manufacturer:  "Unknown",
		Model:         hostname,
		IsRooted:      false,
		IsEncrypted:   true,
		SecurityLevel: "medium",
		LastSeen:      time.Now(),
		Metadata:      make(map[string]string),
	}

	return nil
}

// generateDeviceID generates a unique device ID
func (ma *MobileAgent) generateDeviceID() string {
	hostname, _ := os.Hostname()
	return fmt.Sprintf("mobile-%s-%d", hostname, time.Now().Unix())
}

// getDeviceType determines device type
func (ma *MobileAgent) getDeviceType() string {
	// This would detect Android vs iOS
	// For now, return generic
	return "mobile"
}

// processMonitoringLoop monitors mobile processes
func (ma *MobileAgent) processMonitoringLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for ma.isRunning {
		select {
		case <-ma.stopChan:
			return
		case <-ticker.C:
			ma.collectProcessInfo()
		}
	}
}

// collectProcessInfo collects mobile process information
func (ma *MobileAgent) collectProcessInfo() {
	// This would use platform-specific APIs to get process info
	// For now, provide a simplified implementation
	
	process := MobileProcessInfo{
		PID:           1,
		Name:          "system_server",
		PackageName:   "android",
		UID:           1000,
		CPUUsage:      5.5,
		MemoryUsage:   12.3,
		StartTime:     time.Now().Add(-1 * time.Hour),
		IsSystem:      true,
		Permissions:   []string{"SYSTEM", "NETWORK"},
		NetworkAccess: true,
	}

	ma.processes = append(ma.processes, process)

	// Check for suspicious processes
	ma.analyzeProcess(process)
}

// analyzeProcess analyzes process for suspicious activity
func (ma *MobileAgent) analyzeProcess(process MobileProcessInfo) {
	// Check for suspicious process names
	suspiciousNames := []string{"malware", "trojan", "backdoor", "keylog"}
	
	for _, name := range suspiciousNames {
		if contains(process.Name, name) {
			event := MobileSecurityEvent{
				Timestamp:   time.Now(),
				DeviceID:    ma.deviceInfo.DeviceID,
				EventType:   "suspicious_process",
				Severity:    "high",
				Description: fmt.Sprintf("Suspicious process detected: %s", process.Name),
				Process:     process,
				Data: map[string]interface{}{
					"suspicious_name": name,
				},
			}
			ma.securityEvents = append(ma.securityEvents, event)
			break
		}
	}

	// Check for high resource usage
	if process.CPUUsage > 80.0 || process.MemoryUsage > 80.0 {
		event := MobileSecurityEvent{
			Timestamp:   time.Now(),
			DeviceID:    ma.deviceInfo.DeviceID,
			EventType:   "high_resource_usage",
			Severity:    "medium",
			Description: fmt.Sprintf("High resource usage: CPU=%.1f%%, Memory=%.1f%%", process.CPUUsage, process.MemoryUsage),
			Process:     process,
		}
		ma.securityEvents = append(ma.securityEvents, event)
	}
}

// networkMonitoringLoop monitors mobile network activity
func (ma *MobileAgent) networkMonitoringLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for ma.isRunning {
		select {
		case <-ma.stopChan:
			return
		case <-ticker.C:
			ma.collectNetworkInfo()
		}
	}
}

// collectNetworkInfo collects mobile network information
func (ma *MobileAgent) collectNetworkInfo() {
	// This would use platform-specific APIs to get network info
	// For now, provide a simplified implementation
	
	network := MobileNetworkInfo{
		InterfaceName: "wlan0",
		Type:          "wifi",
		State:         "connected",
		SSID:          "CorporateWiFi",
		BSSID:         "00:11:22:33:44:55",
		IPAddress:     "192.168.1.100",
		Gateway:       "192.168.1.1",
		DNS:           []string{"8.8.8.8", "8.8.4.4"},
		SignalStrength: -45,
		LastSeen:      time.Now(),
	}

	ma.networkInfo = append(ma.networkInfo, network)

	// Check for suspicious network activity
	ma.analyzeNetwork(network)
}

// analyzeNetwork analyzes network activity for suspicious behavior
func (ma *MobileAgent) analyzeNetwork(network MobileNetworkInfo) {
	// Check for suspicious SSIDs
	suspiciousSSIDs := []string{"FreeWiFi", "PublicWiFi", "HackersWiFi"}
	
	for _, ssid := range suspiciousSSIDs {
		if network.SSID == ssid {
			event := MobileSecurityEvent{
				Timestamp:   time.Now(),
				DeviceID:    ma.deviceInfo.DeviceID,
				EventType:   "suspicious_network",
				Severity:    "medium",
				Description: fmt.Sprintf("Connected to suspicious network: %s", network.SSID),
				Network:     network,
			}
			ma.securityEvents = append(ma.securityEvents, event)
			break
		}
	}

	// Check for weak signal strength
	if network.SignalStrength < -80 {
		event := MobileSecurityEvent{
			Timestamp:   time.Now(),
			DeviceID:    ma.deviceInfo.DeviceID,
			EventType:   "weak_signal",
			Severity:    "low",
			Description: fmt.Sprintf("Weak signal strength: %d dBm", network.SignalStrength),
			Network:     network,
		}
		ma.securityEvents = append(ma.securityEvents, event)
	}
}

// securityEventLoop monitors for security events
func (ma *MobileAgent) securityEventLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for ma.isRunning {
		select {
		case <-ma.stopChan:
			return
		case <-ticker.C:
			ma.checkSecurityEvents()
		}
	}
}

// checkSecurityEvents checks for security events
func (ma *MobileAgent) checkSecurityEvents() {
	// This would monitor for various security events
	// For now, provide a simplified implementation
	
	// Check for device changes
	ma.checkDeviceChanges()
	
	// Check for app installations
	ma.checkAppInstallations()
}

// checkDeviceChanges checks for device configuration changes
func (ma *MobileAgent) checkDeviceChanges() {
	// Check if device is still encrypted
	if !ma.deviceInfo.IsEncrypted {
		event := MobileSecurityEvent{
			Timestamp:   time.Now(),
			DeviceID:    ma.deviceInfo.DeviceID,
			EventType:   "device_unencrypted",
			Severity:    "critical",
			Description: "Device encryption is disabled",
			Data: map[string]interface{}{
				"previous_state": ma.deviceInfo.IsEncrypted,
			},
		}
		ma.securityEvents = append(ma.securityEvents, event)
	}
}

// checkAppInstallations checks for new app installations
func (ma *MobileAgent) checkAppInstallations() {
	// This would check for newly installed apps
	// For now, provide a simplified implementation
	
	app := MobileAppInfo{
		PackageName: "com.example.app",
		AppName:     "Example App",
		Version:     "1.0.0",
		InstallTime: time.Now(),
		UpdateTime:  time.Now(),
		Permissions: []string{"INTERNET", "ACCESS_FINE_LOCATION"},
		IsSystem:    false,
		IsMalicious: false,
		RiskScore:   0.3,
		LastScanned: time.Now(),
	}

	ma.apps = append(ma.apps, app)

	// Analyze app for malicious behavior
	ma.analyzeApp(app)
}

// analyzeApp analyzes mobile app for malicious behavior
func (ma *MobileAgent) analyzeApp(app MobileAppInfo) {
	// Check for dangerous permissions
	dangerousPermissions := []string{
		"READ_CONTACTS", "WRITE_CONTACTS",
		"READ_SMS", "WRITE_SMS",
		"CALL_PHONE", "READ_PHONE_STATE",
		"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
		"RECORD_AUDIO", "CAMERA",
	}

	dangerousCount := 0
	for _, perm := range dangerousPermissions {
		for _, appPerm := range app.Permissions {
			if appPerm == perm {
				dangerousCount++
				break
			}
		}
	}

	if dangerousCount > 3 {
		event := MobileSecurityEvent{
			Timestamp:   time.Now(),
			DeviceID:    ma.deviceInfo.DeviceID,
			EventType:   "dangerous_permissions",
			Severity:    "medium",
			Description: fmt.Sprintf("App %s has %d dangerous permissions", app.AppName, dangerousCount),
			App:         app,
		}
		ma.securityEvents = append(ma.securityEvents, event)
	}

	// Check for known malicious packages
	maliciousPackages := []string{"com.malware.app", "com.trojan.virus"}
	
	for _, malicious := range maliciousPackages {
		if app.PackageName == malicious {
			event := MobileSecurityEvent{
				Timestamp:   time.Now(),
				DeviceID:    ma.deviceInfo.DeviceID,
				EventType:   "malicious_app",
				Severity:    "critical",
				Description: fmt.Sprintf("Malicious app detected: %s", app.AppName),
				App:         app,
			}
			ma.securityEvents = append(ma.securityEvents, event)
			break
		}
	}
}

// reportingLoop reports data to backend
func (ma *MobileAgent) reportingLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for ma.isRunning {
		select {
		case <-ma.stopChan:
			return
		case <-ticker.C:
			ma.sendDataToBackend()
		}
	}
}

// sendDataToBackend sends collected data to backend
func (ma *MobileAgent) sendDataToBackend() {
	// Create log entry for backend
	logEntry := LogEntry{
		DeviceID:  ma.deviceInfo.DeviceID,
		Timestamp: time.Now(),
		LogType:   "mobile_agent",
		Processes: ma.convertMobileProcesses(),
	}

	// Convert to JSON and send
	jsonData, err := json.Marshal(logEntry)
	if err != nil {
		return
	}

	// Send to backend (simplified HTTP client implementation)
	// In a real implementation, use proper HTTP client
	_ = jsonData

	// Clear old data to prevent memory buildup
	ma.cleanupOldData()
}

// convertMobileProcesses converts mobile processes to regular ProcessInfo
func (ma *MobileAgent) convertMobileProcesses() []ProcessInfo {
	var processes []ProcessInfo

	for _, mobileProc := range ma.processes {
		process := ProcessInfo{
			PID:           mobileProc.PID,
			Name:          mobileProc.Name,
			CmdLine:       mobileProc.PackageName,
			Executable:    mobileProc.PackageName,
			CPUPercent:    mobileProc.CPUUsage,
			MemoryPercent: mobileProc.MemoryUsage,
			Timestamp:     time.Now(),
		}
		processes = append(processes, process)
	}

	return processes
}

// cleanupOldData cleans up old data to prevent memory issues
func (ma *MobileAgent) cleanupOldData() {
	// Keep only last 100 processes
	if len(ma.processes) > 100 {
		ma.processes = ma.processes[len(ma.processes)-100:]
	}

	// Keep only last 50 security events
	if len(ma.securityEvents) > 50 {
		ma.securityEvents = ma.securityEvents[len(ma.securityEvents)-50:]
	}

	// Keep only last 20 network info entries
	if len(ma.networkInfo) > 20 {
		ma.networkInfo = ma.networkInfo[len(ma.networkInfo)-20:]
	}
}

// GetDeviceInfo returns current device information
func (ma *MobileAgent) GetDeviceInfo() MobileDeviceInfo {
	return ma.deviceInfo
}

// GetSecurityEvents returns recent security events
func (ma *MobileAgent) GetSecurityEvents(limit int) []MobileSecurityEvent {
	if limit <= 0 || limit > len(ma.securityEvents) {
		limit = len(ma.securityEvents)
	}

	start := len(ma.securityEvents) - limit
	return ma.securityEvents[start:]
}

// GetApps returns installed apps
func (ma *MobileAgent) GetApps() []MobileAppInfo {
	return ma.apps
}

// GetNetworkInfo returns network information
func (ma *MobileAgent) GetNetworkInfo() []MobileNetworkInfo {
	return ma.networkInfo
}

// Helper function
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || 
		(len(s) > len(substr) && (s[:len(substr)] == substr || 
		s[len(s)-len(substr):] == substr || 
		findSubstring(s, substr))))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
