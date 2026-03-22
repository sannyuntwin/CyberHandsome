package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// MITREAttackTechnique represents a MITRE ATT&CK technique
type MITREAttackTechnique struct {
	ID          string   `json:"id" bson:"id"`
	Name        string   `json:"name" bson:"name"`
	Description string   `json:"description" bson:"description"`
	Tactic      string   `json:"tactic" bson:"tactic"`
	Platform    []string `json:"platform" bson:"platform"`
	DataSources []string `json:"data_sources" bson:"data_sources"`
	Permissions []string `json:"permissions" bson:"permissions"`
	Severity    string   `json:"severity" bson:"severity"`
	Enabled     bool     `json:"enabled" bson:"enabled"`
}

// MITREAttackMapping represents mapping from EDR events to MITRE techniques
type MITREAttackMapping struct {
	TechniqueID   string   `json:"technique_id" bson:"technique_id"`
	TechniqueName string   `json:"technique_name" bson:"technique_name"`
	EventPattern  string   `json:"event_pattern" bson:"event_pattern"`
	ProcessNames []string `json:"process_names" bson:"process_names"`
	CommandPatterns []string `json:"command_patterns" bson:"command_patterns"`
	FilePatterns []string `json:"file_patterns" bson:"file_patterns"`
	NetworkPatterns []string `json:"network_patterns" bson:"network_patterns"`
	Confidence   float64  `json:"confidence" bson:"confidence"`
	Enabled      bool     `json:"enabled" bson:"enabled"`
}

// MITREAttackAlert represents a MITRE ATT&CK based alert
type MITREAttackAlert struct {
	Timestamp      time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID       string    `json:"device_id" bson:"device_id"`
	TechniqueID    string    `json:"technique_id" bson:"technique_id"`
	TechniqueName  string    `json:"technique_name" bson:"technique_name"`
	Tactic         string    `json:"tactic" bson:"tactic"`
	Severity       string    `json:"severity" bson:"severity"`
	Description    string    `json:"description" bson:"description"`
	EventData      string    `json:"event_data" bson:"event_data"`
	ProcessName    string    `json:"process_name" bson:"process_name"`
	ProcessPID     int32     `json:"process_pid" bson:"process_pid"`
	Confidence     float64   `json:"confidence" bson:"confidence"`
	Mitigation     string    `json:"mitigation" bson:"mitigation"`
}

// MITREAttackEngine handles MITRE ATT&CK framework integration
type MITREAttackEngine struct {
	db           *Database
	techniques   map[string]MITREAttackTechnique
	mappings     []MITREAttackMapping
	alerts       []MITREAttackAlert
	isRunning    bool
	stopChan     chan bool
}

// NewMITREAttackEngine creates a new MITRE ATT&CK engine
func NewMITREAttackEngine(db *Database) *MITREAttackEngine {
	return &MITREAttackEngine{
		db:         db,
		techniques: make(map[string]MITREAttackTechnique),
		mappings:   make([]MITREAttackMapping, 0),
		alerts:     make([]MITREAttackAlert, 0),
		isRunning:  false,
		stopChan:   make(chan bool),
	}
}

// Start begins MITRE ATT&CK analysis
func (mae *MITREAttackEngine) Start() error {
	if mae.isRunning {
		return fmt.Errorf("MITRE ATT&CK engine is already running")
	}

	mae.isRunning = true

	// Load MITRE ATT&CK techniques
	if err := mae.loadTechniques(); err != nil {
		return fmt.Errorf("failed to load MITRE techniques: %v", err)
	}

	// Load mappings
	if err := mae.loadMappings(); err != nil {
		return fmt.Errorf("failed to load MITRE mappings: %v", err)
	}

	return nil
}

// Stop stops MITRE ATT&CK analysis
func (mae *MITREAttackEngine) Stop() {
	if !mae.isRunning {
		return
	}

	mae.isRunning = false
	mae.stopChan <- true
}

// loadTechniques loads MITRE ATT&CK techniques
func (mae *MITREAttackEngine) loadTechniques() error {
	// Default MITRE ATT&CK techniques
	techniques := []MITREAttackTechnique{
		{
			ID:          "T1059.001",
			Name:        "PowerShell",
			Description: "Adversaries may abuse PowerShell commands and scripts for execution.",
			Tactic:      "Execution",
			Platform:    []string{"Windows"},
			DataSources: []string{"Process monitoring", "Process command-line parameters"},
			Permissions: []string{"User", "Administrator", "SYSTEM"},
			Severity:    "high",
			Enabled:     true,
		},
		{
			ID:          "T1053.005",
			Name:        "Scheduled Task",
			Description: "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution.",
			Tactic:      "Execution, Persistence, Privilege Escalation",
			Platform:    []string{"Windows"},
			DataSources: []string{"Process monitoring", "Scheduled job monitoring"},
			Permissions: []string{"User", "Administrator", "SYSTEM"},
			Severity:    "medium",
			Enabled:     true,
		},
		{
			ID:          "T1055",
			Name:        "Process Injection",
			Description: "Adversaries may inject code into processes in order to evade process-based defenses.",
			Tactic:      "Defense Evasion, Privilege Escalation",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"Process monitoring", "API monitoring"},
			Permissions: []string{"User", "Administrator", "SYSTEM"},
			Severity:    "high",
			Enabled:     true,
		},
		{
			ID:          "T1083",
			Name:        "File and Directory Discovery",
			Description: "Adversaries may enumerate files and directories or may search in specific locations.",
			Tactic:      "Discovery",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"File monitoring", "Process monitoring"},
			Permissions: []string{"User", "Administrator"},
			Severity:    "low",
			Enabled:     true,
		},
		{
			ID:          "T1041",
			Name:        "Exfiltration Over C2 Channel",
			Description: "Adversaries may steal data by exfiltrating it over an existing command and control channel.",
			Tactic:      "Exfiltration",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"Network monitoring", "Process monitoring"},
			Permissions: []string{"User", "Administrator"},
			Severity:    "critical",
			Enabled:     true,
		},
		{
			ID:          "T1566.001",
			Name:        "Spearphishing Attachment",
			Description: "Adversaries may send spearphishing emails with a malicious attachment in order to gain access to victim systems.",
			Tactic:      "Initial Access",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"Email monitoring", "File monitoring"},
			Permissions: []string{"User"},
			Severity:    "high",
			Enabled:     true,
		},
		{
			ID:          "T1078",
			Name:        "Valid Accounts",
			Description: "Adversaries may obtain and abuse credentials of existing accounts.",
			Tactic:      "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"Account monitoring", "Authentication logs"},
			Permissions: []string{"User", "Administrator", "SYSTEM"},
			Severity:    "high",
			Enabled:     true,
		},
		{
			ID:          "T1543.003",
			Name:        "Windows Service",
			Description: "Adversaries may create or modify Windows services to repeatedly execute malicious payloads.",
			Tactic:      "Persistence, Privilege Escalation",
			Platform:    []string{"Windows"},
			DataSources: []string{"Process monitoring", "Service configuration monitoring"},
			Permissions: []string{"Administrator", "SYSTEM"},
			Severity:    "high",
			Enabled:     true,
		},
		{
			ID:          "T1056.001",
			Name:        "Keylogging",
			Description: "Adversaries may log user keystrokes to intercept credentials.",
			Tactic:      "Credential Access",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"Process monitoring", "API monitoring"},
			Permissions: []string{"User", "Administrator"},
			Severity:    "critical",
			Enabled:     true,
		},
		{
			ID:          "T1486",
			Name:        "Data Encrypted for Impact",
			Description: "Adversaries may encrypt data on target systems or on large numbers of systems in a network.",
			Tactic:      "Impact",
			Platform:    []string{"Windows", "Linux", "macOS"},
			DataSources: []string{"File monitoring", "Process monitoring"},
			Permissions: []string{"User", "Administrator"},
			Severity:    "critical",
			Enabled:     true,
		},
	}

	for _, technique := range techniques {
		mae.techniques[technique.ID] = technique
	}

	return nil
}

// loadMappings loads MITRE ATT&CK mappings
func (mae *MITREAttackEngine) loadMappings() error {
	// Default mappings from EDR events to MITRE techniques
	mappings := []MITREAttackMapping{
		{
			TechniqueID:     "T1059.001",
			TechniqueName:   "PowerShell",
			EventPattern:    "process_execution",
			ProcessNames:    []string{"powershell.exe", "powershell"},
			CommandPatterns: []string{"-enc", "-encodedcommand", "invoke-expression", "iex", "downloadstring"},
			Confidence:      0.9,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1055",
			TechniqueName:   "Process Injection",
			EventPattern:    "process_creation",
			ProcessNames:    []string{"rundll32.exe", "regsvr32.exe", "mshta.exe"},
			CommandPatterns: []string{"inject", "createprocess", "virtualalloc"},
			Confidence:      0.8,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1083",
			TechniqueName:   "File and Directory Discovery",
			EventPattern:    "file_access",
			ProcessNames:    []string{"cmd.exe", "powershell.exe"},
			CommandPatterns: []string{"dir", "ls", "find", "where", "tree"},
			Confidence:      0.7,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1053.005",
			TechniqueName:   "Scheduled Task",
			EventPattern:    "process_execution",
			ProcessNames:    []string{"schtasks.exe", "at.exe", "cron"},
			CommandPatterns: []string{"create", "schedule", "run"},
			Confidence:      0.8,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1543.003",
			TechniqueName:   "Windows Service",
			EventPattern:    "process_execution",
			ProcessNames:    []string{"sc.exe", "net.exe"},
			CommandPatterns: []string{"create", "start", "config", "query"},
			Confidence:      0.8,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1078",
			TechniqueName:   "Valid Accounts",
			EventPattern:    "authentication",
			CommandPatterns: []string{"net user", "whoami", "login", "su"},
			Confidence:      0.7,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1056.001",
			TechniqueName:   "Keylogging",
			EventPattern:    "process_execution",
			ProcessNames:    []string{"keylog.exe", "log.exe", "capture.exe"},
			FilePatterns:    []string{"*.log", "*.txt", "*.dat"},
			Confidence:      0.9,
			Enabled:        true,
		},
		{
			TechniqueID:     "T1486",
			TechniqueName:   "Data Encrypted for Impact",
			EventPattern:    "file_modification",
			ProcessNames:    []string{"encrypt.exe", "crypt.exe", "lock.exe"},
			FilePatterns:    []string{"*.encrypted", "*.locked", "*.crypt"},
			Confidence:      0.9,
			Enabled:        true,
		},
	}

	mae.mappings = mappings
	return nil
}

// AnalyzeEvent analyzes an event against MITRE ATT&CK techniques
func (mae *MITREAttackEngine) AnalyzeEvent(deviceID string, process ProcessInfo, eventData map[string]interface{}) {
	for _, mapping := range mae.mappings {
		if !mapping.Enabled {
			continue
		}

		if mae.matchesMapping(process, eventData, &mapping) {
			technique, exists := mae.techniques[mapping.TechniqueID]
			if !exists {
				continue
			}

			alert := MITREAttackAlert{
				Timestamp:     time.Now(),
				DeviceID:      deviceID,
				TechniqueID:   mapping.TechniqueID,
				TechniqueName: mapping.TechniqueName,
				Tactic:        technique.Tactic,
				Severity:      technique.Severity,
				Description:   technique.Description,
				EventData:     mae.formatEventData(process, eventData),
				ProcessName:   process.Name,
				ProcessPID:    process.PID,
				Confidence:    mapping.Confidence,
				Mitigation:    mae.getMitigation(mapping.TechniqueID),
			}

			mae.alerts = append(mae.alerts, alert)
			mae.storeMITREAlert(alert)
		}
	}
}

// matchesMapping checks if an event matches a MITRE mapping
func (mae *MITREAttackEngine) matchesMapping(process ProcessInfo, eventData map[string]interface{}, mapping *MITREAttackMapping) bool {
	// Check process name
	if len(mapping.ProcessNames) > 0 {
		found := false
		for _, name := range mapping.ProcessNames {
			if strings.Contains(strings.ToLower(process.Name), strings.ToLower(name)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check command line patterns
	if len(mapping.CommandPatterns) > 0 {
		cmdLine := strings.ToLower(process.CmdLine)
		found := false
		for _, pattern := range mapping.CommandPatterns {
			if strings.Contains(cmdLine, strings.ToLower(pattern)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check file patterns
	if len(mapping.FilePatterns) > 0 {
		if filePath, ok := eventData["file_path"].(string); ok {
			found := false
			for _, pattern := range mapping.FilePatterns {
				if matched, _ := filepath.Match(pattern, strings.ToLower(filePath)); matched {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}

	// Check network patterns
	if len(mapping.NetworkPatterns) > 0 {
		if dstIP, ok := eventData["dst_ip"].(string); ok {
			found := false
			for _, pattern := range mapping.NetworkPatterns {
				if strings.Contains(strings.ToLower(dstIP), strings.ToLower(pattern)) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}

	return true
}

// formatEventData formats event data for storage
func (mae *MITREAttackEngine) formatEventData(process ProcessInfo, eventData map[string]interface{}) string {
	data, _ := json.Marshal(map[string]interface{}{
		"process": process,
		"event":   eventData,
	})
	return string(data)
}

// getMitigation returns mitigation advice for a technique
func (mae *MITREAttackEngine) getMitigation(techniqueID string) string {
	mitigations := map[string]string{
		"T1059.001": "Disable or restrict PowerShell execution, enable script block logging, use application whitelisting.",
		"T1055":     "Use application whitelisting, enable process monitoring, patch systems regularly.",
		"T1083":     "Limit file and directory permissions, monitor file access, use file integrity monitoring.",
		"T1053.005": "Restrict scheduled task creation, monitor task scheduler activity, use least privilege.",
		"T1543.003": "Restrict service creation permissions, monitor service configuration changes.",
		"T1078":     "Implement strong password policies, enable multi-factor authentication, monitor account usage.",
		"T1056.001": "Use anti-keylogging software, monitor process creation, implement application control.",
		"T1486":     "Implement regular backups, use file integrity monitoring, deploy ransomware protection.",
	}

	if mitigation, exists := mitigations[techniqueID]; exists {
		return mitigation
	}
	return "Monitor system activity, implement security controls, follow security best practices."
}

// storeMITREAlert stores a MITRE ATT&CK alert
func (mae *MITREAttackEngine) storeMITREAlert(alert MITREAttackAlert) {
	// Convert to LogEntry for storage
	logEntry := LogEntry{
		DeviceID: alert.DeviceID,
		Timestamp: alert.Timestamp,
		LogType: "mitre_attack_alert",
		Processes: []ProcessInfo{
			{
				Name:      "MITREAttackEngine",
				Timestamp: alert.Timestamp,
				CmdLine: fmt.Sprintf("MITRE ATT&CK Alert: %s (%s) - %s", alert.TechniqueName, alert.TechniqueID, alert.Description),
			},
		},
	}

	if err := mae.db.InsertLog(logEntry); err != nil {
		// Log error but don't stop analysis
	}
}

// GetTechnique returns a MITRE technique by ID
func (mae *MITREAttackEngine) GetTechnique(techniqueID string) (*MITREAttackTechnique, bool) {
	technique, exists := mae.techniques[techniqueID]
	return &technique, exists
}

// GetAllTechniques returns all MITRE techniques
func (mae *MITREAttackEngine) GetAllTechniques() map[string]MITREAttackTechnique {
	// Return a copy to prevent external modification
	techniques := make(map[string]MITREAttackTechnique)
	for k, v := range mae.techniques {
		techniques[k] = v
	}
	return techniques
}

// GetRecentAlerts returns recent MITRE ATT&CK alerts
func (mae *MITREAttackEngine) GetRecentAlerts(limit int) []MITREAttackAlert {
	if limit <= 0 || limit > len(mae.alerts) {
		limit = len(mae.alerts)
	}

	start := len(mae.alerts) - limit
	return mae.alerts[start:]
}

// GetMappings returns all MITRE ATT&CK mappings
func (mae *MITREAttackEngine) GetMappings() []MITREAttackMapping {
	// Return a copy to prevent external modification
	mappings := make([]MITREAttackMapping, len(mae.mappings))
	copy(mappings, mae.mappings)
	return mappings
}

// AddMapping adds a new MITRE ATT&CK mapping
func (mae *MITREAttackEngine) AddMapping(mapping MITREAttackMapping) {
	mae.mappings = append(mae.mappings, mapping)
}

// RemoveMapping removes a MITRE ATT&CK mapping by technique ID
func (mae *MITREAttackEngine) RemoveMapping(techniqueID string) {
	for i, mapping := range mae.mappings {
		if mapping.TechniqueID == techniqueID {
			mae.mappings = append(mae.mappings[:i], mae.mappings[i+1:]...)
			break
		}
	}
}

// UpdateMapping updates a MITRE ATT&CK mapping
func (mae *MITREAttackEngine) UpdateMapping(techniqueID string, newMapping MITREAttackMapping) {
	for i, mapping := range mae.mappings {
		if mapping.TechniqueID == techniqueID {
			mae.mappings[i] = newMapping
			break
		}
	}
}

// GetTechniquesByTactic returns techniques grouped by tactic
func (mae *MITREAttackEngine) GetTechniquesByTactic() map[string][]MITREAttackTechnique {
	tactics := make(map[string][]MITREAttackTechnique)
	
	for _, technique := range mae.techniques {
		tacticList := strings.Split(technique.Tactic, ",")
		for _, tactic := range tacticList {
			tactic = strings.TrimSpace(tactic)
			tactics[tactic] = append(tactics[tactic], technique)
		}
	}
	
	return tactics
}

// GetAttackChain returns potential attack chain based on recent alerts
func (mae *MITREAttackEngine) GetAttackChain(deviceID string) []MITREAttackAlert {
	var deviceAlerts []MITREAttackAlert
	
	for _, alert := range mae.alerts {
		if alert.DeviceID == deviceID {
			deviceAlerts = append(deviceAlerts, alert)
		}
	}
	
	// Sort by timestamp
	// In a real implementation, you would sort the alerts
	
	return deviceAlerts
}
