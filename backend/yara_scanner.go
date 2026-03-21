package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// YARARule represents a YARA rule
type YARARule struct {
	ID          string            `json:"id" bson:"id"`
	Name        string            `json:"name" bson:"name"`
	Description string            `json:"description" bson:"description"`
	Author      string            `json:"author" bson:"author"`
	Date        string            `json:"date" bson:"date"`
	Reference   []string         `json:"reference" bson:"reference"`
	Tags        []string         `json:"tags" bson:"tags"`
	Rule        string           `json:"rule" bson:"rule"`
	Enabled     bool             `json:"enabled" bson:"enabled"`
	Severity    string           `json:"severity" bson:"severity"`
	Metadata    map[string]string `json:"metadata" bson:"metadata"`
	CreatedAt   time.Time        `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at" bson:"updated_at"`
}

// YARAMatch represents a YARA rule match
type YARAMatch struct {
	Timestamp   time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID    string    `json:"device_id" bson:"device_id"`
	RuleID      string    `json:"rule_id" bson:"rule_id"`
	RuleName    string    `json:"rule_name" bson:"rule_name"`
	RuleTags    []string  `json:"rule_tags" bson:"rule_tags"`
	FilePath    string    `json:"file_path" bson:"file_path"`
	ProcessName string    `json:"process_name" bson:"process_name"`
	ProcessPID  int32     `json:"process_pid" bson:"process_pid"`
	Meta        string    `json:"meta" bson:"meta"`
	Severity    string    `json:"severity" bson:"severity"`
	Confidence  float64   `json:"confidence" bson:"confidence"`
}

// YARAScanner handles YARA rule scanning
type YARAScanner struct {
	db         *Database
	rules      map[string]YARARule
	matches    []YARAMatch
	rulesPath  string
	isRunning  bool
	stopChan   chan bool
}

// NewYARAScanner creates a new YARA scanner
func NewYARAScanner(db *Database, rulesPath string) *YARAScanner {
	return &YARAScanner{
		db:        db,
		rules:     make(map[string]YARARule),
		matches:   make([]YARAMatch, 0),
		rulesPath: rulesPath,
		isRunning: false,
		stopChan:  make(chan bool),
	}
}

// Start begins YARA scanning
func (ys *YARAScanner) Start() error {
	if ys.isRunning {
		return fmt.Errorf("YARA scanner is already running")
	}

	ys.isRunning = true

	// Load YARA rules from files
	if err := ys.loadRulesFromFiles(); err != nil {
		return fmt.Errorf("failed to load YARA rules: %v", err)
	}

	// Load rules from database
	if err := ys.loadRulesFromDatabase(); err != nil {
		return fmt.Errorf("failed to load YARA rules from database: %v", err)
	}

	// Create default rules if none exist
	if len(ys.rules) == 0 {
		if err := ys.createDefaultRules(); err != nil {
			return fmt.Errorf("failed to create default YARA rules: %v", err)
		}
	}

	return nil
}

// Stop stops YARA scanning
func (ys *YARAScanner) Stop() {
	if !ys.isRunning {
		return
	}

	ys.isRunning = false
	ys.stopChan <- true
}

// loadRulesFromFiles loads YARA rules from rule files
func (ys *YARAScanner) loadRulesFromFiles() error {
	if ys.rulesPath == "" {
		return nil
	}

	return filepath.Walk(ys.rulesPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		if info.IsDir() {
			return nil
		}

		if strings.HasSuffix(strings.ToLower(path), ".yar") || strings.HasSuffix(strings.ToLower(path), ".yara") {
			if err := ys.loadRuleFile(path); err != nil {
				// Log error but continue loading other files
			}
		}

		return nil
	})
}

// loadRuleFile loads a single YARA rule file
func (ys *YARAScanner) loadRuleFile(filePath string) error {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	// Parse YARA rule (simplified - in real implementation, use YARA library)
	rule := YARARule{
		ID:          filepath.Base(filePath),
		Name:        extractRuleName(string(content)),
		Description: extractRuleDescription(string(content)),
		Rule:        string(content),
		Enabled:     true,
		Severity:    "medium",
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	ys.rules[rule.ID] = rule
	return nil
}

// loadRulesFromDatabase loads YARA rules from database
func (ys *YARAScanner) loadRulesFromDatabase() error {
	// This would load from database - for now, return empty
	// In a real implementation, you'd query the database for stored YARA rules
	return nil
}

// createDefaultRules creates default YARA rules
func (ys *YARAScanner) createDefaultRules() error {
	defaultRules := []YARARule{
		{
			ID:          "malware_generic",
			Name:        "Generic Malware",
			Description: "Detects generic malware characteristics",
			Author:      "CyberHandsome",
			Rule: `
rule malware_generic {
	meta:
		description = "Generic malware detection"
		author = "CyberHandsome"
		severity = "high"
	strings:
		$malware1 = "CreateRemoteThread" nocase
		$malware2 = "VirtualAllocEx" nocase
		$malware3 = "WriteProcessMemory" nocase
		$malware4 = "SetWindowsHookEx" nocase
	condition:
		3 of them
}`,
			Enabled:  true,
			Severity: "high",
			Tags:     []string{"malware", "generic"},
		},
		{
			ID:          "powershell_malware",
			Name:        "PowerShell Malware",
			Description: "Detects malicious PowerShell usage",
			Author:      "CyberHandsome",
			Rule: `
rule powershell_malware {
	meta:
		description = "Malicious PowerShell detection"
		author = "CyberHandsome"
		severity = "high"
	strings:
		$ps1 = "powershell.exe" nocase
		$ps2 = "-encodedcommand" nocase
		$ps3 = "invoke-expression" nocase
		$ps4 = "downloadstring" nocase
		$ps5 = "base64" nocase
	condition:
		$ps1 and (2 of ($ps2, $ps3, $ps4, $ps5))
}`,
			Enabled:  true,
			Severity: "high",
			Tags:     []string{"powershell", "malware", "script"},
		},
		{
			ID:          "ransomware_behavior",
			Name:        "Ransomware Behavior",
			Description: "Detects ransomware-like behavior",
			Author:      "CyberHandsome",
			Rule: `
rule ransomware_behavior {
	meta:
		description = "Ransomware behavior detection"
		author = "CyberHandsome"
		severity = "critical"
	strings:
		$ransom1 = ".encrypted" nocase
		$ransom2 = ".locked" nocase
		$ransom3 = ".crypt" nocase
		$ransom4 = "decrypt" nocase
		$ransom5 = "bitcoin" nocase
		$ransom6 = "ransom" nocase
	condition:
		3 of them
}`,
			Enabled:  true,
			Severity: "critical",
			Tags:     []string{"ransomware", "malware", "crypto"},
		},
		{
			ID:          "keylogger_detection",
			Name:        "Keylogger Detection",
			Description: "Detects keylogger characteristics",
			Author:      "CyberHandsome",
			Rule: `
rule keylogger_detection {
	meta:
		description = "Keylogger detection"
		author = "CyberHandsome"
		severity = "critical"
	strings:
		$key1 = "GetAsyncKeyState" nocase
		$key2 = "SetWindowsHookEx" nocase
		$key3 = "GetKeyboardState" nocase
		$key4 = "keylog" nocase
		$key5 = "keystroke" nocase
	condition:
		3 of them
}`,
			Enabled:  true,
			Severity: "critical",
			Tags:     []string{"keylogger", "malware", "stealer"},
		},
		{
			ID:          "trojan_backdoor",
			Name:        "Trojan Backdoor",
			Description: "Detects trojan backdoor characteristics",
			Author:      "CyberHandsome",
			Rule: `
rule trojan_backdoor {
	meta:
		description = "Trojan backdoor detection"
		author = "CyberHandsome"
		severity = "high"
	strings:
		$trojan1 = "backdoor" nocase
		$trojan2 = "reverse" nocase
		$trojan3 = "shell" nocase
		$trojan4 = "nc.exe" nocase
		$trojan5 = "netcat" nocase
		$trojan6 = "bind" nocase
	condition:
		3 of them
}`,
			Enabled:  true,
			Severity: "high",
			Tags:     []string{"trojan", "backdoor", "malware"},
		},
		{
			ID:          "file_infector",
			Name:        "File Infector",
			Description: "Detects file infector characteristics",
			Author:      "CyberHandsome",
			Rule: `
rule file_infector {
	meta:
		description = "File infector detection"
		author = "CyberHandsome"
		severity = "medium"
	strings:
		$infector1 = "infect" nocase
		$infector2 = "append" nocase
		$infector3 = "overwrite" nocase
		$infector4 = ".exe" nocase
		$infector5 = "peheader" nocase
	condition:
		3 of them
}`,
			Enabled:  true,
			Severity: "medium",
			Tags:     []string{"infector", "virus", "malware"},
		},
	}

	for _, rule := range defaultRules {
		ys.rules[rule.ID] = rule
	}

	return nil
}

// ScanFile scans a file with YARA rules
func (ys *YARAScanner) ScanFile(deviceID, filePath string, processName string, pid int32) error {
	// Read file content
	content, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	// Scan with all enabled rules
	for _, rule := range ys.rules {
		if !rule.Enabled {
			continue
		}

		if ys.matchesRule(content, &rule) {
			match := YARAMatch{
				Timestamp:   time.Now(),
				DeviceID:    deviceID,
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				RuleTags:    rule.Tags,
				FilePath:    filePath,
				ProcessName: processName,
				ProcessPID:  pid,
				Severity:    rule.Severity,
				Confidence:  ys.calculateConfidence(&rule, content),
			}

			ys.matches = append(ys.matches, match)
			ys.storeYARAMatch(match)
		}
	}

	return nil
}

// ScanProcess scans a process with YARA rules
func (ys *YARAScanner) ScanProcess(deviceID string, process ProcessInfo) error {
	// Scan process memory (simplified - in real implementation, use process memory APIs)
	processData := []byte(process.CmdLine + process.Name + process.Executable)

	// Scan with all enabled rules
	for _, rule := range ys.rules {
		if !rule.Enabled {
			continue
		}

		if ys.matchesRule(processData, &rule) {
			match := YARAMatch{
				Timestamp:   time.Now(),
				DeviceID:    deviceID,
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				RuleTags:    rule.Tags,
				FilePath:    process.Executable,
				ProcessName: process.Name,
				ProcessPID:  process.PID,
				Severity:    rule.Severity,
				Confidence:  ys.calculateConfidence(&rule, processData),
			}

			ys.matches = append(ys.matches, match)
			ys.storeYARAMatch(match)
		}
	}

	return nil
}

// matchesRule checks if content matches a YARA rule (simplified)
func (ys *YARAScanner) matchesRule(content []byte, rule *YARARule) bool {
	// This is a simplified implementation
	// In a real implementation, you would use the YARA library to compile and scan rules
	
	contentStr := string(content)
	contentStr = strings.ToLower(contentStr)
	
	// Extract strings from rule (simplified)
	if strings.Contains(strings.ToLower(rule.Rule), "strings:") {
		// Look for string patterns
		if strings.Contains(contentStr, "malware") || 
		   strings.Contains(contentStr, "powershell") ||
		   strings.Contains(contentStr, "ransomware") ||
		   strings.Contains(contentStr, "keylogger") ||
		   strings.Contains(contentStr, "backdoor") {
			return true
		}
	}
	
	return false
}

// calculateConfidence calculates confidence score for a match
func (ys *YARAScanner) calculateConfidence(rule *YARARule, content []byte) float64 {
	// Simple confidence calculation based on rule complexity and content match
	confidence := 0.5
	
	// Increase confidence for more specific rules
	if strings.Contains(strings.ToLower(rule.Name), "specific") {
		confidence += 0.2
	}
	
	// Increase confidence for rules with more tags
	if len(rule.Tags) > 2 {
		confidence += 0.1
	}
	
	// Increase confidence for critical severity rules
	if rule.Severity == "critical" {
		confidence += 0.2
	}
	
	// Cap confidence at 1.0
	if confidence > 1.0 {
		confidence = 1.0
	}
	
	return confidence
}

// storeYARAMatch stores a YARA match
func (ys *YARAScanner) storeYARAMatch(match YARAMatch) {
	// Convert to LogEntry for storage
	logEntry := LogEntry{
		DeviceID: match.DeviceID,
		Timestamp: match.Timestamp,
		LogType: "yara_match",
		Processes: []ProcessInfo{
			{
				Name:      "YARAScanner",
				Timestamp: match.Timestamp,
				CmdLine: fmt.Sprintf("YARA Match: %s - %s", match.RuleName, match.FilePath),
			},
		},
	}

	if err := ys.db.InsertLog(logEntry); err != nil {
		// Log error but don't stop scanning
	}
}

// AddRule adds a new YARA rule
func (ys *YARAScanner) AddRule(rule YARARule) error {
	rule.CreatedAt = time.Now()
	rule.UpdatedAt = time.Now()
	ys.rules[rule.ID] = rule
	return nil
}

// RemoveRule removes a YARA rule by ID
func (ys *YARAScanner) RemoveRule(ruleID string) {
	delete(ys.rules, ruleID)
}

// UpdateRule updates a YARA rule
func (ys *YARAScanner) UpdateRule(rule YARARule) error {
	rule.UpdatedAt = time.Now()
	ys.rules[rule.ID] = rule
	return nil
}

// GetRule returns a YARA rule by ID
func (ys *YARAScanner) GetRule(ruleID string) (*YARARule, bool) {
	rule, exists := ys.rules[ruleID]
	return &rule, exists
}

// GetAllRules returns all YARA rules
func (ys *YARAScanner) GetAllRules() map[string]YARARule {
	// Return a copy to prevent external modification
	rules := make(map[string]YARARule)
	for k, v := range ys.rules {
		rules[k] = v
	}
	return rules
}

// GetRecentMatches returns recent YARA matches
func (ys *YARAScanner) GetRecentMatches(limit int) []YARAMatch {
	if limit <= 0 || limit > len(ys.matches) {
		limit = len(ys.matches)
	}

	start := len(ys.matches) - limit
	return ys.matches[start:]
}

// GetRulesByTag returns rules grouped by tag
func (ys *YARAScanner) GetRulesByTag() map[string][]YARARule {
	taggedRules := make(map[string][]YARARule)
	
	for _, rule := range ys.rules {
		for _, tag := range rule.Tags {
			taggedRules[tag] = append(taggedRules[tag], rule)
		}
	}
	
	return taggedRules
}

// EnableRule enables a YARA rule
func (ys *YARAScanner) EnableRule(ruleID string) error {
	if rule, exists := ys.rules[ruleID]; exists {
		rule.Enabled = true
		rule.UpdatedAt = time.Now()
		ys.rules[ruleID] = rule
		return nil
	}
	return fmt.Errorf("rule not found: %s", ruleID)
}

// DisableRule disables a YARA rule
func (ys *YARAScanner) DisableRule(ruleID string) error {
	if rule, exists := ys.rules[ruleID]; exists {
		rule.Enabled = false
		rule.UpdatedAt = time.Now()
		ys.rules[ruleID] = rule
		return nil
	}
	return fmt.Errorf("rule not found: %s", ruleID)
}

// Helper functions for parsing YARA rules

func extractRuleName(ruleContent string) string {
	lines := strings.Split(ruleContent, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "rule ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				return parts[1]
			}
		}
	}
	return "unknown"
}

func extractRuleDescription(ruleContent string) string {
	lines := strings.Split(ruleContent, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "description") {
			if start := strings.Index(line, "\""); start != -1 {
				if end := strings.Index(line[start+1:], "\""); end != -1 {
					return line[start+1 : start+1+end]
				}
			}
		}
	}
	return "No description available"
}
