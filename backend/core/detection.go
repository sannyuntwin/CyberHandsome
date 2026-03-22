package main

import (
	"fmt"
	"log"
	"regexp"
	"strings"
)

// DetectionEngine handles security rule evaluation
type DetectionEngine struct {
	rules []DetectionRule
	db    *Database
}

// NewDetectionEngine creates a new detection engine
func NewDetectionEngine(db *Database) *DetectionEngine {
	return &DetectionEngine{
		db: db,
	}
}

// LoadRules loads detection rules from database
func (de *DetectionEngine) LoadRules() error {
	rules, err := de.db.GetDetectionRules()
	if err != nil {
		return fmt.Errorf("failed to load detection rules: %v", err)
	}
	de.rules = rules
	log.Printf("Loaded %d detection rules", len(rules))
	return nil
}

// EvaluateProcess evaluates a process against all detection rules
func (de *DetectionEngine) EvaluateProcess(deviceID string, process ProcessInfo) []Alert {
	var alerts []Alert

	for _, rule := range de.rules {
		if !rule.Enabled {
			continue
		}

		alert := de.evaluateRule(deviceID, rule, process)
		if alert != nil {
			alerts = append(alerts, *alert)
		}
	}

	return alerts
}

// evaluateRule evaluates a single rule against a process
func (de *DetectionEngine) evaluateRule(deviceID string, rule DetectionRule, process ProcessInfo) *Alert {
	var matched bool
	var description string

	// Check process name exact match
	if rule.ProcessName != "" {
		if strings.EqualFold(process.Name, rule.ProcessName) {
			matched = true
			description = fmt.Sprintf("Process name matches: %s", process.Name)
		}
	}

	// Check process name contains
	if !matched && rule.ProcessNameContains != "" {
		if matched, _ = regexp.MatchString(strings.ToLower(rule.ProcessNameContains), strings.ToLower(process.Name)); matched {
			description = fmt.Sprintf("Process name contains suspicious pattern: %s", process.Name)
		}
	}

	// Check command line contains
	if !matched && rule.CmdLineContains != "" {
		if matched, _ = regexp.MatchString(strings.ToLower(rule.CmdLineContains), strings.ToLower(process.CmdLine)); matched {
			description = fmt.Sprintf("Command line contains suspicious pattern: %s", process.CmdLine)
		}
	}

	// Check executable path
	if !matched && rule.ExecutablePath != "" {
		if strings.EqualFold(process.Executable, rule.ExecutablePath) {
			matched = true
			description = fmt.Sprintf("Executable path matches: %s", process.Executable)
		}
	}

	// Check CPU threshold
	if !matched && rule.CPUThreshold > 0 {
		if process.CPUPercent > rule.CPUThreshold {
			matched = true
			description = fmt.Sprintf("High CPU usage: %.2f%% (threshold: %.2f%%)", process.CPUPercent, rule.CPUThreshold)
		}
	}

	// Check memory threshold
	if !matched && rule.MemoryThreshold > 0 {
		if process.MemoryPercent > rule.MemoryThreshold {
			matched = true
			description = fmt.Sprintf("High memory usage: %.2f%% (threshold: %.2f%%)", process.MemoryPercent, rule.MemoryThreshold)
		}
	}

	if matched {
		return &Alert{
			DeviceID:    deviceID,
			RuleName:    rule.Name,
			Severity:    rule.Severity,
			Description: description,
			ProcessInfo: process,
			Timestamp:   process.Timestamp,
			Status:      "open",
		}
	}

	return nil
}

// EvaluateLogEntry evaluates all processes in a log entry
func (de *DetectionEngine) EvaluateLogEntry(logEntry LogEntry) []Alert {
	var allAlerts []Alert

	for _, process := range logEntry.Processes {
		alerts := de.EvaluateProcess(logEntry.DeviceID, process)
		allAlerts = append(allAlerts, alerts...)
	}

	return allAlerts
}

// ProcessAlerts processes and stores alerts
func (de *DetectionEngine) ProcessAlerts(alerts []Alert) error {
	for _, alert := range alerts {
		err := de.db.InsertAlert(alert)
		if err != nil {
			log.Printf("Failed to insert alert: %v", err)
			continue
		}
		
		log.Printf("Alert generated: %s - %s (Device: %s, Severity: %s)", 
			alert.RuleName, alert.Description, alert.DeviceID, alert.Severity)
	}
	return nil
}
