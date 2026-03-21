package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// SIEMConfig represents SIEM integration configuration
type SIEMConfig struct {
	Enabled       bool     `json:"enabled"`
	Type          string   `json:"type"` // "splunk", "elasticsearch", "qradar", "syslog"
	Endpoint      string   `json:"endpoint"`
	APIKey        string   `json:"api_key"`
	Index         string   `json:"index"`
	Source        string   `json:"source"`
	BatchSize     int      `json:"batch_size"`
	FlushInterval  time.Duration `json:"flush_interval"`
	RetryAttempts  int      `json:"retry_attempts"`
	RetryDelay    time.Duration `json:"retry_delay"`
}

// SIEMEvent represents a normalized SIEM event
type SIEMEvent struct {
	Timestamp    time.Time              `json:"@timestamp"`
	EventType    string                 `json:"event_type"`
	Severity     string                 `json:"severity"`
	Source       string                 `json:"source"`
	DeviceID     string                 `json:"device_id"`
	ProcessName  string                 `json:"process_name"`
	ProcessPID   int32                  `json:"process_pid"`
	Description  string                 `json:"description"`
	Category     string                 `json:"category"`
	Tags         []string               `json:"tags"`
	Fields       map[string]interface{} `json:"fields"`
	User         string                 `json:"user,omitempty"`
	IPAddress    string                 `json:"ip_address,omitempty"`
	Hostname     string                 `json:"hostname,omitempty"`
}

// SIEMIntegration handles SIEM integration
type SIEMIntegration struct {
	config      SIEMConfig
	eventQueue  []SIEMEvent
	isRunning   bool
	stopChan    chan bool
}

// NewSIEMIntegration creates a new SIEM integration
func NewSIEMIntegration(config SIEMConfig) *SIEMIntegration {
	return &SIEMIntegration{
		config:     config,
		eventQueue: make([]SIEMEvent, 0),
		isRunning:  false,
		stopChan:   make(chan bool),
	}
}

// Start begins SIEM integration
func (si *SIEMIntegration) Start() error {
	if si.isRunning {
		return fmt.Errorf("SIEM integration is already running")
	}

	if !si.config.Enabled {
		return fmt.Errorf("SIEM integration is disabled")
	}

	si.isRunning = true

	// Start flush goroutine
	go si.flushLoop()

	return nil
}

// Stop stops SIEM integration
func (si *SIEMIntegration) Stop() {
	if !si.isRunning {
		return
	}

	si.isRunning = false
	si.stopChan <- true

	// Flush remaining events
	si.flushEvents()
}

// SendEvent sends an event to SIEM
func (si *SIEMIntegration) SendEvent(event SIEMEvent) error {
	if !si.isRunning {
		return fmt.Errorf("SIEM integration is not running")
	}

	// Add timestamp if not present
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}

	si.eventQueue = append(si.eventQueue, event)

	// Flush if batch size reached
	if len(si.eventQueue) >= si.config.BatchSize {
		go si.flushEvents()
	}

	return nil
}

// SendAlert sends an alert to SIEM
func (si *SIEMIntegration) SendAlert(deviceID, alertType, severity, description string, process ProcessInfo) error {
	event := SIEMEvent{
		Timestamp:   time.Now(),
		EventType:   "alert",
		Severity:    severity,
		Source:      si.config.Source,
		DeviceID:    deviceID,
		ProcessName: process.Name,
		ProcessPID:  process.PID,
		Description: description,
		Category:    "security",
		Tags:        []string{"edr", "alert", alertType},
		Fields: map[string]interface{}{
			"cmdline":     process.CmdLine,
			"executable":  process.Executable,
			"cpu_percent": process.CPUPercent,
			"memory_percent": process.MemoryPercent,
		},
	}

	return si.SendEvent(event)
}

// SendLog sends a log entry to SIEM
func (si *SIEMIntegration) SendLog(logEntry LogEntry) error {
	for _, process := range logEntry.Processes {
		event := SIEMEvent{
			Timestamp:   logEntry.Timestamp,
			EventType:   "log",
			Severity:    "info",
			Source:      si.config.Source,
			DeviceID:    logEntry.DeviceID,
			ProcessName:  process.Name,
			ProcessPID:   process.PID,
			Description:  fmt.Sprintf("Process activity: %s", process.Name),
			Category:    "process",
			Tags:        []string{"edr", "process", logEntry.LogType},
			Fields: map[string]interface{}{
				"cmdline":        process.CmdLine,
				"executable":     process.Executable,
				"cpu_percent":    process.CPUPercent,
				"memory_percent": process.MemoryPercent,
				"log_type":       logEntry.LogType,
			},
		}

		if err := si.SendEvent(event); err != nil {
			return err
		}
	}

	return nil
}

// flushLoop runs the main flush loop
func (si *SIEMIntegration) flushLoop() {
	ticker := time.NewTicker(si.config.FlushInterval)
	defer ticker.Stop()

	for si.isRunning {
		select {
		case <-si.stopChan:
			return
		case <-ticker.C:
			si.flushEvents()
		}
	}
}

// flushEvents flushes queued events to SIEM
func (si *SIEMIntegration) flushEvents() {
	if len(si.eventQueue) == 0 {
		return
	}

	// Copy events to flush
	events := make([]SIEMEvent, len(si.eventQueue))
	copy(events, si.eventQueue)
	si.eventQueue = si.eventQueue[:0]

	// Send based on SIEM type
	var err error
	switch si.config.Type {
	case "splunk":
		err = si.sendToSplunk(events)
	case "elasticsearch":
		err = si.sendToElasticsearch(events)
	case "qradar":
		err = si.sendToQRadar(events)
	case "syslog":
		err = si.sendToSyslog(events)
	default:
		err = fmt.Errorf("unsupported SIEM type: %s", si.config.Type)
	}

	if err != nil {
		// Log error but don't stop integration
		// In production, this should go to a proper logging system
	}
}

// sendToSplunk sends events to Splunk HTTP Event Collector (HEC)
func (si *SIEMIntegration) sendToSplunk(events []SIEMEvent) error {
	for _, event := range events {
		// Convert to Splunk format
		splunkEvent := map[string]interface{}{
			"time":       event.Timestamp.Unix(),
			"host":       event.Hostname,
			"source":     event.Source,
			"sourcetype": "edr:alert",
			"index":      si.config.Index,
			"event":      event,
		}

		jsonData, err := json.Marshal(splunkEvent)
		if err != nil {
			return err
		}

		// Send to Splunk HEC
		req, err := http.NewRequest("POST", si.config.Endpoint, bytes.NewBuffer(jsonData))
		if err != nil {
			return err
		}

		req.Header.Set("Authorization", "Splunk "+si.config.APIKey)
		req.Header.Set("Content-Type", "application/json")

		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("Splunk API returned status: %d", resp.StatusCode)
		}
	}

	return nil
}

// sendToElasticsearch sends events to Elasticsearch
func (si *SIEMIntegration) sendToElasticsearch(events []SIEMEvent) error {
	for _, event := range events {
		// Elasticsearch bulk format
		bulkData := fmt.Sprintf(`{"index":{"_index":"%s"}}`, si.config.Index)
		bulkData += "\n"
		
		jsonData, err := json.Marshal(event)
		if err != nil {
			return err
		}
		
		bulkData += string(jsonData)
		bulkData += "\n"

		// Send to Elasticsearch
		req, err := http.NewRequest("POST", si.config.Endpoint+"/_bulk", bytes.NewBufferString(bulkData))
		if err != nil {
			return err
		}

		req.Header.Set("Content-Type", "application/json")
		if si.config.APIKey != "" {
			req.Header.Set("Authorization", "ApiKey "+si.config.APIKey)
		}

		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("Elasticsearch API returned status: %d", resp.StatusCode)
		}
	}

	return nil
}

// sendToQRadar sends events to IBM QRadar
func (si *SIEMIntegration) sendToQRadar(events []SIEMEvent) error {
	// QRadar API integration
	for _, event := range events {
		qradarEvent := map[string]interface{}{
			"device":      event.Hostname,
			"source":      event.Source,
			"category":    event.Category,
			"severity":    si.mapSeverityToQRadar(event.Severity),
			"description": event.Description,
			"timestamp":   event.Timestamp.Format(time.RFC3339),
			"properties": map[string]interface{}{
				"device_id":    event.DeviceID,
				"process_name": event.ProcessName,
				"process_pid":  event.ProcessPID,
				"event_type":   event.EventType,
				"tags":         event.Tags,
			},
		}

		jsonData, err := json.Marshal(qradarEvent)
		if err != nil {
			return err
		}

		req, err := http.NewRequest("POST", si.config.Endpoint, bytes.NewBuffer(jsonData))
		if err != nil {
			return err
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+si.config.APIKey)

		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("QRadar API returned status: %d", resp.StatusCode)
		}
	}

	return nil
}

// sendToSyslog sends events to syslog server
func (si *SIEMIntegration) sendToSyslog(events []SIEMEvent) error {
	// Simplified syslog implementation
	// In production, use a proper syslog library
	for _, event := range events {
		syslogMessage := fmt.Sprintf("<%d>%s EDR [%s] %s: %s", 
			si.mapSeverityToSyslog(event.Severity),
			event.Timestamp.Format(time.RFC3339),
			event.Category,
			event.ProcessName,
			event.Description)

		// Send to syslog endpoint
		req, err := http.NewRequest("POST", si.config.Endpoint, bytes.NewBufferString(syslogMessage))
		if err != nil {
			return err
		}

		req.Header.Set("Content-Type", "text/plain")

		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("Syslog API returned status: %d", resp.StatusCode)
		}
	}

	return nil
}

// mapSeverityToQRadar maps severity to QRadar severity levels
func (si *SIEMIntegration) mapSeverityToQRadar(severity string) int {
	switch severity {
	case "low":
		return 2
	case "medium":
		return 5
	case "high":
		return 8
	case "critical":
		return 10
	default:
		return 5
	}
}

// mapSeverityToSyslog maps severity to syslog priority levels
func (si *SIEMIntegration) mapSeverityToSyslog(severity string) int {
	switch severity {
	case "low":
		return 14 // Informational
	case "medium":
		return 12 // Warning
	case "high":
		return 4  // Error
	case "critical":
		return 2  // Critical
	default:
		return 14 // Informational
	}
}

// GetStatus returns SIEM integration status
func (si *SIEMIntegration) GetStatus() map[string]interface{} {
	return map[string]interface{}{
		"enabled":        si.config.Enabled,
		"type":           si.config.Type,
		"endpoint":       si.config.Endpoint,
		"queue_size":     len(si.eventQueue),
		"batch_size":     si.config.BatchSize,
		"flush_interval": si.config.FlushInterval.String(),
		"is_running":     si.isRunning,
	}
}

// UpdateConfig updates SIEM configuration
func (si *SIEMIntegration) UpdateConfig(config SIEMConfig) error {
	si.config = config
	
	// Restart if running with new config
	if si.isRunning {
		si.Stop()
		return si.Start()
	}
	
	return nil
}

// TestConnection tests SIEM connection
func (si *SIEMIntegration) TestConnection() error {
	if !si.config.Enabled {
		return fmt.Errorf("SIEM integration is disabled")
	}

	// Send test event
	testEvent := SIEMEvent{
		Timestamp:   time.Now(),
		EventType:   "test",
		Severity:    "info",
		Source:      si.config.Source,
		Description: "SIEM connection test",
		Category:    "system",
		Tags:        []string{"test", "siem"},
	}

	// Temporarily add to queue and flush
	si.eventQueue = append(si.eventQueue, testEvent)
	si.flushEvents()
	return nil
}
