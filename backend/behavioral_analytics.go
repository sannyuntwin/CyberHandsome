package main

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// BehaviorProfile represents a behavioral profile for a process or user
type BehaviorProfile struct {
	EntityID      string                 `json:"entity_id" bson:"entity_id"`
	EntityType    string                 `json:"entity_type" bson:"entity_type"` // "process", "user", "device"
	ProfileData   map[string]interface{} `json:"profile_data" bson:"profile_data"`
	BaselineScore float64                `json:"baseline_score" bson:"baseline_score"`
	RiskScore     float64                `json:"risk_score" bson:"risk_score"`
	LastUpdated   time.Time              `json:"last_updated" bson:"last_updated"`
	SampleCount   int                    `json:"sample_count" bson:"sample_count"`
}

// BehaviorEvent represents a behavior event
type BehaviorEvent struct {
	Timestamp      time.Time              `json:"timestamp" bson:"timestamp"`
	DeviceID       string                 `json:"device_id" bson:"device_id"`
	EntityID       string                 `json:"entity_id" bson:"entity_id"`
	EntityType     string                 `json:"entity_type" bson:"entity_type"`
	EventType      string                 `json:"event_type" bson:"event_type"`
	EventData      map[string]interface{} `json:"event_data" bson:"event_data"`
	AnomalyScore   float64                `json:"anomaly_score" bson:"anomaly_score"`
	RiskLevel      string                 `json:"risk_level" bson:"risk_level"`
	IsAnomaly      bool                   `json:"is_anomaly" bson:"is_anomaly"`
}

// BehaviorAlert represents a behavioral anomaly alert
type BehaviorAlert struct {
	Timestamp     time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID      string    `json:"device_id" bson:"device_id"`
	EntityID      string    `json:"entity_id" bson:"entity_id"`
	EntityType    string    `json:"entity_type" bson:"entity_type"`
	AlertType     string    `json:"alert_type" bson:"alert_type"`
	Severity      string    `json:"severity" bson:"severity"`
	Description   string    `json:"description" bson:"description"`
	AnomalyScore  float64   `json:"anomaly_score" bson:"anomaly_score"`
	Confidence     float64   `json:"confidence" bson:"confidence"`
	ProcessName   string    `json:"process_name" bson:"process_name"`
	ProcessPID    int32     `json:"process_pid" bson:"process_pid"`
	UserID        string    `json:"user_id" bson:"user_id"`
}

// BehavioralAnalytics handles behavioral analysis
type BehavioralAnalytics struct {
	db             *Database
	profiles       map[string]*BehaviorProfile
	events         []BehaviorEvent
	anomalyThreshold float64
	mu             sync.RWMutex
	isRunning      bool
	stopChan       chan bool
}

// NewBehavioralAnalytics creates a new behavioral analytics engine
func NewBehavioralAnalytics(db *Database) *BehavioralAnalytics {
	return &BehavioralAnalytics{
		db:               db,
		profiles:         make(map[string]*BehaviorProfile),
		events:           make([]BehaviorEvent, 0),
		anomalyThreshold:  0.7, // Threshold for anomaly detection
		isRunning:        false,
		stopChan:         make(chan bool),
	}
}

// Start begins behavioral analysis
func (ba *BehavioralAnalytics) Start() error {
	if ba.isRunning {
		return fmt.Errorf("behavioral analytics is already running")
	}

	ba.isRunning = true

	// Load existing profiles from database
	if err := ba.loadProfiles(); err != nil {
		return fmt.Errorf("failed to load profiles: %v", err)
	}

	// Start analysis goroutine
	go ba.analysisLoop()

	return nil
}

// Stop stops behavioral analysis
func (ba *BehavioralAnalytics) Stop() {
	if !ba.isRunning {
		return
	}

	ba.isRunning = false
	ba.stopChan <- true
}

// analysisLoop runs the main analysis loop
func (ba *BehavioralAnalytics) analysisLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for ba.isRunning {
		select {
		case <-ba.stopChan:
			return
		case <-ticker.C:
			ba.analyzeEvents()
			ba.updateProfiles()
		}
	}
}

// ProcessProcessEvent processes a process event for behavioral analysis
func (ba *BehavioralAnalytics) ProcessProcessEvent(deviceID, processName string, pid int32, eventData map[string]interface{}) {
	entityID := fmt.Sprintf("%s:%d", processName, pid)
	
	event := BehaviorEvent{
		Timestamp:  time.Now(),
		DeviceID:   deviceID,
		EntityID:   entityID,
		EntityType: "process",
		EventType:  "process_activity",
		EventData:  eventData,
	}

	ba.mu.Lock()
	ba.events = append(ba.events, event)
	ba.mu.Unlock()

	// Analyze event immediately for real-time detection
	go ba.analyzeEvent(&event)
}

// ProcessNetworkEvent processes a network event for behavioral analysis
func (ba *BehavioralAnalytics) ProcessNetworkEvent(deviceID, processName string, pid int32, eventData map[string]interface{}) {
	entityID := fmt.Sprintf("%s:%d", processName, pid)
	
	event := BehaviorEvent{
		Timestamp:  time.Now(),
		DeviceID:   deviceID,
		EntityID:   entityID,
		EntityType: "process",
		EventType:  "network_activity",
		EventData:  eventData,
	}

	ba.mu.Lock()
	ba.events = append(ba.events, event)
	ba.mu.Unlock()

	go ba.analyzeEvent(&event)
}

// ProcessFileEvent processes a file event for behavioral analysis
func (ba *BehavioralAnalytics) ProcessFileEvent(deviceID, processName string, pid int32, eventData map[string]interface{}) {
	entityID := fmt.Sprintf("%s:%d", processName, pid)
	
	event := BehaviorEvent{
		Timestamp:  time.Now(),
		DeviceID:   deviceID,
		EntityID:   entityID,
		EntityType: "process",
		EventType:  "file_activity",
		EventData:  eventData,
	}

	ba.mu.Lock()
	ba.events = append(ba.events, event)
	ba.mu.Unlock()

	go ba.analyzeEvent(&event)
}

// analyzeEvent analyzes a single event for anomalies
func (ba *BehavioralAnalytics) analyzeEvent(event *BehaviorEvent) {
	ba.mu.RLock()
	profile, exists := ba.profiles[event.EntityID]
	ba.mu.RUnlock()

	if !exists {
		// Create new profile
		profile = ba.createNewProfile(event.EntityID, event.EntityType)
		ba.mu.Lock()
		ba.profiles[event.EntityID] = profile
		ba.mu.Unlock()
	}

	// Calculate anomaly score
	anomalyScore := ba.calculateAnomalyScore(profile, event)
	event.AnomalyScore = anomalyScore
	event.IsAnomaly = anomalyScore > ba.anomalyThreshold
	event.RiskLevel = ba.assessRiskLevel(anomalyScore)

	// Generate alert if anomaly detected
	if event.IsAnomaly {
		alert := BehaviorAlert{
			Timestamp:    event.Timestamp,
			DeviceID:     event.DeviceID,
			EntityID:     event.EntityID,
			EntityType:   event.EntityType,
			AlertType:    "behavioral_anomaly",
			Severity:     event.RiskLevel,
			Description:  fmt.Sprintf("Behavioral anomaly detected for %s", event.EntityID),
			AnomalyScore: anomalyScore,
			Confidence:   ba.calculateConfidence(anomalyScore),
		}

		ba.storeBehaviorAlert(alert)
	}

	// Update profile with new data
	ba.updateProfileWithEvent(profile, event)
}

// calculateAnomalyScore calculates anomaly score for an event
func (ba *BehavioralAnalytics) calculateAnomalyScore(profile *BehaviorProfile, event *BehaviorEvent) float64 {
	var score float64
	var weights []float64

	// Analyze CPU usage if available
	if cpuUsage, ok := event.EventData["cpu_percent"].(float64); ok {
		profileCPU, _ := profile.ProfileData["avg_cpu"].(float64)
		if profileCPU > 0 {
			deviation := math.Abs(cpuUsage-profileCPU) / profileCPU
			score += deviation * 0.3
			weights = append(weights, 0.3)
		}
	}

	// Analyze memory usage if available
	if memUsage, ok := event.EventData["memory_percent"].(float64); ok {
		profileMem, _ := profile.ProfileData["avg_memory"].(float64)
		if profileMem > 0 {
			deviation := math.Abs(memUsage-profileMem) / profileMem
			score += deviation * 0.2
			weights = append(weights, 0.2)
		}
	}

	// Analyze network activity if available
	if netActivity, ok := event.EventData["network_connections"].(int); ok {
		profileNet, _ := profile.ProfileData["avg_network"].(float64)
		if profileNet > 0 {
			deviation := math.Abs(float64(netActivity)-profileNet) / profileNet
			score += deviation * 0.3
			weights = append(weights, 0.3)
		}
	}

	// Analyze file operations if available
	if fileOps, ok := event.EventData["file_operations"].(int); ok {
		profileFile, _ := profile.ProfileData["avg_file_ops"].(float64)
		if profileFile > 0 {
			deviation := math.Abs(float64(fileOps)-profileFile) / profileFile
			score += deviation * 0.2
			weights = append(weights, 0.2)
		}
	}

	// Normalize score
	if len(weights) > 0 {
		score = score / float64(len(weights))
	}

	// Cap score at 1.0
	if score > 1.0 {
		score = 1.0
	}

	return score
}

// assessRiskLevel assesses risk level based on anomaly score
func (ba *BehavioralAnalytics) assessRiskLevel(score float64) string {
	if score >= 0.9 {
		return "critical"
	} else if score >= 0.8 {
		return "high"
	} else if score >= 0.7 {
		return "medium"
	} else {
		return "low"
	}
}

// calculateConfidence calculates confidence level for anomaly detection
func (ba *BehavioralAnalytics) calculateConfidence(score float64) float64 {
	// Higher confidence for higher anomaly scores and more data points
	return math.Min(score*1.2, 1.0)
}

// createNewProfile creates a new behavior profile
func (ba *BehavioralAnalytics) createNewProfile(entityID, entityType string) *BehaviorProfile {
	return &BehaviorProfile{
		EntityID:    entityID,
		EntityType:  entityType,
		ProfileData: make(map[string]interface{}),
		BaselineScore: 0.0,
		RiskScore:     0.0,
		LastUpdated:   time.Now(),
		SampleCount:   0,
	}
}

// updateProfileWithEvent updates a profile with new event data
func (ba *BehavioralAnalytics) updateProfileWithEvent(profile *BehaviorProfile, event *BehaviorEvent) {
	profile.SampleCount++
	profile.LastUpdated = time.Now()

	// Update CPU usage statistics
	if cpuUsage, ok := event.EventData["cpu_percent"].(float64); ok {
		ba.updateProfileStat(profile, "cpu_percent", cpuUsage)
	}

	// Update memory usage statistics
	if memUsage, ok := event.EventData["memory_percent"].(float64); ok {
		ba.updateProfileStat(profile, "memory_percent", memUsage)
	}

	// Update network activity statistics
	if netActivity, ok := event.EventData["network_connections"].(int); ok {
		ba.updateProfileStat(profile, "network_connections", float64(netActivity))
	}

	// Update file operation statistics
	if fileOps, ok := event.EventData["file_operations"].(int); ok {
		ba.updateProfileStat(profile, "file_operations", float64(fileOps))
	}

	// Update risk score
	profile.RiskScore = (profile.RiskScore + event.AnomalyScore) / 2.0
}

// updateProfileStat updates a specific statistic in the profile
func (ba *BehavioralAnalytics) updateProfileStat(profile *BehaviorProfile, statName string, value float64) {
	avgKey := fmt.Sprintf("avg_%s", statName)
	minKey := fmt.Sprintf("min_%s", statName)
	maxKey := fmt.Sprintf("max_%s", statName)

	currentAvg, avgExists := profile.ProfileData[avgKey].(float64)
	currentMin, minExists := profile.ProfileData[minKey].(float64)
	currentMax, maxExists := profile.ProfileData[maxKey].(float64)

	if !avgExists {
		profile.ProfileData[avgKey] = value
		profile.ProfileData[minKey] = value
		profile.ProfileData[maxKey] = value
	} else {
		// Update running average
		newAvg := (currentAvg*float64(profile.SampleCount-1) + value) / float64(profile.SampleCount)
		profile.ProfileData[avgKey] = newAvg

		// Update min/max
		if !minExists || value < currentMin {
			profile.ProfileData[minKey] = value
		}
		if !maxExists || value > currentMax {
			profile.ProfileData[maxKey] = value
		}
	}
}

// analyzeEvents analyzes batch of events
func (ba *BehavioralAnalytics) analyzeEvents() {
	ba.mu.Lock()
	defer ba.mu.Unlock()

	// Keep only recent events (last 10000)
	if len(ba.events) > 10000 {
		ba.events = ba.events[len(ba.events)-10000:]
	}

	// Analyze patterns across events
	ba.analyzePatterns()
}

// analyzePatterns analyzes patterns across multiple events
func (ba *BehavioralAnalytics) analyzePatterns() {
	// Group events by entity
	entityEvents := make(map[string][]BehaviorEvent)
	for _, event := range ba.events {
		entityEvents[event.EntityID] = append(entityEvents[event.EntityID], event)
	}

	// Analyze each entity's behavior patterns
	for entityID, events := range entityEvents {
		if len(events) < 10 {
			continue // Need sufficient data for pattern analysis
		}

		ba.analyzeEntityPatterns(entityID, events)
	}
}

// analyzeEntityPatterns analyzes patterns for a specific entity
func (ba *BehavioralAnalytics) analyzeEntityPatterns(entityID string, events []BehaviorEvent) {
	// Analyze time-based patterns
	ba.analyzeTimePatterns(entityID, events)

	// Analyze frequency patterns
	ba.analyzeFrequencyPatterns(entityID, events)

	// Analyze correlation patterns
	ba.analyzeCorrelationPatterns(entityID, events)
}

// analyzeTimePatterns analyzes time-based patterns
func (ba *BehavioralAnalytics) analyzeTimePatterns(entityID string, events []BehaviorEvent) {
	// Check for unusual activity times (e.g., activity at 3 AM)
	nighttimeActivity := 0
	for _, event := range events {
		hour := event.Timestamp.Hour()
		if hour < 6 || hour > 22 {
			nighttimeActivity++
		}
	}

	nighttimeRatio := float64(nighttimeActivity) / float64(len(events))
	if nighttimeRatio > 0.3 {
		// Alert on unusual nighttime activity
		alert := BehaviorAlert{
			Timestamp:   time.Now(),
			EntityID:    entityID,
			AlertType:   "unusual_time_pattern",
			Severity:    "medium",
			Description: fmt.Sprintf("Unusual nighttime activity detected for %s", entityID),
			Confidence:  nighttimeRatio,
		}
		ba.storeBehaviorAlert(alert)
	}
}

// analyzeFrequencyPatterns analyzes frequency patterns
func (ba *BehavioralAnalytics) analyzeFrequencyPatterns(entityID string, events []BehaviorEvent) {
	// Check for burst activity
	if len(events) < 2 {
		return
	}

	// Sort events by timestamp
	sort.Slice(events, func(i, j int) bool {
		return events[i].Timestamp.Before(events[j].Timestamp)
	})

	// Check for high frequency events in short time window
	windowSize := 5 * time.Minute
	maxEventsInWindow := 0

	for i := 0; i < len(events); i++ {
		windowStart := events[i].Timestamp
		windowEnd := windowStart.Add(windowSize)
		
		eventsInWindow := 0
		for j := i; j < len(events) && events[j].Timestamp.Before(windowEnd); j++ {
			eventsInWindow++
		}
		
		if eventsInWindow > maxEventsInWindow {
			maxEventsInWindow = eventsInWindow
		}
	}

	// Alert if too many events in short time window
	if maxEventsInWindow > 100 {
		alert := BehaviorAlert{
			Timestamp:   time.Now(),
			EntityID:    entityID,
			AlertType:   "high_frequency_activity",
			Severity:    "high",
			Description: fmt.Sprintf("High frequency activity detected for %s: %d events in %v", entityID, maxEventsInWindow, windowSize),
			Confidence:  math.Min(float64(maxEventsInWindow)/100.0, 1.0),
		}
		ba.storeBehaviorAlert(alert)
	}
}

// analyzeCorrelationPatterns analyzes correlation patterns
func (ba *BehavioralAnalytics) analyzeCorrelationPatterns(entityID string, events []BehaviorEvent) {
	// Analyze correlation between different event types
	eventTypes := make(map[string]int)
	for _, event := range events {
		eventTypes[event.EventType]++
	}

	// Check for suspicious combinations
	_, hasNetwork := eventTypes["network_activity"]
	_, hasFile := eventTypes["file_activity"]
	_, hasProcess := eventTypes["process_activity"]

	if hasNetwork && hasFile && hasProcess {
		// High correlation between all three types might indicate suspicious activity
		alert := BehaviorAlert{
			Timestamp:   time.Now(),
			EntityID:    entityID,
			AlertType:   "suspicious_correlation",
			Severity:    "medium",
			Description: fmt.Sprintf("Suspicious correlation between network, file, and process activity for %s", entityID),
			Confidence:  0.7,
		}
		ba.storeBehaviorAlert(alert)
	}
}

// updateProfiles updates all profiles
func (ba *BehavioralAnalytics) updateProfiles() {
	ba.mu.Lock()
	defer ba.mu.Unlock()

	// Save profiles to database periodically
	for _, profile := range ba.profiles {
		if time.Since(profile.LastUpdated) > 5*time.Minute {
			ba.saveProfile(profile)
		}
	}
}

// storeBehaviorAlert stores a behavioral alert
func (ba *BehavioralAnalytics) storeBehaviorAlert(alert BehaviorAlert) {
	// Convert to LogEntry for storage
	logEntry := LogEntry{
		DeviceID: alert.DeviceID,
		Timestamp: alert.Timestamp,
		LogType: "behavioral_alert",
		Processes: []ProcessInfo{
			{
				Name:      "BehavioralAnalytics",
				Timestamp: alert.Timestamp,
				CmdLine: fmt.Sprintf("Behavioral Alert: %s - %s", alert.AlertType, alert.Description),
			},
		},
	}

	if err := ba.db.InsertLog(logEntry); err != nil {
		// Log error but don't stop analysis
	}
}

// loadProfiles loads profiles from database
func (ba *BehavioralAnalytics) loadProfiles() error {
	// This would load from database - for now, return empty
	// In a real implementation, you'd query the database for stored profiles
	return nil
}

// saveProfile saves a profile to database
func (ba *BehavioralAnalytics) saveProfile(profile *BehaviorProfile) error {
	// This would save to database - for now, just log
	// In a real implementation, you'd store profiles in the database
	return nil
}

// GetProfile returns a behavior profile
func (ba *BehavioralAnalytics) GetProfile(entityID string) (*BehaviorProfile, bool) {
	ba.mu.RLock()
	defer ba.mu.RUnlock()
	
	profile, exists := ba.profiles[entityID]
	return profile, exists
}

// GetRecentEvents returns recent behavior events
func (ba *BehavioralAnalytics) GetRecentEvents(limit int) []BehaviorEvent {
	ba.mu.RLock()
	defer ba.mu.RUnlock()
	
	if limit <= 0 || limit > len(ba.events) {
		limit = len(ba.events)
	}
	
	start := len(ba.events) - limit
	return ba.events[start:]
}

// GetAllProfiles returns all behavior profiles
func (ba *BehavioralAnalytics) GetAllProfiles() map[string]*BehaviorProfile {
	ba.mu.RLock()
	defer ba.mu.RUnlock()
	
	// Return a copy to prevent external modification
	profiles := make(map[string]*BehaviorProfile)
	for k, v := range ba.profiles {
		profiles[k] = v
	}
	return profiles
}
