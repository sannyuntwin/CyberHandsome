package main

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// EnhancedUEBA provides advanced User and Entity Behavior Analytics
type EnhancedUEBA struct {
	db                *Database
	userProfiles      map[string]*UserBehaviorProfile
	entityProfiles    map[string]*EntityBehaviorProfile
	peerGroups       map[string]*PeerGroup
	riskModels       map[string]*RiskModel
	anomalyDetector  *AnomalyDetector
	patternEngine    *PatternEngine
	isRunning        bool
	config           UEBAConfig
	mu               sync.RWMutex
}

// UserBehaviorProfile represents comprehensive user behavior profile
type UserBehaviorProfile struct {
	UserID           string                    `json:"user_id"`
	Username         string                    `json:"username"`
	Department       string                    `json:"department"`
	Role             string                    `json:"role"`
	RiskScore        float64                   `json:"risk_score"`
	RiskTrend       []RiskTrendPoint          `json:"risk_trend"`
	Baseline         UserBaseline               `json:"baseline"`
	ActivityPatterns  map[string]*ActivityPattern `json:"activity_patterns"`
	Anomalies       []BehaviorAnomaly         `json:"anomalies"`
	PeerGroupID      string                    `json:"peer_group_id"`
	LastLogin        time.Time                 `json:"last_login"`
	LoginFrequency   LoginFrequency            `json:"login_frequency"`
	AccessPatterns   map[string]*AccessPattern `json:"access_patterns"`
	DeviceUsage      map[string]*DeviceUsage   `json:"device_usage"`
	NetworkBehavior  *NetworkBehavior         `json:"network_behavior"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
}

// EntityBehaviorProfile represents behavior profile for non-user entities
type EntityBehaviorProfile struct {
	EntityID         string                    `json:"entity_id"`
	EntityType       string                    `json:"entity_type"` // "process", "device", "service", "application"
	Name             string                    `json:"name"`
	RiskScore        float64                   `json:"risk_score"`
	Baseline         EntityBaseline             `json:"baseline"`
	ActivityPatterns  map[string]*ActivityPattern `json:"activity_patterns"`
	Anomalies       []BehaviorAnomaly         `json:"anomalies"`
	ParentEntity     string                    `json:"parent_entity,omitempty"`
	Dependencies     []string                  `json:"dependencies"`
	LastActivity     time.Time                 `json:"last_activity"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
}

// UserBaseline represents normal user behavior baseline
type UserBaseline struct {
	LoginHours          []float64              `json:"login_hours"`
	LoginDays           []string               `json:"login_days"`
	TypicalSession      time.Duration           `json:"typical_session"`
	AccessFrequency     map[string]int         `json:"access_frequency"`
	CommandFrequency    map[string]int         `json:"command_frequency"`
	NetworkDestinations map[string]int         `json:"network_destinations"`
	DataVolume         DataVolumeBaseline      `json:"data_volume"`
	DevicePatterns     map[string]int         `json:"device_patterns"`
	LocationPatterns   map[string]int         `json:"location_patterns"`
}

// EntityBaseline represents normal entity behavior baseline
type EntityBaseline struct {
	ExecutionFrequency map[string]int         `json:"execution_frequency"`
	ResourceUsage     ResourceUsageBaseline    `json:"resource_usage"`
	NetworkActivity   NetworkBaseline         `json:"network_activity"`
	FileOperations    FileOperationBaseline    `json:"file_operations"`
	TypicalRuntime    time.Duration           `json:"typical_runtime"`
	ParentProcesses   map[string]int         `json:"parent_processes"`
	ChildProcesses    map[string]int         `json:"child_processes"`
}

// ActivityPattern represents recurring behavior patterns
type ActivityPattern struct {
	PatternID      string    `json:"pattern_id"`
	Type           string    `json:"type"` // "temporal", "behavioral", "resource"
	Description    string    `json:"description"`
	Frequency      int       `json:"frequency"`
	Confidence     float64   `json:"confidence"`
	LastSeen       time.Time `json:"last_seen"`
	RiskLevel      string    `json:"risk_level"`
	Metadata       map[string]interface{} `json:"metadata"`
}

// PeerGroup represents groups of similar users for behavioral comparison
type PeerGroup struct {
	GroupID       string   `json:"group_id"`
	Name          string   `json:"name"`
	Criteria      string   `json:"criteria"` // "department", "role", "location"
	UserIDs       []string `json:"user_ids"`
	Baseline      PeerBaseline `json:"baseline"`
	CreatedAt     time.Time `json:"created_at"`
	LastUpdated   time.Time `json:"last_updated"`
}

// PeerBaseline represents aggregated baseline for peer group
type PeerBaseline struct {
	AvgLoginTime     time.Duration   `json:"avg_login_time"`
	AvgSessionLength  time.Duration   `json:"avg_session_length"`
	AvgDataAccess    float64        `json:"avg_data_access"`
	CommonCommands   []string       `json:"common_commands"`
	RiskDistribution map[string]int `json:"risk_distribution"`
}

// RiskModel represents machine learning risk models
type RiskModel struct {
	ModelID       string                 `json:"model_id"`
	Name          string                 `json:"name"`
	Type          string                 `json:"type"` // "isolation_forest", "lstm", "neural_network"
	Version       string                 `json:"version"`
	Features      []string               `json:"features"`
	Threshold     float64                `json:"threshold"`
	Accuracy      float64                `json:"accuracy"`
	LastTrained   time.Time              `json:"last_trained"`
	IsActive      bool                   `json:"is_active"`
	ModelData     map[string]interface{} `json:"model_data"`
}

// BehaviorAnomaly represents detected behavioral anomalies
type BehaviorAnomaly struct {
	AnomalyID     string                 `json:"anomaly_id"`
	UserID         string                 `json:"user_id,omitempty"`
	EntityID       string                 `json:"entity_id,omitempty"`
	AnomalyType   string                 `json:"anomaly_type"`
	Severity       string                 `json:"severity"`
	Confidence     float64                `json:"confidence"`
	Description    string                 `json:"description"`
	Timestamp      time.Time              `json:"timestamp"`
	Duration       time.Duration          `json:"duration"`
	RiskScore      float64                `json:"risk_score"`
	BaselineDeviation float64             `json:"baseline_deviation"`
	Indicators     []string               `json:"indicators"`
	Context        map[string]interface{} `json:"context"`
	MITRETechnique string                 `json:"mitre_technique,omitempty"`
	Status         string                 `json:"status"` // "active", "investigating", "resolved", "false_positive"
	AssignedTo     string                 `json:"assigned_to,omitempty"`
	Resolution     string                 `json:"resolution,omitempty"`
	ResolvedAt     *time.Time            `json:"resolved_at,omitempty"`
}

// RiskTrendPoint represents risk score over time
type RiskTrendPoint struct {
	Timestamp time.Time `json:"timestamp"`
	RiskScore float64   `json:"risk_score"`
	Events    int       `json:"events"`
}

// LoginFrequency tracks login patterns
type LoginFrequency struct {
	DailyAverage   float64   `json:"daily_average"`
	WeeklyAverage  float64   `json:"weekly_average"`
	MonthlyAverage float64   `json:"monthly_average"`
	LastLogin      time.Time `json:"last_login"`
	UnusualLogins  []time.Time `json:"unusual_logins"`
}

// AccessPattern represents resource access patterns
type AccessPattern struct {
	ResourceType   string    `json:"resource_type"`
	ResourceID     string    `json:"resource_id"`
	AccessFrequency int       `json:"access_frequency"`
	TypicalAccess  []string  `json:"typical_access"`
	LastAccess     time.Time `json:"last_access"`
	RiskLevel      string    `json:"risk_level"`
}

// DeviceUsage tracks device usage patterns
type DeviceUsage struct {
	DeviceID       string    `json:"device_id"`
	DeviceType     string    `json:"device_type"`
	UsageFrequency int       `json:"usage_frequency"`
	TypicalHours   []float64 `json:"typical_hours"`
	LastUsed       time.Time `json:"last_used"`
	RiskScore      float64   `json:"risk_score"`
}

// NetworkBehavior represents network behavior patterns
type NetworkBehavior struct {
	ConnectionsPerHour    float64            `json:"connections_per_hour"`
	DataVolumePerHour    float64            `json:"data_volume_per_hour"`
	UniqueDestinations   int                `json:"unique_destinations"`
	ProtocolDistribution map[string]int      `json:"protocol_distribution"`
	RiskyConnections    []NetworkConnection `json:"risky_connections"`
	LastActivity        time.Time          `json:"last_activity"`
}

// DataVolumeBaseline represents normal data access patterns
type DataVolumeBaseline struct {
	ReadBytesPerHour  float64 `json:"read_bytes_per_hour"`
	WriteBytesPerHour float64 `json:"write_bytes_per_hour"`
	TotalBytesPerDay  float64 `json:"total_bytes_per_day"`
	PeakHours        []int    `json:"peak_hours"`
}

// ResourceUsageBaseline represents resource usage patterns
type ResourceUsageBaseline struct {
	CPUUsage    float64 `json:"cpu_usage"`
	MemoryUsage  float64 `json:"memory_usage"`
	DiskUsage   float64 `json:"disk_usage"`
	NetworkIO   float64 `json:"network_io"`
}

// NetworkBaseline represents network activity baseline
type NetworkBaseline struct {
	ConnectionsPerHour   float64         `json:"connections_per_hour"`
	BytesTransferred     float64         `json:"bytes_transferred"`
	UniqueDestinations   int             `json:"unique_destinations"`
	ProtocolDistribution map[string]int   `json:"protocol_distribution"`
}

// FileOperationBaseline represents file operation patterns
type FileOperationBaseline struct {
	ReadsPerHour   int             `json:"reads_per_hour"`
	WritesPerHour  int             `json:"writes_per_hour"`
	DeletesPerHour int             `json:"deletes_per_hour"`
	FileTypes       map[string]int   `json:"file_types"`
	Directories     []string        `json:"directories"`
}

// NetworkConnection represents a network connection
type NetworkConnection struct {
	DestinationIP   string    `json:"destination_ip"`
	DestinationPort int       `json:"destination_port"`
	Protocol        string    `json:"protocol"`
	BytesTransferred int64    `json:"bytes_transferred"`
	Duration        time.Duration `json:"duration"`
	RiskScore      float64   `json:"risk_score"`
	Timestamp       time.Time `json:"timestamp"`
}

// UEBAConfig holds UEBA configuration
type UEBAConfig struct {
	BaselinePeriodDays    int           `json:"baseline_period_days"`
	AnomalyThreshold     float64       `json:"anomaly_threshold"`
	RiskUpdateInterval   time.Duration `json:"risk_update_interval"`
	PeerGroupSize       int           `json:"peer_group_size"`
	EnableMLModels      bool          `json:"enable_ml_models"`
	ModelRetrainInterval time.Duration `json:"model_retrain_interval"`
	MaxAnomaliesPerUser int          `json:"max_anomalies_per_user"`
}

// AnomalyDetector handles anomaly detection algorithms
type AnomalyDetector struct {
	algorithms map[string]AnomalyAlgorithm
	config     AnomalyDetectorConfig
}

// AnomalyAlgorithm interface for anomaly detection algorithms
type AnomalyAlgorithm interface {
	Detect(baseline, current interface{}) (float64, error)
	GetName() string
	GetThreshold() float64
}

// AnomalyDetectorConfig holds detector configuration
type AnomalyDetectorConfig struct {
	EnableStatistical    bool `json:"enable_statistical"`
	EnableMLBased       bool `json:"enable_ml_based"`
	EnablePatternBased   bool `json:"enable_pattern_based"`
	Threshold           float64 `json:"threshold"`
}

// PatternEngine handles pattern recognition
type PatternEngine struct {
	patterns map[string]*BehaviorPattern
	config    PatternEngineConfig
}

// PatternEngineConfig holds pattern engine configuration
type PatternEngineConfig struct {
	MinPatternFrequency int     `json:"min_pattern_frequency"`
	MinConfidence      float64 `json:"min_confidence"`
	EnableTemporal     bool     `json:"enable_temporal"`
	EnableBehavioral  bool     `json:"enable_behavioral"`
}

// NewEnhancedUEBA creates a new enhanced UEBA system
func NewEnhancedUEBA(db *Database) *EnhancedUEBA {
	ueba := &EnhancedUEBA{
		db:              db,
		userProfiles:    make(map[string]*UserBehaviorProfile),
		entityProfiles:  make(map[string]*EntityBehaviorProfile),
		peerGroups:     make(map[string]*PeerGroup),
		riskModels:     make(map[string]*RiskModel),
		anomalyDetector: NewAnomalyDetector(),
		patternEngine:   NewPatternEngine(),
		isRunning:      false,
		config: UEBAConfig{
			BaselinePeriodDays:    30,
			AnomalyThreshold:     0.7,
			RiskUpdateInterval:   5 * time.Minute,
			PeerGroupSize:       10,
			EnableMLModels:      true,
			ModelRetrainInterval: 7 * 24 * time.Hour,
			MaxAnomaliesPerUser: 50,
		},
	}
	
	ueba.loadDefaultRiskModels()
	ueba.initializePeerGroups()
	
	return ueba
}

// Start starts the enhanced UEBA system
func (ueba *EnhancedUEBA) Start() error {
	if ueba.isRunning {
		return fmt.Errorf("enhanced UEBA is already running")
	}
	
	ueba.isRunning = true
	
	// Load existing profiles
	if err := ueba.loadProfiles(); err != nil {
		return fmt.Errorf("failed to load profiles: %v", err)
	}
	
	// Start background processes
	go ueba.riskUpdateLoop()
	go ueba.patternRecognitionLoop()
	go ueba.modelTrainingLoop()
	
	return nil
}

// Stop stops the enhanced UEBA system
func (ueba *EnhancedUEBA) Stop() {
	ueba.isRunning = false
}

// loadDefaultRiskModels loads default machine learning risk models
func (ueba *EnhancedUEBA) loadDefaultRiskModels() {
	models := []RiskModel{
		{
			ModelID:   "user-behavior-isolation-forest",
			Name:      "User Behavior Isolation Forest",
			Type:      "isolation_forest",
			Version:   "1.0",
			Features:  []string{"login_frequency", "session_duration", "data_access_volume", "command_diversity", "network_connections"},
			Threshold: 0.7,
			Accuracy:  0.85,
			LastTrained: time.Now().AddDate(0, 0, -7),
			IsActive:  true,
		},
		{
			ModelID:   "insider-threat-lstm",
			Name:      "Insider Threat LSTM",
			Type:      "lstm",
			Version:   "1.0",
			Features:  []string{"temporal_sequence", "behavioral_drift", "anomaly_frequency", "risk_escalation"},
			Threshold: 0.8,
			Accuracy:  0.82,
			LastTrained: time.Now().AddDate(0, 0, -3),
			IsActive:  true,
		},
		{
			ModelID:   "entity-behavior-neural-network",
			Name:      "Entity Behavior Neural Network",
			Type:      "neural_network",
			Version:   "1.0",
			Features:  []string{"resource_usage", "execution_pattern", "network_behavior", "file_operations"},
			Threshold: 0.75,
			Accuracy:  0.88,
			LastTrained: time.Now().AddDate(0, 0, -5),
			IsActive:  true,
		},
	}
	
	for _, model := range models {
		ueba.riskModels[model.ModelID] = &model
	}
}

// initializePeerGroups creates initial peer groups
func (ueba *EnhancedUEBA) initializePeerGroups() {
	peerGroups := []PeerGroup{
		{
			GroupID:   "engineering-peer-group",
			Name:      "Engineering Department",
			Criteria:  "department",
			UserIDs:   []string{"user1", "user2", "user3", "user4", "user5"},
			CreatedAt: time.Now(),
			LastUpdated: time.Now(),
		},
		{
			GroupID:   "admin-peer-group",
			Name:      "Administrators",
			Criteria:  "role",
			UserIDs:   []string{"admin1", "admin2"},
			CreatedAt: time.Now(),
			LastUpdated: time.Now(),
		},
		{
			GroupID:   "remote-peer-group",
			Name:      "Remote Workers",
			Criteria:  "location",
			UserIDs:   []string{"remote1", "remote2", "remote3"},
			CreatedAt: time.Now(),
			LastUpdated: time.Now(),
		},
	}
	
	for _, group := range peerGroups {
		ueba.peerGroups[group.GroupID] = &group
	}
}

// riskUpdateLoop updates risk scores periodically
func (ueba *EnhancedUEBA) riskUpdateLoop() {
	ticker := time.NewTicker(ueba.config.RiskUpdateInterval)
	defer ticker.Stop()
	
	for ueba.isRunning {
		select {
		case <-ticker.C:
			ueba.updateRiskScores()
			ueba.detectAnomalies()
		}
	}
}

// patternRecognitionLoop runs pattern recognition
func (ueba *EnhancedUEBA) patternRecognitionLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	
	for ueba.isRunning {
		select {
		case <-ticker.C:
			ueba.updateBehaviorPatterns()
		}
	}
}

// modelTrainingLoop retrains machine learning models
func (ueba *EnhancedUEBA) modelTrainingLoop() {
	ticker := time.NewTicker(ueba.config.ModelRetrainInterval)
	defer ticker.Stop()
	
	for ueba.isRunning {
		select {
		case <-ticker.C:
			ueba.retrainModels()
		}
	}
}

// ProcessUserEvent processes user events for UEBA analysis
func (ueba *EnhancedUEBA) ProcessUserEvent(userID, eventType string, eventData map[string]interface{}) {
	ueba.mu.Lock()
	defer ueba.mu.Unlock()
	
	// Get or create user profile
	profile, exists := ueba.userProfiles[userID]
	if !exists {
		profile = ueba.createUserProfile(userID, eventData)
		ueba.userProfiles[userID] = profile
	}
	
	// Update profile based on event
	ueba.updateUserProfile(profile, eventType, eventData)
	
	// Real-time anomaly detection
	go ueba.detectRealTimeAnomaly(profile, eventType, eventData)
}

// ProcessEntityEvent processes entity events for UEBA analysis
func (ueba *EnhancedUEBA) ProcessEntityEvent(entityID, entityType, eventType string, eventData map[string]interface{}) {
	ueba.mu.Lock()
	defer ueba.mu.Unlock()
	
	// Get or create entity profile
	profileKey := fmt.Sprintf("%s:%s", entityType, entityID)
	profile, exists := ueba.entityProfiles[profileKey]
	if !exists {
		profile = ueba.createEntityProfile(entityID, entityType, eventData)
		ueba.entityProfiles[profileKey] = profile
	}
	
	// Update profile based on event
	ueba.updateEntityProfile(profile, eventType, eventData)
	
	// Real-time anomaly detection
	go ueba.detectRealTimeAnomalyForEntity(profile, eventType, eventData)
}

// createUserProfile creates a new user behavior profile
func (ueba *EnhancedUEBA) createUserProfile(userID string, eventData map[string]interface{}) *UserBehaviorProfile {
	profile := &UserBehaviorProfile{
		UserID:          userID,
		Username:        getString(eventData, "username", ""),
		Department:      getString(eventData, "department", ""),
		Role:            getString(eventData, "role", ""),
		RiskScore:       0.0,
		RiskTrend:       make([]RiskTrendPoint, 0),
		ActivityPatterns: make(map[string]*ActivityPattern),
		Anomalies:       make([]BehaviorAnomaly, 0),
		AccessPatterns:   make(map[string]*AccessPattern),
		DeviceUsage:      make(map[string]*DeviceUsage),
		NetworkBehavior:  &NetworkBehavior{
			ProtocolDistribution: make(map[string]int),
			RiskyConnections:  make([]NetworkConnection, 0),
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	
	// Initialize baseline
	profile.Baseline = UserBaseline{
		LoginHours:          make([]float64, 24),
		LoginDays:           make([]string, 7),
		AccessFrequency:     make(map[string]int),
		CommandFrequency:    make(map[string]int),
		NetworkDestinations: make(map[string]int),
		DevicePatterns:     make(map[string]int),
		LocationPatterns:   make(map[string]int),
	}
	
	return profile
}

// createEntityProfile creates a new entity behavior profile
func (ueba *EnhancedUEBA) createEntityProfile(entityID, entityType string, eventData map[string]interface{}) *EntityBehaviorProfile {
	profile := &EntityBehaviorProfile{
		EntityID:         entityID,
		EntityType:       entityType,
		Name:             getString(eventData, "name", ""),
		RiskScore:        0.0,
		ActivityPatterns:  make(map[string]*ActivityPattern),
		Anomalies:       make([]BehaviorAnomaly, 0),
		Dependencies:     make([]string, 0),
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}
	
	// Initialize baseline
	profile.Baseline = EntityBaseline{
		ExecutionFrequency: make(map[string]int),
		ResourceUsage:     ResourceUsageBaseline{},
		NetworkActivity:   NetworkBaseline{
			ProtocolDistribution: make(map[string]int),
		},
		FileOperations:    FileOperationBaseline{
			FileTypes:   make(map[string]int),
			Directories: make([]string, 0),
		},
		ParentProcesses: make(map[string]int),
		ChildProcesses:  make(map[string]int),
	}
	
	return profile
}

// updateUserProfile updates user profile with new event data
func (ueba *EnhancedUEBA) updateUserProfile(profile *UserBehaviorProfile, eventType string, eventData map[string]interface{}) {
	profile.UpdatedAt = time.Now()
	
	switch eventType {
	case "login":
		ueba.updateLoginPattern(profile, eventData)
	case "file_access":
		ueba.updateFileAccessPattern(profile, eventData)
	case "network_activity":
		ueba.updateNetworkActivity(profile, eventData)
	case "process_execution":
		ueba.updateProcessPattern(profile, eventData)
	case "data_access":
		ueba.updateDataAccessPattern(profile, eventData)
	}
	
	// Update risk trend point
	profile.RiskTrend = append(profile.RiskTrend, RiskTrendPoint{
		Timestamp: time.Now(),
		RiskScore: profile.RiskScore,
		Events:    1,
	})
	
	// Keep only last 100 trend points
	if len(profile.RiskTrend) > 100 {
		profile.RiskTrend = profile.RiskTrend[len(profile.RiskTrend)-100:]
	}
}

// updateEntityProfile updates entity profile with new event data
func (ueba *EnhancedUEBA) updateEntityProfile(profile *EntityBehaviorProfile, eventType string, eventData map[string]interface{}) {
	profile.UpdatedAt = time.Now()
	profile.LastActivity = time.Now()
	
	switch eventType {
	case "execution":
		ueba.updateExecutionPattern(profile, eventData)
	case "resource_usage":
		ueba.updateResourceUsagePattern(profile, eventData)
	case "network_activity":
		ueba.updateEntityNetworkActivity(profile, eventData)
	case "file_operation":
		ueba.updateFileOperationPattern(profile, eventData)
	}
}

// updateRiskScores updates risk scores for all profiles
func (ueba *EnhancedUEBA) updateRiskScores() {
	// Update user risk scores
	for _, profile := range ueba.userProfiles {
		profile.RiskScore = ueba.calculateUserRiskScore(profile)
	}
	
	// Update entity risk scores
	for _, profile := range ueba.entityProfiles {
		profile.RiskScore = ueba.calculateEntityRiskScore(profile)
	}
}

// calculateUserRiskScore calculates comprehensive user risk score
func (ueba *EnhancedUEBA) calculateUserRiskScore(profile *UserBehaviorProfile) float64 {
	var riskFactors []float64
	
	// Anomaly frequency factor
	anomalyFactor := float64(len(profile.Anomalies)) / float64(ueba.config.MaxAnomaliesPerUser)
	riskFactors = append(riskFactors, anomalyFactor*30)
	
	// Unusual login patterns factor
	loginFactor := ueba.calculateLoginRisk(profile)
	riskFactors = append(riskFactors, loginFactor*25)
	
	// Network behavior factor
	networkFactor := ueba.calculateNetworkRisk(profile)
	riskFactors = append(riskFactors, networkFactor*20)
	
	// Access pattern factor
	accessFactor := ueba.calculateAccessRisk(profile)
	riskFactors = append(riskFactors, accessFactor*15)
	
	// Time-based factor
	timeFactor := ueba.calculateTimeBasedRisk(profile)
	riskFactors = append(riskFactors, timeFactor*10)
	
	// Calculate weighted average
	totalRisk := 0.0
	for _, factor := range riskFactors {
		totalRisk += factor
	}
	
	return math.Min(totalRisk, 100.0)
}

// calculateEntityRiskScore calculates comprehensive entity risk score
func (ueba *EnhancedUEBA) calculateEntityRiskScore(profile *EntityBehaviorProfile) float64 {
	var riskFactors []float64
	
	// Anomaly frequency factor
	anomalyFactor := float64(len(profile.Anomalies)) / 50.0 // Normalize to max 50 anomalies
	riskFactors = append(riskFactors, anomalyFactor*30)
	
	// Resource usage factor
	resourceFactor := ueba.calculateResourceRisk(profile)
	riskFactors = append(riskFactors, resourceFactor*25)
	
	// Execution pattern factor
	executionFactor := ueba.calculateExecutionRisk(profile)
	riskFactors = append(riskFactors, executionFactor*25)
	
	// Network activity factor
	networkFactor := ueba.calculateEntityNetworkRisk(profile)
	riskFactors = append(riskFactors, networkFactor*20)
	
	// Calculate weighted average
	totalRisk := 0.0
	for _, factor := range riskFactors {
		totalRisk += factor
	}
	
	return math.Min(totalRisk, 100.0)
}

// detectAnomalies runs anomaly detection on all profiles
func (ueba *EnhancedUEBA) detectAnomalies() {
	// Detect user anomalies
	for _, profile := range ueba.userProfiles {
		anomalies := ueba.anomalyDetector.DetectUserAnomalies(profile)
		for _, anomaly := range anomalies {
			ueba.reportAnomaly(anomaly)
		}
	}
	
	// Detect entity anomalies
	for _, profile := range ueba.entityProfiles {
		anomalies := ueba.anomalyDetector.DetectEntityAnomalies(profile)
		for _, anomaly := range anomalies {
			ueba.reportAnomaly(anomaly)
		}
	}
}

// detectRealTimeAnomaly detects anomalies in real-time
func (ueba *EnhancedUEBA) detectRealTimeAnomaly(profile *UserBehaviorProfile, eventType string, eventData map[string]interface{}) {
	anomaly := ueba.anomalyDetector.DetectRealTimeAnomaly(profile, eventType, eventData)
	if anomaly != nil {
		ueba.reportAnomaly(anomaly)
	}
}

// detectRealTimeAnomalyForEntity detects entity anomalies in real-time
func (ueba *EnhancedUEBA) detectRealTimeAnomalyForEntity(profile *EntityBehaviorProfile, eventType string, eventData map[string]interface{}) {
	anomaly := ueba.anomalyDetector.DetectRealTimeEntityAnomaly(profile, eventType, eventData)
	if anomaly != nil {
		ueba.reportAnomaly(anomaly)
	}
}

// reportAnomaly reports a detected anomaly
func (ueba *EnhancedUEBA) reportAnomaly(anomaly *BehaviorAnomaly) {
	// Add to profile
	if anomaly.UserID != "" {
		if profile, exists := ueba.userProfiles[anomaly.UserID]; exists {
			profile.Anomalies = append(profile.Anomalies, *anomaly)
			// Keep only last 100 anomalies
			if len(profile.Anomalies) > 100 {
				profile.Anomalies = profile.Anomalies[len(profile.Anomalies)-100:]
			}
		}
	} else if anomaly.EntityID != "" {
		for _, profile := range ueba.entityProfiles {
			if profile.EntityID == anomaly.EntityID {
				profile.Anomalies = append(profile.Anomalies, *anomaly)
				if len(profile.Anomalies) > 100 {
					profile.Anomalies = profile.Anomalies[len(profile.Anomalies)-100:]
				}
				break
			}
		}
	}
	
	fmt.Printf("UEBA Anomaly Detected: %s - %s (Risk: %.2f)\n", anomaly.AnomalyType, anomaly.Description, anomaly.RiskScore)
}

// updateBehaviorPatterns updates behavior patterns
func (ueba *EnhancedUEBA) updateBehaviorPatterns() {
	// Update user patterns
	for _, profile := range ueba.userProfiles {
		patterns := ueba.patternEngine.ExtractUserPatterns(profile)
		for _, pattern := range patterns {
			profile.ActivityPatterns[pattern.PatternID] = pattern
		}
	}
	
	// Update entity patterns
	for _, profile := range ueba.entityProfiles {
		patterns := ueba.patternEngine.ExtractEntityPatterns(profile)
		for _, pattern := range patterns {
			profile.ActivityPatterns[pattern.PatternID] = pattern
		}
	}
}

// retrainModels retrains machine learning models
func (ueba *EnhancedUEBA) retrainModels() {
	for modelID, model := range ueba.riskModels {
		if model.IsActive {
			fmt.Printf("Retraining UEBA model: %s\n", model.Name)
			// Simulate model retraining
			model.LastTrained = time.Now()
			model.Accuracy = math.Min(model.Accuracy+0.01, 0.95) // Improve accuracy slightly
			ueba.riskModels[modelID] = model
		}
	}
}

// Helper functions for risk calculation
func (ueba *EnhancedUEBA) calculateLoginRisk(profile *UserBehaviorProfile) float64 {
	// Check for unusual login times
	if len(profile.RiskTrend) < 2 {
		return 0.0
	}
	
	currentHour := time.Now().Hour()
	hourlyFrequency := profile.Baseline.LoginHours[currentHour]
	avgFrequency := 0.0
	
	for _, freq := range profile.Baseline.LoginHours {
		avgFrequency += freq
	}
	avgFrequency /= 24.0
	
	if avgFrequency == 0 {
		return 0.0
	}
	
	deviation := math.Abs(hourlyFrequency-avgFrequency) / avgFrequency
	return math.Min(deviation*2, 1.0) // Normalize to 0-1
}

func (ueba *EnhancedUEBA) calculateNetworkRisk(profile *UserBehaviorProfile) float64 {
	if profile.NetworkBehavior == nil {
		return 0.0
	}
	
	// Risk from unusual destinations
	riskScore := 0.0
	
	// Check for high-risk connections
	for _, conn := range profile.NetworkBehavior.RiskyConnections {
		riskScore += conn.RiskScore * 0.1
	}
	
	// Check for unusual data volume
	if profile.NetworkBehavior.DataVolumePerHour > 1000000 { // 1MB per hour threshold
		riskScore += 0.3
	}
	
	return math.Min(riskScore, 1.0)
}

func (ueba *EnhancedUEBA) calculateAccessRisk(profile *UserBehaviorProfile) float64 {
	riskScore := 0.0
	
	for _, pattern := range profile.AccessPatterns {
		if pattern.RiskLevel == "high" {
			riskScore += 0.3
		} else if pattern.RiskLevel == "medium" {
			riskScore += 0.1
		}
	}
	
	return math.Min(riskScore, 1.0)
}

func (ueba *EnhancedUEBA) calculateTimeBasedRisk(profile *UserBehaviorProfile) float64 {
	currentHour := time.Now().Hour()
	currentDay := time.Now().Weekday().String()
	
	// Check if current time is unusual
	hourRisk := 0.0
	if len(profile.Baseline.LoginHours) > int(currentHour) {
		avgHourlyAccess := 0.0
		for _, freq := range profile.Baseline.LoginHours {
			avgHourlyAccess += freq
		}
		avgHourlyAccess /= 24.0
		
		if avgHourlyAccess > 0 {
			hourRisk = math.Abs(profile.Baseline.LoginHours[currentHour]-avgHourlyAccess) / avgHourlyAccess
		}
	}
	
	return math.Min(hourRisk, 1.0)
}

func (ueba *EnhancedUEBA) calculateResourceRisk(profile *EntityBehaviorProfile) float64 {
	usage := profile.Baseline.ResourceUsage
	
	// High CPU usage
	if usage.CPUUsage > 80 {
		return 0.8
	} else if usage.CPUUsage > 60 {
		return 0.4
	}
	
	// High memory usage
	if usage.MemoryUsage > 90 {
		return 0.9
	} else if usage.MemoryUsage > 70 {
		return 0.5
	}
	
	return 0.0
}

func (ueba *EnhancedUEBA) calculateExecutionRisk(profile *EntityBehaviorProfile) float64 {
	// Check for unusual execution patterns
	riskScore := 0.0
	
	for process, frequency := range profile.Baseline.ExecutionFrequency {
		// High frequency execution of unusual processes
		if frequency > 100 && process != "explorer.exe" && process != "chrome.exe" {
			riskScore += 0.3
		}
	}
	
	return math.Min(riskScore, 1.0)
}

func (ueba *EnhancedUEBA) calculateEntityNetworkRisk(profile *EntityBehaviorProfile) float64 {
	activity := profile.Baseline.NetworkActivity
	
	// High number of connections
	if activity.ConnectionsPerHour > 1000 {
		return 0.7
	} else if activity.ConnectionsPerHour > 500 {
		return 0.3
	}
	
	return 0.0
}

// Placeholder implementations for pattern updates
func (ueba *EnhancedUEBA) updateLoginPattern(profile *UserBehaviorProfile, eventData map[string]interface{}) {
	// Update login frequency and patterns
	hour := time.Now().Hour()
	if len(profile.Baseline.LoginHours) > hour {
		profile.Baseline.LoginHours[hour]++
	}
	
	profile.LastLogin = time.Now()
}

func (ueba *EnhancedUEBA) updateFileAccessPattern(profile *UserBehaviorProfile, eventData map[string]interface{}) {
	// Update file access patterns
	resourceID := getString(eventData, "resource_id", "")
	if resourceID != "" {
		if pattern, exists := profile.AccessPatterns[resourceID]; exists {
			pattern.AccessFrequency++
			pattern.LastAccess = time.Now()
		} else {
			profile.AccessPatterns[resourceID] = &AccessPattern{
				ResourceType:    "file",
				ResourceID:      resourceID,
				AccessFrequency: 1,
				LastAccess:      time.Now(),
				RiskLevel:       "low",
			}
		}
	}
}

func (ueba *EnhancedUEBA) updateNetworkActivity(profile *UserBehaviorProfile, eventData map[string]interface{}) {
	// Update network behavior
	if profile.NetworkBehavior == nil {
		return
	}
	
	profile.NetworkBehavior.LastActivity = time.Now()
	
	// Update connection counts
	profile.NetworkBehavior.ConnectionsPerHour++
	
	// Update data volume
	bytes := getInt64(eventData, "bytes_transferred", 0)
	profile.NetworkBehavior.DataVolumePerHour += float64(bytes) / 3600.0 // Convert to per hour
}

func (ueba *EnhancedUEBA) updateProcessPattern(profile *UserBehaviorProfile, eventData map[string]interface{}) {
	// Update process execution patterns
	processName := getString(eventData, "process_name", "")
	if processName != "" {
		profile.Baseline.CommandFrequency[processName]++
	}
}

func (ueba *EnhancedUEBA) updateDataAccessPattern(profile *UserBehaviorProfile, eventData map[string]interface{}) {
	// Update data access patterns
	bytes := getInt64(eventData, "bytes_accessed", 0)
	profile.Baseline.DataVolume.ReadBytesPerHour += float64(bytes) / 3600.0
}

func (ueba *EnhancedUEBA) updateExecutionPattern(profile *EntityBehaviorProfile, eventData map[string]interface{}) {
	// Update entity execution patterns
	processName := getString(eventData, "process_name", "")
	if processName != "" {
		profile.Baseline.ExecutionFrequency[processName]++
	}
}

func (ueba *EnhancedUEBA) updateResourceUsagePattern(profile *EntityBehaviorProfile, eventData map[string]interface{}) {
	// Update resource usage patterns
	cpu := getFloat64(eventData, "cpu_usage", 0)
	memory := getFloat64(eventData, "memory_usage", 0)
	disk := getFloat64(eventData, "disk_usage", 0)
	
	profile.Baseline.ResourceUsage.CPUUsage = (profile.Baseline.ResourceUsage.CPUUsage + cpu) / 2
	profile.Baseline.ResourceUsage.MemoryUsage = (profile.Baseline.ResourceUsage.MemoryUsage + memory) / 2
	profile.Baseline.ResourceUsage.DiskUsage = (profile.Baseline.ResourceUsage.DiskUsage + disk) / 2
}

func (ueba *EnhancedUEBA) updateEntityNetworkActivity(profile *EntityBehaviorProfile, eventData map[string]interface{}) {
	// Update entity network activity
	profile.Baseline.NetworkActivity.ConnectionsPerHour++
	
	bytes := getInt64(eventData, "bytes_transferred", 0)
	profile.Baseline.NetworkActivity.BytesTransferred += bytes
}

func (ueba *EnhancedUEBA) updateFileOperationPattern(profile *EntityBehaviorProfile, eventData map[string]interface{}) {
	// Update file operation patterns
	operation := getString(eventData, "operation", "")
	switch operation {
	case "read":
		profile.Baseline.FileOperations.ReadsPerHour++
	case "write":
		profile.Baseline.FileOperations.WritesPerHour++
	case "delete":
		profile.Baseline.FileOperations.DeletesPerHour++
	}
	
	fileType := getString(eventData, "file_type", "")
	if fileType != "" {
		profile.Baseline.FileOperations.FileTypes[fileType]++
	}
}

// loadProfiles loads existing profiles from database
func (ueba *EnhancedUEBA) loadProfiles() error {
	// Placeholder implementation
	return nil
}

// Get methods for accessing UEBA data
func (ueba *EnhancedUEBA) GetUserProfiles() map[string]*UserBehaviorProfile {
	ueba.mu.RLock()
	defer ueba.mu.RUnlock()
	
	profiles := make(map[string]*UserBehaviorProfile)
	for k, v := range ueba.userProfiles {
		profiles[k] = v
	}
	return profiles
}

func (ueba *EnhancedUEBA) GetEntityProfiles() map[string]*EntityBehaviorProfile {
	ueba.mu.RLock()
	defer ueba.mu.RUnlock()
	
	profiles := make(map[string]*EntityBehaviorProfile)
	for k, v := range ueba.entityProfiles {
		profiles[k] = v
	}
	return profiles
}

func (ueba *EnhancedUEBA) GetAnomalies() []BehaviorAnomaly {
	ueba.mu.RLock()
	defer ueba.mu.RUnlock()
	
	var allAnomalies []BehaviorAnomaly
	
	// Collect from user profiles
	for _, profile := range ueba.userProfiles {
		allAnomalies = append(allAnomalies, profile.Anomalies...)
	}
	
	// Collect from entity profiles
	for _, profile := range ueba.entityProfiles {
		allAnomalies = append(allAnomalies, profile.Anomalies...)
	}
	
	// Sort by timestamp (most recent first)
	sort.Slice(allAnomalies, func(i, j int) bool {
		return allAnomalies[i].Timestamp.After(allAnomalies[j].Timestamp)
	})
	
	return allAnomalies
}

func (ueba *EnhancedUEBA) GetStatistics() map[string]interface{} {
	ueba.mu.RLock()
	defer ueba.mu.RUnlock()
	
	stats := map[string]interface{}{
		"total_user_profiles":    len(ueba.userProfiles),
		"total_entity_profiles":  len(ueba.entityProfiles),
		"total_peer_groups":      len(ueba.peerGroups),
		"active_risk_models":    ueba.getActiveModelCount(),
		"total_anomalies":       ueba.getTotalAnomalyCount(),
		"high_risk_users":       ueba.getHighRiskUserCount(),
		"avg_user_risk_score":   ueba.getAverageUserRiskScore(),
		"is_running":           ueba.isRunning,
	}
	
	return stats
}

// Helper functions for statistics
func (ueba *EnhancedUEBA) getActiveModelCount() int {
	count := 0
	for _, model := range ueba.riskModels {
		if model.IsActive {
			count++
		}
	}
	return count
}

func (ueba *EnhancedUEBA) getTotalAnomalyCount() int {
	count := 0
	for _, profile := range ueba.userProfiles {
		count += len(profile.Anomalies)
	}
	for _, profile := range ueba.entityProfiles {
		count += len(profile.Anomalies)
	}
	return count
}

func (ueba *EnhancedUEBA) getHighRiskUserCount() int {
	count := 0
	for _, profile := range ueba.userProfiles {
		if profile.RiskScore > 70 {
			count++
		}
	}
	return count
}

func (ueba *EnhancedUEBA) getAverageUserRiskScore() float64 {
	if len(ueba.userProfiles) == 0 {
		return 0.0
	}
	
	total := 0.0
	for _, profile := range ueba.userProfiles {
		total += profile.RiskScore
	}
	return total / float64(len(ueba.userProfiles))
}

// Utility functions
func getString(m map[string]interface{}, key, defaultValue string) string {
	if val, ok := m[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return defaultValue
}

func getInt64(m map[string]interface{}, key string, defaultValue int64) int64 {
	if val, ok := m[key]; ok {
		if i, ok := val.(int64); ok {
			return i
		}
	}
	return defaultValue
}

func getFloat64(m map[string]interface{}, key string, defaultValue float64) float64 {
	if val, ok := m[key]; ok {
		if f, ok := val.(float64); ok {
			return f
		}
	}
	return defaultValue
}

// Placeholder implementations for detector and pattern engine
func NewAnomalyDetector() *AnomalyDetector {
	return &AnomalyDetector{
		algorithms: make(map[string]AnomalyAlgorithm),
		config: AnomalyDetectorConfig{
			EnableStatistical:  true,
			EnableMLBased:       true,
			EnablePatternBased:   true,
			Threshold:           0.7,
		},
	}
}

func NewPatternEngine() *PatternEngine {
	return &PatternEngine{
		patterns: make(map[string]*BehaviorPattern),
		config: PatternEngineConfig{
			MinPatternFrequency: 5,
			MinConfidence:      0.6,
			EnableTemporal:     true,
			EnableBehavioral:  true,
		},
	}
}

func (ad *AnomalyDetector) DetectUserAnomalies(profile *UserBehaviorProfile) []BehaviorAnomaly {
	// Placeholder implementation
	return []BehaviorAnomaly{}
}

func (ad *AnomalyDetector) DetectEntityAnomalies(profile *EntityBehaviorProfile) []BehaviorAnomaly {
	// Placeholder implementation
	return []BehaviorAnomaly{}
}

func (ad *AnomalyDetector) DetectRealTimeAnomaly(profile *UserBehaviorProfile, eventType string, eventData map[string]interface{}) *BehaviorAnomaly {
	// Placeholder implementation
	return nil
}

func (ad *AnomalyDetector) DetectRealTimeEntityAnomaly(profile *EntityBehaviorProfile, eventType string, eventData map[string]interface{}) *BehaviorAnomaly {
	// Placeholder implementation
	return nil
}

func (pe *PatternEngine) ExtractUserPatterns(profile *UserBehaviorProfile) []*ActivityPattern {
	// Placeholder implementation
	return []*ActivityPattern{}
}

func (pe *PatternEngine) ExtractEntityPatterns(profile *EntityBehaviorProfile) []*ActivityPattern {
	// Placeholder implementation
	return []*ActivityPattern{}
}
