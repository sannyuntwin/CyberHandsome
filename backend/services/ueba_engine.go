package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"
)

// UEBAEngine represents the User and Entity Behavior Analytics engine
type UEBAEngine struct {
	config        UEBAConfig
	profiles      map[string]*UserBehaviorProfile
	entityProfiles map[string]*EntityBehaviorProfile
	analyzer      *BehaviorAnalyzer
	mlEngine      *BehaviorMLEngine
	alertManager  *UEBAAlertManager
	isRunning     bool
	stopChan      chan bool
}

// UEBAConfig represents UEBA configuration
type UEBAConfig struct {
	Enabled              bool          `json:"enabled"`
	DataRetentionDays    int           `json:"data_retention_days"`
	BaselinePeriodDays   int           `json:"baseline_period_days"`
	AnalysisInterval     time.Duration `json:"analysis_interval"`
	AnomalyThreshold     float64       `json:"anomaly_threshold"`
	HighRiskThreshold    float64       `json:"high_risk_threshold"`
	MediumRiskThreshold  float64       `json:"medium_risk_threshold"`
	MLModelPath          string        `json:"ml_model_path"`
	FeatureExtraction    bool          `json:"feature_extraction"`
	RealTimeAnalysis     bool          `json:"real_time_analysis"`
	HistoricalAnalysis   bool          `json:"historical_analysis"`
	BehavioralCategories []string      `json:"behavioral_categories"`
	AlertingEnabled     bool          `json:"alerting_enabled"`
	AutoResponseEnabled bool          `json:"auto_response_enabled"`
}

// UserBehaviorProfile represents a user's behavior profile
type UserBehaviorProfile struct {
	UserID           string                    `json:"user_id"`
	Username         string                    `json:"username"`
	Email            string                    `json:"email"`
	Department       string                    `json:"department"`
	Role             string                    `json:"role"`
	RiskLevel        string                    `json:"risk_level"`
	RiskScore        float64                   `json:"risk_score"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
	LastActivity     time.Time                 `json:"last_activity"`
	Baseline         BehaviorBaseline          `json:"baseline"`
	CurrentBehavior  CurrentBehavior           `json:"current_behavior"`
	Anomalies        []BehaviorAnomaly         `json:"anomalies"`
	RiskFactors      []RiskFactor              `json:"risk_factors"`
	Peers           []string                  `json:"peers"`
	AccessPatterns   AccessPattern             `json:"access_patterns"`
	LoginPatterns    LoginPattern              `json:"login_patterns"`
	NetworkPatterns  NetworkPattern            `json:"network_patterns"`
	ApplicationUsage []ApplicationUsage        `json:"application_usage"`
	DataAccess       DataAccessPattern         `json:"data_access"`
	BehavioralMetrics map[string]float64      `json:"behavioral_metrics"`
	ComplianceStatus ComplianceStatus          `json:"compliance_status"`
}

// EntityBehaviorProfile represents an entity's behavior profile (devices, services, etc.)
type EntityBehaviorProfile struct {
	EntityID         string                    `json:"entity_id"`
	EntityType       string                    `json:"entity_type"` // "device", "service", "application", "ip_address"
	EntityName       string                    `json:"entity_name"`
	RiskLevel        string                    `json:"risk_level"`
	RiskScore        float64                   `json:"risk_score"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
	LastActivity     time.Time                 `json:"last_activity"`
	Baseline         BehaviorBaseline          `json:"baseline"`
	CurrentBehavior  CurrentBehavior           `json:"current_behavior"`
	Anomalies        []BehaviorAnomaly         `json:"anomalies"`
	CommunicationPatterns []CommunicationPattern `json:"communication_patterns"`
	ResourceUsage    ResourceUsagePattern      `json:"resource_usage"`
	PerformanceMetrics map[string]float64      `json:"performance_metrics"`
}

// BehaviorBaseline represents established behavioral baseline
type BehaviorBaseline struct {
	LoginFrequency      FrequencyMetric        `json:"login_frequency"`
	LoginTimeDistribution TimeDistribution     `json:"login_time_distribution"`
	LocationPatterns    []LocationPattern      `json:"location_patterns"`
	DevicePatterns     []DevicePattern        `json:"device_patterns"`
	ApplicationUsage   []AppUsagePattern     `json:"application_usage"`
	DataAccessPatterns []DataAccessPattern    `json:"data_access_patterns"`
	NetworkActivity    NetworkActivityPattern `json:"network_activity"`
	FileOperations     []FileOperationPattern `json:"file_operations"`
	CommandExecution   []CommandPattern       `json:"command_execution"`
	PrivilegeEscalation []PrivilegePattern   `json:"privilege_escalation"`
	PeerBehavior      PeerBehaviorPattern    `json:"peer_behavior"`
}

// CurrentBehavior represents current behavioral state
type CurrentBehavior struct {
	SessionInfo      SessionInfo              `json:"session_info"`
	RecentActivities []RecentActivity        `json:"recent_activities"`
	CurrentRiskScore float64                 `json:"current_risk_score"`
	RiskTrend       []RiskTrendPoint        `json:"risk_trend"`
	ActiveAnomalies int                     `json:"active_anomalies"`
	BehavioralDrift BehavioralDrift         `json:"behavioral_drift"`
	ContextualFactors map[string]interface{} `json:"contextual_factors"`
}

// BehaviorAnomaly represents a detected behavioral anomaly
type BehaviorAnomaly struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "login", "access", "network", "data", "application"
	Severity        string                 `json:"severity"`
	Description     string                 `json:"description"`
	DetectedAt      time.Time              `json:"detected_at"`
	UserID          string                 `json:"user_id"`
	EntityID        string                 `json:"entity_id,omitempty"`
	AnomalyScore    float64                `json:"anomaly_score"`
	Confidence      float64                `json:"confidence"`
	BaselineDeviation float64              `json:"baseline_deviation"`
	Context         map[string]interface{} `json:"context"`
	RelatedEvents   []string               `json:"related_events"`
	Status          string                 `json:"status"` // "active", "investigating", "resolved", "false_positive"`
	Remediation     RemediationInfo        `json:"remediation"`
	Impact          string                 `json:"impact"`
	MITRETechniques []string               `json:"mitre_techniques"`
}

// RiskFactor represents a risk factor
type RiskFactor struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"` // "behavioral", "contextual", "historical", "environmental"
	Category    string    `json:"category"`
	Description string    `json:"description"`
	Score       float64   `json:"score"`
	Weight      float64   `json:"weight"`
	Active      bool      `json:"active"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Context     map[string]interface{} `json:"context"`
}

// AccessPattern represents access behavior patterns
type AccessPattern struct {
	ResourceAccess   []ResourceAccess   `json:"resource_access"`
	TimePatterns     []TimePattern      `json:"time_patterns"`
	VolumePatterns   []VolumePattern    `json:"volume_patterns"`
	FailurePatterns  []FailurePattern   `json:"failure_patterns"`
	PrivilegeUsage   []PrivilegeUsage   `json:"privilege_usage"`
	GeographicAccess []GeoAccessPattern `json:"geographic_access"`
}

// LoginPattern represents login behavior patterns
type LoginPattern struct {
	FrequencyMetrics    FrequencyMetrics    `json:"frequency_metrics"`
	TimePatterns       []TimePattern       `json:"time_patterns"`
	LocationPatterns   []LocationPattern   `json:"location_patterns"`
	DevicePatterns     []DevicePattern     `json:"device_patterns"`
	AuthenticationMethods []AuthMethod     `json:"authentication_methods"`
	FailureAnalysis    LoginFailureAnalysis `json:"failure_analysis"`
	SuccessRate       float64             `json:"success_rate"`
	AverageSessionDuration time.Duration   `json:"average_session_duration"`
}

// NetworkPattern represents network behavior patterns
type NetworkPattern struct {
	ConnectionMetrics   ConnectionMetrics   `json:"connection_metrics"`
	DataTransfer       DataTransferPattern `json:"data_transfer"`
	ProtocolUsage      []ProtocolUsage    `json:"protocol_usage"`
	DestinationPatterns []DestinationPattern `json:"destination_patterns"`
	PortUsage          []PortPattern      `json:"port_usage"`
	BandwidthUsage     BandwidthPattern   `json:"bandwidth_usage"`
	AnomalousTraffic   []TrafficAnomaly   `json:"anomalous_traffic"`
}

// ApplicationUsage represents application usage patterns
type ApplicationUsage struct {
	ApplicationMetrics []AppMetric       `json:"application_metrics"`
	UsagePatterns     []UsagePattern    `json:"usage_patterns"`
	FeatureUsage      []FeatureUsage    `json:"feature_usage"`
	PerformanceMetrics []AppPerformance `json:"performance_metrics"`
	AnomalousUsage    []UsageAnomaly   `json:"anomalous_usage"`
}

// DataAccessPattern represents data access patterns
type DataAccessPattern struct {
	DataTypes          []DataTypeAccess   `json:"data_types"`
	AccessFrequency    FrequencyMetric     `json:"access_frequency"`
	VolumeMetrics      VolumeMetric       `json:"volume_metrics"`
	SensitivityAccess []SensitiveAccess  `json:"sensitivity_access"`
	ExportPatterns     []ExportPattern    `json:"export_patterns"`
	ModificationPatterns []ModificationPattern `json:"modification_patterns"`
	AccessLocations    []AccessLocation   `json:"access_locations"`
}

// Supporting structures

type FrequencyMetric struct {
	Daily   float64 `json:"daily"`
	Weekly  float64 `json:"weekly"`
	Monthly float64 `json:"monthly"`
	Average float64 `json:"average"`
	StdDev  float64 `json:"std_dev"`
}

type TimeDistribution struct {
	HourlyDistribution  [24]float64 `json:"hourly_distribution"`
	DailyDistribution   [7]float64  `json:"daily_distribution"`
	MonthlyDistribution [12]float64 `json:"monthly_distribution"`
	PeakHours          []int        `json:"peak_hours"`
	PeakDays           []int        `json:"peak_days"`
}

type LocationPattern struct {
	Location      string    `json:"location"`
	Country       string    `json:"country"`
	Region        string    `json:"region"`
	City          string    `json:"city"`
	Latitude      float64   `json:"latitude"`
	Longitude     float64   `json:"longitude"`
	AccessCount   int       `json:"access_count"`
	FirstAccess   time.Time `json:"first_access"`
	LastAccess    time.Time `json:"last_access"`
	RiskScore     float64   `json:"risk_score"`
	IsKnown       bool      `json:"is_known"`
}

type DevicePattern struct {
	DeviceID      string    `json:"device_id"`
	DeviceType    string    `json:"device_type"`
	OS            string    `json:"os"`
	Browser       string    `json:"browser"`
	AccessCount   int       `json:"access_count"`
	FirstAccess   time.Time `json:"first_access"`
	LastAccess    time.Time `json:"last_access"`
	RiskScore     float64   `json:"risk_score"`
	IsKnown       bool      `json:"is_known"`
	TrustScore    float64   `json:"trust_score"`
}

type AppUsagePattern struct {
	ApplicationID string    `json:"application_id"`
	ApplicationName string  `json:"application_name"`
	Category      string    `json:"category"`
	UsageTime    time.Duration `json:"usage_time"`
	AccessCount  int       `json:"access_count"`
	FeaturesUsed []string  `json:"features_used"`
	RiskScore    float64   `json:"risk_score"`
	FirstUsed    time.Time `json:"first_used"`
	LastUsed     time.Time `json:"last_used"`
}

type SessionInfo struct {
	SessionID      string        `json:"session_id"`
	StartTime      time.Time     `json:"start_time"`
	Duration       time.Duration `json:"duration"`
	IPAddress      string        `json:"ip_address"`
	UserAgent      string        `json:"user_agent"`
	DeviceID       string        `json:"device_id"`
	Location       string        `json:"location"`
	Authentication AuthMethod    `json:"authentication"`
	Activities     []string      `json:"activities"`
	RiskScore      float64       `json:"risk_score"`
}

type RecentActivity struct {
	Timestamp   time.Time              `json:"timestamp"`
	ActivityType string                `json:"activity_type"`
	Description string                 `json:"description"`
	RiskScore   float64                `json:"risk_score"`
	Details     map[string]interface{} `json:"details"`
}

type RiskTrendPoint struct {
	Timestamp time.Time `json:"timestamp"`
	RiskScore float64   `json:"risk_score"`
	Anomalies int       `json:"anomalies"`
}

type BehavioralDrift struct {
	DriftScore      float64   `json:"drift_score"`
	DriftDirection  string    `json:"drift_direction"` // "increasing", "decreasing", "stable"
	DriftDuration   time.Duration `json:"drift_duration"`
	ContributingFactors []string `json:"contributing_factors"`
	FirstDetected   time.Time `json:"first_detected"`
}

type CommunicationPattern struct {
	TargetEntity    string        `json:"target_entity"`
	CommunicationType string       `json:"communication_type"` // "api_call", "network_connection", "data_transfer"
	Frequency       FrequencyMetric `json:"frequency"`
	Volume          VolumeMetric   `json:"volume"`
	FirstSeen       time.Time      `json:"first_seen"`
	LastSeen        time.Time      `json:"last_seen"`
	RiskScore       float64        `json:"risk_score"`
}

type ResourceUsagePattern struct {
	CPUUsage     []MetricPoint `json:"cpu_usage"`
	MemoryUsage  []MetricPoint `json:"memory_usage"`
	StorageUsage []MetricPoint `json:"storage_usage"`
	NetworkIO    []MetricPoint `json:"network_io"`
	DiskIO       []MetricPoint `json:"disk_io"`
}

type MetricPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Unit      string    `json:"unit"`
}

// BehaviorAnalyzer analyzes user and entity behavior
type BehaviorAnalyzer struct {
	config   UEBAConfig
	rules    []BehaviorRule
	features []BehaviorFeature
}

// BehaviorMLEngine provides ML-based behavior analysis
type BehaviorMLEngine struct {
	config    UEBAConfig
	models    map[string]interface{}
	features  []BehaviorFeature
	enabled   bool
}

// UEBAAlertManager manages UEBA-specific alerts
type UEBAAlertManager struct {
	config     UEBAConfig
	alertRules []UEBAAlertRule
}

// BehaviorRule represents a behavior analysis rule
type BehaviorRule struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Category    string                 `json:"category"`
	Conditions  map[string]interface{} `json:"conditions"`
	Severity    string                 `json:"severity"`
	Enabled     bool                   `json:"enabled"`
	Weight      float64                `json:"weight"`
}

// BehaviorFeature represents a behavioral feature for ML
type BehaviorFeature struct {
	Name         string  `json:"name"`
	Type         string  `json:"type"` // "numerical", "categorical", "temporal"`
	Importance   float64 `json:"importance"`
	Enabled      bool    `json:"enabled"`
	Description  string  `json:"description"`
	DataType     string  `json:"data_type"`
	DefaultValue float64 `json:"default_value"`
}

// UEBAAlertRule represents a UEBA-specific alert rule
type UEBAAlertRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	AnomalyType      string                 `json:"anomaly_type"`
	Threshold        float64                `json:"threshold"`
	TimeWindow       time.Duration          `json:"time_window"`
	Conditions       map[string]interface{} `json:"conditions"`
	Severity         string                 `json:"severity"`
	Enabled          bool                   `json:"enabled"`
	AutoResponse     bool                   `json:"auto_response"`
	NotificationChannels []string           `json:"notification_channels"`
}

// NewUEBAEngine creates a new UEBA engine
func NewUEBAEngine(config UEBAConfig) *UEBAEngine {
	return &UEBAEngine{
		config:         config,
		profiles:       make(map[string]*UserBehaviorProfile),
		entityProfiles: make(map[string]*EntityBehaviorProfile),
		analyzer:      NewBehaviorAnalyzer(config),
		mlEngine:      NewBehaviorMLEngine(config),
		alertManager:   NewUEBAAlertManager(config),
		isRunning:      false,
		stopChan:       make(chan bool),
	}
}

// Start starts the UEBA engine
func (ueba *UEBAEngine) Start() error {
	if ueba.isRunning {
		return fmt.Errorf("UEBA engine is already running")
	}

	if !ueba.config.Enabled {
		return fmt.Errorf("UEBA is disabled")
	}

	ueba.isRunning = true

	// Start analysis loop
	go ueba.analysisLoop()

	// Start real-time processing if enabled
	if ueba.config.RealTimeAnalysis {
		go ueba.realTimeProcessingLoop()
	}

	return nil
}

// Stop stops the UEBA engine
func (ueba *UEBAEngine) Stop() {
	if !ueba.isRunning {
		return
	}

	ueba.isRunning = false
	ueba.stopChan <- true
}

// analysisLoop runs the main analysis loop
func (ueba *UEBAEngine) analysisLoop() {
	ticker := time.NewTicker(ueba.config.AnalysisInterval)
	defer ticker.Stop()

	for ueba.isRunning {
		select {
		case <-ueba.stopChan:
			return
		case <-ticker.C:
			ueba.performBehaviorAnalysis()
		}
	}
}

// realTimeProcessingLoop processes real-time events
func (ueba *UEBAEngine) realTimeProcessingLoop() {
	// Implementation would process real-time events as they arrive
}

// performBehaviorAnalysis performs comprehensive behavior analysis
func (ueba *UEBAEngine) performBehaviorAnalysis() {
	// Analyze user behavior
	for userID, profile := range ueba.profiles {
		anomalies := ueba.analyzeUserBehavior(profile)
		
		// Update profile with new anomalies
		profile.Anomalies = append(profile.Anomalies, anomalies...)
		profile.UpdatedAt = time.Now()
		
		// Calculate new risk score
		profile.RiskScore = ueba.calculateRiskScore(profile)
		profile.RiskLevel = ueba.determineRiskLevel(profile.RiskScore)
		
		// Generate alerts if threshold exceeded
		if profile.RiskScore >= ueba.config.HighRiskThreshold {
			ueba.generateAlert(profile, "high")
		} else if profile.RiskScore >= ueba.config.MediumRiskThreshold {
			ueba.generateAlert(profile, "medium")
		}
		
		// Store updated profile
		ueba.profiles[userID] = profile
	}

	// Analyze entity behavior
	for entityID, profile := range ueba.entityProfiles {
		anomalies := ueba.analyzeEntityBehavior(profile)
		
		// Update profile with new anomalies
		profile.Anomalies = append(profile.Anomalies, anomalies...)
		profile.UpdatedAt = time.Now()
		
		// Calculate new risk score
		profile.RiskScore = ueba.calculateEntityRiskScore(profile)
		profile.RiskLevel = ueba.determineRiskLevel(profile.RiskScore)
		
		// Store updated profile
		ueba.entityProfiles[entityID] = profile
	}
}

// analyzeUserBehavior analyzes user behavior for anomalies
func (ueba *UEBAEngine) analyzeUserBehavior(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Analyze login patterns
	loginAnomalies := ueba.analyzeLoginPatterns(profile)
	anomalies = append(anomalies, loginAnomalies...)

	// Analyze access patterns
	accessAnomalies := ueba.analyzeAccessPatterns(profile)
	anomalies = append(anomalies, accessAnomalies...)

	// Analyze network behavior
	networkAnomalies := ueba.analyzeNetworkBehavior(profile)
	anomalies = append(anomalies, networkAnomalies...)

	// Analyze application usage
	appAnomalies := ueba.analyzeApplicationUsage(profile)
	anomalies = append(anomalies, appAnomalies...)

	// Analyze data access
	dataAnomalies := ueba.analyzeDataAccess(profile)
	anomalies = append(anomalies, dataAnomalies...)

	return anomalies
}

// analyzeEntityBehavior analyzes entity behavior for anomalies
func (ueba *UEBAEngine) analyzeEntityBehavior(profile *EntityBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Analyze communication patterns
	commAnomalies := ueba.analyzeCommunicationPatterns(profile)
	anomalies = append(anomalies, commAnomalies...)

	// Analyze resource usage
	usageAnomalies := ueba.analyzeResourceUsage(profile)
	anomalies = append(anomalies, usageAnomalies...)

	return anomalies
}

// Specific analysis methods

func (ueba *UEBAEngine) analyzeLoginPatterns(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Check for unusual login times
	if ueba.isUnusualLoginTime(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("login_time_%d", time.Now().Unix()),
			Type:        "login",
			Severity:    "medium",
			Description: "Unusual login time detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.7,
			Confidence:  0.8,
			Context: map[string]interface{}{
				"login_time": time.Now(),
				"baseline_deviation": 2.5,
			},
			Status: "active",
			Impact: "potential account compromise",
		}
		anomalies = append(anomalies, anomaly)
	}

	// Check for unusual login locations
	if ueba.isUnusualLoginLocation(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("login_location_%d", time.Now().Unix()),
			Type:        "login",
			Severity:    "high",
			Description: "Unusual login location detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.85,
			Confidence:  0.9,
			Context: map[string]interface{}{
				"location": "unknown",
				"risk_score": 0.85,
			},
			Status: "active",
			Impact: "potential account compromise",
			MITRETechniques: []string{"T1078", "T1110"},
		}
		anomalies = append(anomalies, anomaly)
	}

	return anomalies
}

func (ueba *UEBAEngine) analyzeAccessPatterns(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Check for unusual resource access
	if ueba.isUnusualResourceAccess(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("resource_access_%d", time.Now().Unix()),
			Type:        "access",
			Severity:    "medium",
			Description: "Unusual resource access pattern detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.6,
			Confidence:  0.7,
			Context: map[string]interface{}{
				"resource_type": "sensitive_data",
				"access_count": 15,
			},
			Status: "active",
			Impact: "potential data exfiltration",
		}
		anomalies = append(anomalies, anomaly)
	}

	return anomalies
}

func (ueba *UEBAEngine) analyzeNetworkBehavior(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Check for unusual network activity
	if ueba.isUnusualNetworkActivity(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("network_activity_%d", time.Now().Unix()),
			Type:        "network",
			Severity:    "high",
			Description: "Unusual network activity detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.8,
			Confidence:  0.85,
			Context: map[string]interface{}{
				"destination": "unknown_host",
				"data_volume": "1.5GB",
			},
			Status: "active",
			Impact: "potential data exfiltration",
			MITRETechniques: []string{"T1041", "T1071"},
		}
		anomalies = append(anomalies, anomaly)
	}

	return anomalies
}

func (ueba *UEBAEngine) analyzeApplicationUsage(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Check for unusual application usage
	if ueba.isUnusualApplicationUsage(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("app_usage_%d", time.Now().Unix()),
			Type:        "application",
			Severity:    "low",
			Description: "Unusual application usage detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.4,
			Confidence:  0.6,
			Context: map[string]interface{}{
				"application": "admin_tool",
				"usage_duration": "2h",
			},
			Status: "active",
			Impact: "potential privilege escalation",
		}
		anomalies = append(anomalies, anomaly)
	}

	return anomalies
}

func (ueba *UEBAEngine) analyzeDataAccess(profile *UserBehaviorProfile) []BehaviorAnomaly {
	var anomalies []BehaviorAnomaly

	// Check for unusual data access patterns
	if ueba.isUnusualDataAccess(profile) {
		anomaly := BehaviorAnomaly{
			ID:          fmt.Sprintf("data_access_%d", time.Now().Unix()),
			Type:        "data",
			Severity:    "critical",
			Description: "Unusual data access pattern detected",
			DetectedAt:  time.Now(),
			UserID:     profile.UserID,
			AnomalyScore: 0.95,
			Confidence:  0.9,
			Context: map[string]interface{}{
				"data_type": "sensitive_pii",
				"volume": "5000_records",
				"export_method": "usb_download",
			},
			Status: "active",
			Impact: "potential data breach",
			MITRETechniques: []string{"T1114", "T1020"},
		}
		anomalies = append(anomalies, anomaly)
	}

	return anomalies
}

// Helper methods for anomaly detection

func (ueba *UEBAEngine) isUnusualLoginTime(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would use statistical analysis
	currentHour := time.Now().Hour()
	normalHours := []int{9, 10, 11, 14, 15, 16} // Normal working hours
	
	for _, hour := range normalHours {
		if currentHour == hour {
			return false
		}
	}
	return true
}

func (ueba *UEBAEngine) isUnusualLoginLocation(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would compare with known locations
	return false // Would implement actual location checking
}

func (ueba *UEBAEngine) isUnusualResourceAccess(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would analyze access patterns
	return false // Would implement actual pattern analysis
}

func (ueba *UEBAEngine) isUnusualNetworkActivity(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would analyze network patterns
	return false // Would implement actual network analysis
}

func (ueba *UEBAEngine) isUnusualApplicationUsage(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would analyze usage patterns
	return false // Would implement actual usage analysis
}

func (ueba *UEBAEngine) isUnusualDataAccess(profile *UserBehaviorProfile) bool {
	// Simplified implementation - would analyze data access patterns
	return false // Would implement actual data access analysis
}

// Risk scoring methods

func (ueba *UEBAEngine) calculateRiskScore(profile *UserBehaviorProfile) float64 {
	var riskScore float64
	
	// Base risk from anomalies
	anomalyRisk := 0.0
	for _, anomaly := range profile.Anomalies {
		if anomaly.Status == "active" {
			severityWeight := map[string]float64{
				"low":      0.2,
				"medium":   0.5,
				"high":     0.8,
				"critical": 1.0,
			}
			anomalyRisk += severityWeight[anomaly.Severity] * anomaly.AnomalyScore
		}
	}
	
	// Risk from risk factors
	riskFactorScore := 0.0
	for _, factor := range profile.RiskFactors {
		if factor.Active {
			riskFactorScore += factor.Score * factor.Weight
		}
	}
	
	// Combine scores with weights
	riskScore = (anomalyRisk * 0.7) + (riskFactorScore * 0.3)
	
	// Normalize to 0-100 scale
	riskScore = math.Min(riskScore * 100, 100)
	
	return riskScore
}

func (ueba *UEBAEngine) calculateEntityRiskScore(profile *EntityBehaviorProfile) float64 {
	// Similar to user risk calculation but for entities
	var riskScore float64
	
	anomalyRisk := 0.0
	for _, anomaly := range profile.Anomalies {
		if anomaly.Status == "active" {
			severityWeight := map[string]float64{
				"low":      0.2,
				"medium":   0.5,
				"high":     0.8,
				"critical": 1.0,
			}
			anomalyRisk += severityWeight[anomaly.Severity] * anomaly.AnomalyScore
		}
	}
	
	riskScore = math.Min(anomalyRisk * 100, 100)
	
	return riskScore
}

func (ueba *UEBAEngine) determineRiskLevel(score float64) string {
	if score >= 80 {
		return "critical"
	} else if score >= 60 {
		return "high"
	} else if score >= 40 {
		return "medium"
	} else if score >= 20 {
		return "low"
	}
	return "minimal"
}

// Alert generation

func (ueba *UEBAEngine) generateAlert(profile *UserBehaviorProfile, severity string) {
	if !ueba.config.AlertingEnabled {
		return
	}

	alert := Alert{
		ID:          fmt.Sprintf("ueba_%s_%d", profile.UserID, time.Now().Unix()),
		RuleName:    "UEBA Risk Threshold Exceeded",
		Description: fmt.Sprintf("User %s has exceeded %s risk threshold with score %.2f", profile.Username, severity, profile.RiskScore),
		Severity:    severity,
		Type:        "ueba",
		Status:      "active",
		Timestamp:   time.Now(),
		DeviceID:    profile.UserID,
	}

	// Send to alert system
	// This would integrate with existing alert system
}

// Entity analysis methods

func (ueba *UEBAEngine) analyzeCommunicationPatterns(profile *EntityBehaviorProfile) []BehaviorAnomaly {
	// Implementation would analyze communication patterns
	return []BehaviorAnomaly{}
}

func (ueba *UEBAEngine) analyzeResourceUsage(profile *EntityBehaviorProfile) []BehaviorAnomaly {
	// Implementation would analyze resource usage patterns
	return []BehaviorAnomaly{}
}

// Constructor functions

func NewBehaviorAnalyzer(config UEBAConfig) *BehaviorAnalyzer {
	return &BehaviorAnalyzer{
		config:   config,
		rules:    getDefaultBehaviorRules(),
		features: getDefaultBehaviorFeatures(),
	}
}

func NewBehaviorMLEngine(config UEBAConfig) *BehaviorMLEngine {
	return &BehaviorMLEngine{
		config:   config,
		models:   make(map[string]interface{}),
		features: getDefaultBehaviorFeatures(),
		enabled:  config.MLModelPath != "",
	}
}

func NewUEBAAlertManager(config UEBAConfig) *UEBAAlertManager {
	return &UEBAAlertManager{
		config:     config,
		alertRules: getDefaultUEBAAlertRules(),
	}
}

// Helper functions for defaults

func getDefaultBehaviorRules() []BehaviorRule {
	return []BehaviorRule{
		{
			ID:          "unusual_login_time",
			Name:        "Unusual Login Time",
			Description: "Detects logins outside normal hours",
			Category:    "authentication",
			Conditions:  map[string]interface{}{"time_deviation": 2.0},
			Severity:    "medium",
			Enabled:     true,
			Weight:      0.7,
		},
		{
			ID:          "unusual_login_location",
			Name:        "Unusual Login Location",
			Description: "Detects logins from unknown locations",
			Category:    "authentication",
			Conditions:  map[string]interface{}{"location_unknown": true},
			Severity:    "high",
			Enabled:     true,
			Weight:      0.9,
		},
	}
}

func getDefaultBehaviorFeatures() []BehaviorFeature {
	return []BehaviorFeature{
		{
			Name:        "login_frequency",
			Type:        "numerical",
			Importance:  0.8,
			Enabled:     true,
			Description: "Frequency of user logins",
			DataType:    "float",
			DefaultValue: 0.0,
		},
		{
			Name:        "access_volume",
			Type:        "numerical",
			Importance:  0.9,
			Enabled:     true,
			Description: "Volume of data accessed",
			DataType:    "float",
			DefaultValue: 0.0,
		},
		{
			Name:        "network_connections",
			Type:        "numerical",
			Importance:  0.7,
			Enabled:     true,
			Description: "Number of network connections",
			DataType:    "int",
			DefaultValue: 0.0,
		},
	}
}

func getDefaultUEBAAlertRules() []UEBAAlertRule {
	return []UEBAAlertRule{
		{
			ID:               "high_risk_user",
			Name:             "High Risk User Detected",
			Description:      "User has exceeded high risk threshold",
			AnomalyType:      "risk_score",
			Threshold:        80.0,
			TimeWindow:       1 * time.Hour,
			Conditions:       map[string]interface{}{},
			Severity:         "high",
			Enabled:          true,
			AutoResponse:     false,
			NotificationChannels: []string{"email", "slack"},
		},
		{
			ID:               "critical_risk_user",
			Name:             "Critical Risk User Detected",
			Description:      "User has exceeded critical risk threshold",
			AnomalyType:      "risk_score",
			Threshold:        90.0,
			TimeWindow:       30 * time.Minute,
			Conditions:       map[string]interface{}{},
			Severity:         "critical",
			Enabled:          true,
			AutoResponse:     true,
			NotificationChannels: []string{"email", "slack", "sms"},
		},
	}
}

// CreateDefaultUEBAConfig creates default UEBA configuration
func CreateDefaultUEBAConfig() UEBAConfig {
	return UEBAConfig{
		Enabled:              true,
		DataRetentionDays:    90,
		BaselinePeriodDays:   30,
		AnalysisInterval:     15 * time.Minute,
		AnomalyThreshold:     0.7,
		HighRiskThreshold:    80.0,
		MediumRiskThreshold:  60.0,
		MLModelPath:          "./models/ueba_model.model",
		FeatureExtraction:    true,
		RealTimeAnalysis:     true,
		HistoricalAnalysis:   true,
		BehavioralCategories: []string{"authentication", "access", "network", "application", "data"},
		AlertingEnabled:     true,
		AutoResponseEnabled: false,
	}
}
