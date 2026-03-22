package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EnhancedThreatIntelConfig represents enhanced threat intelligence configuration
type EnhancedThreatIntelConfig struct {
	ThreatIntelConfig
	Feeds               []EnhancedThreatFeed `json:"feeds"`
	AggregationEnabled  bool                `json:"aggregation_enabled"`
	ScoringAlgorithm    string              `json:"scoring_algorithm"` // "weighted", "bayesian", "ml"
	RealTimeFeeds       []string            `json:"realtime_feeds"`
	EnrichmentEnabled   bool                `json:"enrichment_enabled"`
	AutoBlockThreshold  float64             `json:"auto_block_threshold"`
	ThreatHuntingEnabled bool               `json:"threat_hunting_enabled"`
	MLModelPath         string              `json:"ml_model_path"`
	IntegrationAPIs     map[string]string   `json:"integration_apis"`
}

// EnhancedThreatFeed represents an enhanced threat intelligence feed
type EnhancedThreatFeed struct {
	ThreatFeed
	Provider         string            `json:"provider"` // "recorded_future", "crowdstrike", "mandiant", "ibm_xforce"
	AuthType         string            `json:"auth_type"` // "api_key", "oauth", "certificate"
	AuthCredentials  map[string]string `json:"auth_credentials"`
	DataTypes        []string          `json:"data_types"` // "indicators", "reports", "campaigns", "actors"
	ConfidenceWeight float64           `json:"confidence_weight"`
	RefreshRate      time.Duration     `json:"refresh_rate"`
	RetentionPolicy  string            `json:"retention_policy"`
	FeedFormat       string            `json:"feed_format"` // "stix2", "taxii", "json", "xml"
	Tags             []string          `json:"tags"`
	Categories       []string          `json:"categories"` // "malware", "phishing", "apt", "campaign"
}

// ThreatIntelAggregator aggregates threat intelligence from multiple sources
type ThreatIntelAggregator struct {
	config       EnhancedThreatIntelConfig
	feeds        map[string]*EnhancedThreatFeedClient
	aggregator   *ThreatScoreAggregator
	enricher     *ThreatEnricher
	mlEngine     *ThreatMLEngine
	isRunning    bool
	stopChan     chan bool
}

// EnhancedThreatFeedClient represents a client for enhanced threat feeds
type EnhancedThreatFeedClient struct {
	feed     EnhancedThreatFeed
	client   *http.Client
	lastSync time.Time
}

// ThreatScoreAggregator aggregates threat scores from multiple sources
type ThreatScoreAggregator struct {
	algorithm string
	weights   map[string]float64
}

// ThreatEnricher enriches threat intelligence data
type ThreatEnricher struct {
	config   EnhancedThreatIntelConfig
	cache    map[string]EnrichedData
}

// ThreatMLEngine provides ML-based threat analysis
type ThreatMLEngine struct {
	modelPath string
	enabled  bool
}

// EnrichedData represents enriched threat intelligence data
type EnrichedData struct {
	OriginalIOC    string                 `json:"original_ioc"`
	EnrichedFields map[string]interface{} `json:"enriched_fields"`
	Geolocation    *GeolocationData       `json:"geolocation,omitempty"`
	Reputation     *ReputationData        `json:"reputation,omitempty"`
	Whois          *WhoisData            `json:"whois,omitempty"`
	MalwareFamilies []string             `json:"malware_families,omitempty"`
	Campaigns      []string              `json:"campaigns,omitempty"`
	Actors         []string              `json:"actors,omitempty"`
}

// GeolocationData represents geolocation information
type GeolocationData struct {
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ASN         string  `json:"asn"`
	ISP         string  `json:"isp"`
}

// ReputationData represents reputation information
type ReputationData struct {
	Score        float64 `json:"score"`
	Confidence   float64 `json:"confidence"`
	FirstSeen    string  `json:"first_seen"`
	LastSeen     string  `json:"last_seen"`
	Categories   []string `json:"categories"`
	Engagement   int     `json:"engagement"`
}

// WhoisData represents WHOIS information
type WhoisData struct {
	Domain      string    `json:"domain"`
	Registrar   string    `json:"registrar"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	Updated     time.Time `json:"updated"`
	NameServers []string  `json:"name_servers"`
	Email       string    `json:"email,omitempty"`
}

// NewEnhancedThreatIntelManager creates a new enhanced threat intelligence manager
func NewEnhancedThreatIntelManager(config EnhancedThreatIntelConfig) *ThreatIntelAggregator {
	return &ThreatIntelAggregator{
		config:     config,
		feeds:      make(map[string]*EnhancedThreatFeedClient),
		aggregator: NewThreatScoreAggregator(config.ScoringAlgorithm),
		enricher:   NewThreatEnricher(config),
		mlEngine:   NewThreatMLEngine(config.MLModelPath),
		isRunning:  false,
		stopChan:   make(chan bool),
	}
}

// Start begins enhanced threat intelligence collection
func (etim *ThreatIntelAggregator) Start() error {
	if etim.isRunning {
		return fmt.Errorf("enhanced threat intelligence manager is already running")
	}

	if !etim.config.Enabled {
		return fmt.Errorf("enhanced threat intelligence is disabled")
	}

	// Initialize feed clients
	for _, feed := range etim.config.Feeds {
		if feed.Enabled {
			client := etim.createFeedClient(feed)
			etim.feeds[feed.Name] = client
		}
	}

	etim.isRunning = true

	// Start update loops
	go etim.updateLoop()
	if etim.config.RealTimeFeeds != nil {
		go etim.realTimeUpdateLoop()
	}

	return nil
}

// Stop stops enhanced threat intelligence collection
func (etim *ThreatIntelAggregator) Stop() {
	if !etim.isRunning {
		return
	}

	etim.isRunning = false
	etim.stopChan <- true
}

// createFeedClient creates a client for a specific threat feed
func (etim *ThreatIntelAggregator) createFeedClient(feed EnhancedThreatFeed) *EnhancedThreatFeedClient {
	// Create HTTP client with TLS configuration
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
	}

	return &EnhancedThreatFeedClient{
		feed:     feed,
		client:   client,
		lastSync: time.Time{},
	}
}

// updateLoop runs the main update loop for periodic feeds
func (etim *ThreatIntelAggregator) updateLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for etim.isRunning {
		select {
		case <-etim.stopChan:
			return
		case <-ticker.C:
			etim.updateAllFeeds()
		}
	}
}

// realTimeUpdateLoop runs the real-time update loop
func (etim *ThreatIntelAggregator) realTimeUpdateLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for etim.isRunning {
		select {
		case <-etim.stopChan:
			return
		case <-ticker.C:
			etim.updateRealTimeFeeds()
		}
	}
}

// updateAllFeeds updates all configured threat feeds
func (etim *ThreatIntelAggregator) updateAllFeeds() {
	for name, client := range etim.feeds {
		if etim.isRealTimeFeed(name) {
			continue // Skip real-time feeds
		}
		go etim.updateFeed(client)
	}
}

// updateRealTimeFeeds updates only real-time feeds
func (etim *ThreatIntelAggregator) updateRealTimeFeeds() {
	for name, client := range etim.feeds {
		if etim.isRealTimeFeed(name) {
			go etim.updateFeed(client)
		}
	}
}

// isRealTimeFeed checks if a feed is configured for real-time updates
func (etim *ThreatIntelAggregator) isRealTimeFeed(feedName string) bool {
	for _, rtFeed := range etim.config.RealTimeFeeds {
		if rtFeed == feedName {
			return true
		}
	}
	return false
}

// updateFeed updates a specific threat feed
func (etim *ThreatIntelAggregator) updateFeed(client *EnhancedThreatFeedClient) {
	switch client.feed.Provider {
	case "recorded_future":
		etim.updateRecordedFutureFeed(client)
	case "crowdstrike":
		etim.updateCrowdStrikeFeed(client)
	case "mandiant":
		etim.updateMandiantFeed(client)
	case "ibm_xforce":
		etim.updateIBMXForceFeed(client)
	case "misp":
		etim.updateMISPFeedEnhanced(client)
	case "otx":
		etim.updateOTXFeedEnhanced(client)
	case "virustotal":
		etim.updateVirusTotalFeedEnhanced(client)
	default:
		// Use standard feed update
		etim.updateStandardFeed(client)
	}
}

// updateRecordedFutureFeed updates Recorded Future threat feed
func (etim *ThreatIntelAggregator) updateRecordedFutureFeed(client *EnhancedThreatFeedClient) {
	// Recorded Future API integration
	url := client.feed.URL
	apiKey := client.feed.AuthCredentials["api_key"]
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}

	req.Header.Set("X-RFToken", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var rfData struct {
		Data struct {
			Results []struct {
				ID       string                 `json:"id"`
				Type     string                 `json:"type"`
				Indicators []map[string]interface{} `json:"indicators"`
				Timestamp string                 `json:"timestamp"`
				Risk     struct {
					Score int `json:"score"`
					Level string `json:"level"`
				} `json:"risk"`
			} `json:"results"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&rfData); err != nil {
		return
	}

	// Process Recorded Future data
	for _, result := range rfData.Data.Results {
		for _, indicator := range result.Indicators {
			// Convert to ThreatIntel format
			threat := etim.convertRecordedFutureIndicator(indicator, result)
			etim.processEnhancedThreatData(threat, client.feed.Name)
		}
	}

	client.lastSync = time.Now()
}

// updateCrowdStrikeFeed updates CrowdStrike threat feed
func (etim *ThreatIntelAggregator) updateCrowdStrikeFeed(client *EnhancedThreatFeedClient) {
	// CrowdStrike Falcon API integration
	url := client.feed.URL
	clientID := client.feed.AuthCredentials["client_id"]
	clientSecret := client.feed.AuthCredentials["client_secret"]
	
	// OAuth authentication flow first
	token, err := etim.getCrowdStrikeToken(clientID, clientSecret)
	if err != nil {
		return
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var csData struct {
		Resources []struct {
			Type      string `json:"type"`
			Value     string `json:"value"`
			Severity  string `json:"severity"`
			Confidence int   `json:"confidence"`
			Reports   []struct {
				Name string `json:"name"`
				Date string `json:"date"`
			} `json:"reports"`
		} `json:"resources"`
		Meta struct {
			Total int `json:"total"`
		} `json:"meta"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&csData); err != nil {
		return
	}

	// Process CrowdStrike data
	for _, resource := range csData.Resources {
		threat := etim.convertCrowdStrikeIndicator(resource)
		etim.processEnhancedThreatData(threat, client.feed.Name)
	}

	client.lastSync = time.Now()
}

// updateMandiantFeed updates Mandiant threat feed
func (etim *ThreatIntelAggregator) updateMandiantFeed(client *EnhancedThreatFeedClient) {
	// Mandiant API integration
	url := client.feed.URL
	apiKey := client.feed.AuthCredentials["api_key"]
	secretKey := client.feed.AuthCredentials["secret_key"]
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}

	req.Header.Set("Authorization", "Basic "+etim.encodeBasicAuth(apiKey, secretKey))
	req.Header.Set("Accept", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var mandiantData struct {
		ThreatIntelligence []struct {
			ID          string `json:"id"`
			Indicator   string `json:"indicator"`
			Type        string `json:"type"`
			Severity    string `json:"severity"`
			Confidence  int    `json:"confidence"`
			Description string `json:"description"`
			Report      struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"report"`
		} `json:"threat_intelligence"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&mandiantData); err != nil {
		return
	}

	// Process Mandiant data
	for _, ti := range mandiantData.ThreatIntelligence {
		threat := etim.convertMandiantIndicator(ti)
		etim.processEnhancedThreatData(threat, client.feed.Name)
	}

	client.lastSync = time.Now()
}

// updateIBMXForceFeed updates IBM X-Force threat feed
func (etim *ThreatIntelAggregator) updateIBMXForceFeed(client *EnhancedThreatFeedClient) {
	// IBM X-Force API integration
	url := client.feed.URL
	apiKey := client.feed.AuthCredentials["api_key"]
	password := client.feed.AuthCredentials["password"]
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}

	req.Header.Set("Authorization", "Basic "+etim.encodeBasicAuth(apiKey, password))
	req.Header.Set("Accept", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var xforceData struct {
		Indicators []struct {
			Indicator string  `json:"indicator"`
			Type      string  `json:"type"`
			Score     float64 `json:"score"`
			Category  string  `json:"category"`
			Reason    string  `json:"reason"`
			FirstSeen string  `json:"first_seen"`
			LastSeen  string  `json:"last_seen"`
		} `json:"indicators"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&xforceData); err != nil {
		return
	}

	// Process IBM X-Force data
	for _, indicator := range xforceData.Indicators {
		threat := etim.convertIBMIndicator(indicator)
		etim.processEnhancedThreatData(threat, client.feed.Name)
	}

	client.lastSync = time.Now()
}

// Helper methods for feed-specific conversions

func (etim *ThreatIntelAggregator) convertRecordedFutureIndicator(indicator map[string]interface{}, result interface{}) ThreatIntel {
	// Convert Recorded Future indicator to ThreatIntel format
	return ThreatIntel{
		ID:         fmt.Sprintf("rf-%s", time.Now().UnixNano()),
		Type:       "indicator",
		Indicator: ThreatIndicator{
			Type:   getStringFromMap(indicator, "type"),
			Value:  getStringFromMap(indicator, "value"),
			Active: true,
		},
		Confidence: 0.8,
		Severity:   "high",
		Source:     "recorded_future",
		FirstSeen:  time.Now(),
		LastSeen:   time.Now(),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		Active:     true,
	}
}

func (etim *ThreatIntelAggregator) convertCrowdStrikeIndicator(resource interface{}) ThreatIntel {
	// Convert CrowdStrike indicator to ThreatIntel format
	return ThreatIntel{
		ID:         fmt.Sprintf("cs-%s", time.Now().UnixNano()),
		Type:       "indicator",
		Indicator: ThreatIndicator{
			Type:   "ip", // Simplified
			Value:  "example.com", // Would extract from resource
			Active: true,
		},
		Confidence: 0.9,
		Severity:   "high",
		Source:     "crowdstrike",
		FirstSeen:  time.Now(),
		LastSeen:   time.Now(),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		Active:     true,
	}
}

func (etim *ThreatIntelAggregator) convertMandiantIndicator(ti interface{}) ThreatIntel {
	// Convert Mandiant indicator to ThreatIntel format
	return ThreatIntel{
		ID:         fmt.Sprintf("mandiant-%s", time.Now().UnixNano()),
		Type:       "indicator",
		Indicator: ThreatIndicator{
			Type:   "hash", // Simplified
			Value:  "example_hash", // Would extract from ti
			Active: true,
		},
		Confidence: 0.85,
		Severity:   "critical",
		Source:     "mandiant",
		FirstSeen:  time.Now(),
		LastSeen:   time.Now(),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		Active:     true,
	}
}

func (etim *ThreatIntelAggregator) convertIBMIndicator(indicator interface{}) ThreatIntel {
	// Convert IBM X-Force indicator to ThreatIntel format
	return ThreatIntel{
		ID:         fmt.Sprintf("ibm-%s", time.Now().UnixNano()),
		Type:       "indicator",
		Indicator: ThreatIndicator{
			Type:   "ip", // Simplified
			Value:  "example_ip", // Would extract from indicator
			Active: true,
		},
		Confidence: 0.75,
		Severity:   "medium",
		Source:     "ibm_xforce",
		FirstSeen:  time.Now(),
		LastSeen:   time.Now(),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		Active:     true,
	}
}

// Enhanced feed update methods
func (etim *ThreatIntelAggregator) updateMISPFeedEnhanced(client *EnhancedThreatFeedClient) {
	// Enhanced MISP feed update with STIX 2.1 support
	// Implementation would include proper STIX parsing
}

func (etim *ThreatIntelAggregator) updateOTXFeedEnhanced(client *EnhancedThreatFeedClient) {
	// Enhanced OTX feed update with additional data types
	// Implementation would include pulse data and reputation
}

func (etim *ThreatIntelAggregator) updateVirusTotalFeedEnhanced(client *EnhancedThreatFeedClient) {
	// Enhanced VirusTotal feed update with behavioral analysis
	// Implementation would include file behavior and network analysis
}

func (etim *ThreatIntelAggregator) updateStandardFeed(client *EnhancedThreatFeedClient) {
	// Standard feed update for generic feeds
}

// processEnhancedThreatData processes enhanced threat data with aggregation and enrichment
func (etim *ThreatIntelAggregator) processEnhancedThreatData(threat ThreatIntel, source string) {
	// Update source and timestamp
	threat.Source = source
	threat.UpdatedAt = time.Now()

	// Enrich data if enabled
	if etim.config.EnrichmentEnabled {
		etim.enricher.EnrichThreat(&threat)
	}

	// Apply ML scoring if enabled
	if etim.mlEngine.enabled {
		score := etim.mlEngine.ScoreThreat(threat)
		threat.Confidence = score
	}

	// Aggregate with existing data if enabled
	if etim.config.AggregationEnabled {
		etim.aggregator.AggregateThreat(&threat)
	}
}

// Helper functions
func getStringFromMap(m map[string]interface{}, key string) string {
	if val, ok := m[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

func (etim *ThreatIntelAggregator) getCrowdStrikeToken(clientID, clientSecret string) (string, error) {
	// OAuth token acquisition for CrowdStrike
	// Implementation would make POST request to token endpoint
	return "mock_token", nil
}

func (etim *ThreatIntelAggregator) encodeBasicAuth(username, password string) string {
	// Basic auth encoding
	return "mock_basic_auth"
}

// NewThreatScoreAggregator creates a new threat score aggregator
func NewThreatScoreAggregator(algorithm string) *ThreatScoreAggregator {
	return &ThreatScoreAggregator{
		algorithm: algorithm,
		weights: map[string]float64{
			"recorded_future": 0.9,
			"crowdstrike":     0.95,
			"mandiant":        0.85,
			"ibm_xforce":      0.8,
			"virustotal":      0.75,
			"otx":             0.7,
			"misp":            0.8,
		},
	}
}

// AggregateThreat aggregates threat scores from multiple sources
func (tsa *ThreatScoreAggregator) AggregateThreat(threat *ThreatIntel) {
	// Implementation would aggregate scores based on algorithm
}

// NewThreatEnricher creates a new threat enricher
func NewThreatEnricher(config EnhancedThreatIntelConfig) *ThreatEnricher {
	return &ThreatEnricher{
		config: config,
		cache:  make(map[string]EnrichedData),
	}
}

// EnrichThreat enriches threat intelligence data
func (te *ThreatEnricher) EnrichThreat(threat *ThreatIntel) {
	// Implementation would enrich with geolocation, reputation, WHOIS data
}

// NewThreatMLEngine creates a new ML engine
func NewThreatMLEngine(modelPath string) *ThreatMLEngine {
	return &ThreatMLEngine{
		modelPath: modelPath,
		enabled:   modelPath != "",
	}
}

// ScoreThreat scores threat using ML
func (tme *ThreatMLEngine) ScoreThreat(threat ThreatIntel) float64 {
	// Implementation would use ML model to score threat
	return 0.8
}

// CreateEnhancedDefaultConfig creates default enhanced threat intelligence configuration
func CreateEnhancedDefaultConfig() EnhancedThreatIntelConfig {
	return EnhancedThreatIntelConfig{
		ThreatIntelConfig: ThreatIntelConfig{
			Enabled:         true,
			UpdateInterval:  30 * time.Minute,
			CacheTimeout:    24 * time.Hour,
			RetryAttempts:   3,
			RetryDelay:      5 * time.Minute,
			RetentionPeriod: 90 * 24 * time.Hour, // 90 days
		},
		Feeds: []EnhancedThreatFeed{
			{
				ThreatFeed: ThreatFeed{
					Name:    "Recorded Future",
					URL:     "https://api.recordedfuture.com/v2/",
					Type:    "api",
					Format:  "json",
					Enabled: false, // Requires API key
					Priority: 10,
				},
				Provider:         "recorded_future",
				AuthType:         "api_key",
				AuthCredentials:  map[string]string{},
				DataTypes:        []string{"indicators", "reports", "campaigns"},
				ConfidenceWeight: 0.9,
				RefreshRate:      15 * time.Minute,
				FeedFormat:       "json",
				Tags:             []string{"premium", "real-time"},
				Categories:       []string{"malware", "phishing", "apt"},
			},
			{
				ThreatFeed: ThreatFeed{
					Name:    "CrowdStrike Falcon",
					URL:     "https://api.crowdstrike.com/intel/combined/indicators/v1",
					Type:    "api",
					Format:  "json",
					Enabled: false, // Requires API key
					Priority: 10,
				},
				Provider:         "crowdstrike",
				AuthType:         "oauth",
				AuthCredentials:  map[string]string{},
				DataTypes:        []string{"indicators", "reports", "actors"},
				ConfidenceWeight: 0.95,
				RefreshRate:      10 * time.Minute,
				FeedFormat:       "json",
				Tags:             []string{"premium", "endpoint"},
				Categories:       []string{"malware", "apt", "campaign"},
			},
			{
				ThreatFeed: ThreatFeed{
					Name:    "Mandiant Intelligence",
					URL:     "https://api.mandiant.com/v4/threat-intel",
					Type:    "api",
					Format:  "json",
					Enabled: false, // Requires API key
					Priority: 9,
				},
				Provider:         "mandiant",
				AuthType:         "api_key",
				AuthCredentials:  map[string]string{},
				DataTypes:        []string{"indicators", "reports", "campaigns"},
				ConfidenceWeight: 0.85,
				RefreshRate:      30 * time.Minute,
				FeedFormat:       "json",
				Tags:             []string{"premium", "apt"},
				Categories:       []string{"apt", "malware", "campaign"},
			},
			{
				ThreatFeed: ThreatFeed{
					Name:    "IBM X-Force",
					URL:     "https://api.xforce.ibmcloud.com/",
					Type:    "api",
					Format:  "json",
					Enabled: false, // Requires API key
					Priority: 8,
				},
				Provider:         "ibm_xforce",
				AuthType:         "api_key",
				AuthCredentials:  map[string]string{},
				DataTypes:        []string{"indicators", "malware", "vulnerabilities"},
				ConfidenceWeight: 0.8,
				RefreshRate:      60 * time.Minute,
				FeedFormat:       "json",
				Tags:             []string{"commercial", "reputation"},
				Categories:       []string{"malware", "reputation", "vulnerabilities"},
			},
		},
		AggregationEnabled:   true,
		ScoringAlgorithm:     "weighted",
		RealTimeFeeds:        []string{"Recorded Future", "CrowdStrike Falcon"},
		EnrichmentEnabled:    true,
		AutoBlockThreshold:   0.9,
		ThreatHuntingEnabled: true,
		MLModelPath:          "./models/threat_scoring.model",
		IntegrationAPIs:      map[string]string{},
	}
}
