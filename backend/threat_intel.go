package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ThreatIntelConfig represents threat intelligence configuration
type ThreatIntelConfig struct {
	Enabled              bool          `json:"enabled"`
	Feeds               []ThreatFeed `json:"feeds"`
	UpdateInterval       time.Duration `json:"update_interval"`
	CacheTimeout        time.Duration `json:"cache_timeout"`
	RetryAttempts       int           `json:"retry_attempts"`
	RetryDelay         time.Duration `json:"retry_delay"`
	RetentionPeriod     time.Duration `json:"retention_period"`
	MaxIOCsPerFeed     int           `json:"max_iocs_per_feed"`
	APIKeys            map[string]string `json:"api_keys"`
	FeedsEnabled       []string      `json:"feeds_enabled"`
	AutoEnrich         bool          `json:"auto_enrich"`
	ReputationThreshold float64       `json:"reputation_threshold"`
}

// ThreatFeed represents a threat intelligence feed
type ThreatFeed struct {
	Name         string            `json:"name"`
	URL          string            `json:"url"`
	APIKey       string            `json:"api_key,omitempty"`
	Type         string            `json:"type"` // "misp", "otx", "virustotal", "custom"
	Format       string            `json:"format"` // "json", "xml", "stix"
	Enabled      bool              `json:"enabled"`
	Priority     int               `json:"priority"` // 1-10, higher = more important
}

// ThreatIntel represents threat intelligence data
type ThreatIntel struct {
	ID            string                 `json:"id"`
	Type          string                 `json:"type"` // "indicator", "malware", "actor", "campaign"
	Indicator     ThreatIndicator        `json:"indicator"`
	Confidence    float64                `json:"confidence"`
	Severity      string                 `json:"severity"` // "low", "medium", "high", "critical"
	Source        string                 `json:"source"`
	FirstSeen     time.Time              `json:"first_seen"`
	LastSeen      time.Time              `json:"last_seen"`
	Description   string                 `json:"description"`
	Tags          []string               `json:"tags"`
	Context       map[string]interface{} `json:"context"`
	ExpiresAt     time.Time              `json:"expires_at"`
	CreatedAt     time.Time              `json:"created_at"`
	UpdatedAt     time.Time              `json:"updated_at"`
	Active        bool                   `json:"active"`
}

// ThreatIndicator represents a threat indicator
type ThreatIndicator struct {
	Type      string `json:"type"` // "ip", "domain", "url", "hash", "email"
	Value     string `json:"value"`
	Tags      []string `json:"tags"`
	Active    bool   `json:"active"`
}

// ThreatIntelManager manages threat intelligence feeds
type ThreatIntelManager struct {
	config     ThreatIntelConfig
	indicators map[string]ThreatIntel
	cache      map[string]ThreatIntel
	isRunning  bool
	stopChan   chan bool
}

// NewThreatIntelManager creates a new threat intelligence manager
func NewThreatIntelManager(config ThreatIntelConfig) *ThreatIntelManager {
	return &ThreatIntelManager{
		config:     config,
		indicators: make(map[string]ThreatIntel),
		cache:      make(map[string]ThreatIntel),
		isRunning:  false,
		stopChan:   make(chan bool),
	}
}

// Start begins threat intelligence collection
func (tim *ThreatIntelManager) Start() error {
	if tim.isRunning {
		return fmt.Errorf("threat intelligence manager is already running")
	}

	if !tim.config.Enabled {
		return fmt.Errorf("threat intelligence is disabled")
	}

	tim.isRunning = true

	// Load existing indicators
	if err := tim.loadIndicators(); err != nil {
		// Log error but continue
	}

	// Start update loop
	go tim.updateLoop()

	return nil
}

// Stop stops threat intelligence collection
func (tim *ThreatIntelManager) Stop() {
	if !tim.isRunning {
		return
	}

	tim.isRunning = false
	tim.stopChan <- true

	// Save indicators
	tim.saveIndicators()
}

// updateLoop runs the main update loop
func (tim *ThreatIntelManager) updateLoop() {
	ticker := time.NewTicker(tim.config.UpdateInterval)
	defer ticker.Stop()

	for tim.isRunning {
		select {
		case <-tim.stopChan:
			return
		case <-ticker.C:
			tim.updateAllFeeds()
		}
	}
}

// updateAllFeeds updates all configured threat feeds
func (tim *ThreatIntelManager) updateAllFeeds() {
	for _, feed := range tim.config.Feeds {
		if !feed.Enabled {
			continue
		}

		go tim.updateFeed(feed)
	}
}

// updateFeed updates a specific threat feed
func (tim *ThreatIntelManager) updateFeed(feed ThreatFeed) {
	switch feed.Type {
	case "misp":
		tim.updateMISPFeed(feed)
	case "otx":
		tim.updateOTXFeed(feed)
	case "virustotal":
		tim.updateVirusTotalFeed(feed)
	case "custom":
		tim.updateCustomFeed(feed)
	default:
		// Log unknown feed type
	}
}

// updateMISPFeed updates MISP (Malware Information Sharing Platform) feed
func (tim *ThreatIntelManager) updateMISPFeed(feed ThreatFeed) {
	client := &http.Client{Timeout: 30 * time.Second}
	
	req, err := http.NewRequest("GET", feed.URL, nil)
	if err != nil {
		return
	}

	if feed.APIKey != "" {
		req.Header.Set("Authorization", feed.APIKey)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var mispData struct {
		Threats []ThreatIntel `json:"threats"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&mispData); err != nil {
		return
	}

	tim.processThreatData(mispData.Threats, feed.Name)
}

// updateOTXFeed updates Open Threat Exchange (OTX) feed
func (tim *ThreatIntelManager) updateOTXFeed(feed ThreatFeed) {
	client := &http.Client{Timeout: 30 * time.Second}
	
	req, err := http.NewRequest("GET", feed.URL, nil)
	if err != nil {
		return
	}

	if feed.APIKey != "" {
		req.Header.Set("X-OTX-API-KEY", feed.APIKey)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var otxData struct {
		Indicators []ThreatIntel `json:"indicators"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&otxData); err != nil {
		return
	}

	tim.processThreatData(otxData.Indicators, feed.Name)
}

// updateVirusTotalFeed updates VirusTotal feed
func (tim *ThreatIntelManager) updateVirusTotalFeed(feed ThreatFeed) {
	client := &http.Client{Timeout: 30 * time.Second}
	
	req, err := http.NewRequest("GET", feed.URL, nil)
	if err != nil {
		return
	}

	if feed.APIKey != "" {
		req.Header.Set("x-apikey", feed.APIKey)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var vtData struct {
		Data []ThreatIntel `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&vtData); err != nil {
		return
	}

	tim.processThreatData(vtData.Data, feed.Name)
}

// updateCustomFeed updates custom threat feed
func (tim *ThreatIntelManager) updateCustomFeed(feed ThreatFeed) {
	client := &http.Client{Timeout: 30 * time.Second}
	
	req, err := http.NewRequest("GET", feed.URL, nil)
	if err != nil {
		return
	}

	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var customData struct {
		Threats []ThreatIntel `json:"threats"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&customData); err != nil {
		return
	}

	tim.processThreatData(customData.Threats, feed.Name)
}

// processThreatData processes threat data from feeds
func (tim *ThreatIntelManager) processThreatData(threats []ThreatIntel, source string) {
	for _, threat := range threats {
		// Update source and timestamp
		threat.Source = source
		threat.UpdatedAt = time.Now()

		// Check if threat already exists
		if existing, exists := tim.indicators[threat.ID]; exists {
			// Update existing threat
			if threat.UpdatedAt.After(existing.UpdatedAt) {
				tim.indicators[threat.ID] = threat
			}
		} else {
			// Add new threat
			tim.indicators[threat.ID] = threat
		}

		// Add to cache
		tim.cache[threat.ID] = threat
	}
}

// CheckIndicator checks if an indicator matches threat intelligence
func (tim *ThreatIntelManager) CheckIndicator(indicatorType, value string) (ThreatIntel, bool) {
	// Check cache first
	for _, threat := range tim.cache {
		if threat.Indicator.Type == indicatorType && 
		   threat.Indicator.Value == value && 
		   threat.Indicator.Active &&
		   !threat.ExpiresAt.Before(time.Now()) {
			return threat, true
		}
	}

	// Check full indicators
	for _, threat := range tim.indicators {
		if threat.Indicator.Type == indicatorType && 
		   threat.Indicator.Value == value && 
		   threat.Indicator.Active &&
		   !threat.ExpiresAt.Before(time.Now()) {
			return threat, true
		}
	}

	return ThreatIntel{}, false
}

// GetActiveThreats returns all active threats
func (tim *ThreatIntelManager) GetActiveThreats() []ThreatIntel {
	var activeThreats []ThreatIntel
	
	for _, threat := range tim.indicators {
		if threat.Indicator.Active && !threat.ExpiresAt.Before(time.Now()) {
			activeThreats = append(activeThreats, threat)
		}
	}

	return activeThreats
}

// GetThreatsByType returns threats by type
func (tim *ThreatIntelManager) GetThreatsByType(threatType string) []ThreatIntel {
	var threats []ThreatIntel
	
	for _, threat := range tim.indicators {
		if threat.Type == threatType && threat.Indicator.Active {
			threats = append(threats, threat)
		}
	}

	return threats
}

// GetThreatsBySeverity returns threats by severity
func (tim *ThreatIntelManager) GetThreatsBySeverity(severity string) []ThreatIntel {
	var threats []ThreatIntel
	
	for _, threat := range tim.indicators {
		if threat.Severity == severity && threat.Indicator.Active {
			threats = append(threats, threat)
		}
	}

	return threats
}

// AddCustomThreat adds a custom threat indicator
func (tim *ThreatIntelManager) AddCustomThreat(threat ThreatIntel) error {
	threat.ID = fmt.Sprintf("custom-%d", time.Now().UnixNano())
	threat.Source = "custom"
	threat.CreatedAt = time.Now()
	threat.UpdatedAt = time.Now()
	
	tim.indicators[threat.ID] = threat
	tim.cache[threat.ID] = threat
	
	return tim.saveIndicators()
}

// RemoveThreat removes a threat indicator
func (tim *ThreatIntelManager) RemoveThreat(threatID string) error {
	delete(tim.indicators, threatID)
	delete(tim.cache, threatID)
	
	return tim.saveIndicators()
}

// UpdateThreat updates an existing threat
func (tim *ThreatIntelManager) UpdateThreat(threat ThreatIntel) error {
	threat.UpdatedAt = time.Now()
	
	if _, exists := tim.indicators[threat.ID]; exists {
		tim.indicators[threat.ID] = threat
		tim.cache[threat.ID] = threat
		return tim.saveIndicators()
	}
	
	return fmt.Errorf("threat not found: %s", threat.ID)
}

// loadIndicators loads threat indicators from storage
func (tim *ThreatIntelManager) loadIndicators() error {
	// This would load from database or file
	// Simplified implementation
	return nil
}

// saveIndicators saves threat indicators to storage
func (tim *ThreatIntelManager) saveIndicators() error {
	// This would save to database or file
	// Simplified implementation
	return nil
}

// GetStatus returns threat intelligence status
func (tim *ThreatIntelManager) GetStatus() map[string]interface{} {
	return map[string]interface{}{
		"enabled":           tim.config.Enabled,
		"is_running":        tim.isRunning,
		"feeds_count":       len(tim.config.Feeds),
		"indicators_count":   len(tim.indicators),
		"cache_size":        len(tim.cache),
		"last_update":       time.Now().Format(time.RFC3339),
		"update_interval":    tim.config.UpdateInterval.String(),
	}
}

// CreateDefaultConfig creates default threat intelligence configuration
func CreateDefaultConfig() ThreatIntelConfig {
	return ThreatIntelConfig{
		Enabled: true,
		Feeds: []ThreatFeed{
			{
				Name:     "MISP Community",
				URL:      "https://misp.example.org/attributes/json",
				Type:     "misp",
				Format:   "json",
				Enabled:  false, // Requires API key
				Priority: 8,
			},
			{
				Name:     "AlienVault OTX",
				URL:      "https://otx.alienvault.com/api/v1/indicators",
				Type:     "otx",
				Format:   "json",
				Enabled:  false, // Requires API key
				Priority: 7,
			},
			{
				Name:     "VirusTotal",
				URL:      "https://www.virustotal.com/vtapi/v2/ip-addresses/recent",
				Type:     "virustotal",
				Format:   "json",
				Enabled:  false, // Requires API key
				Priority: 9,
			},
		},
		UpdateInterval: 1 * time.Hour,
		CacheTimeout:   24 * time.Hour,
		RetryAttempts:  3,
		RetryDelay:    5 * time.Minute,
	}
}

// ==================== ENHANCED THREAT INTELLIGENCE METHODS ====================

// IOC types for enhanced functionality
type IOCType int

const (
	IOCTypeDomain IOCType = iota
	IOCTypeIP
	IOCTypeHash
	IOCTypeURL
	IOCTypeEmail
	IOCTypeFile
)

// CheckIOC checks if an indicator is malicious (enhanced version)
func (tim *ThreatIntelManager) CheckIOC(indicator string, iocType IOCType) (bool, float64, []ThreatIndicator) {
	// Convert to old format for compatibility
	var indicators []ThreatIndicator
	
	for key, intel := range tim.indicators {
		if key == indicator {
			// Convert to ThreatIndicator format
			indicator := ThreatIndicator{
				Type:   tim.getIOCTypeName(iocType),
				Value:  intel.Indicator.Value,
				Tags:   intel.Indicator.Tags,
				Active: intel.Active,
			}
			indicators = append(indicators, indicator)
			
			// Calculate confidence based on severity
			confidence := 0.5
			if intel.Severity == "high" {
				confidence = 0.9
			} else if intel.Severity == "medium" {
				confidence = 0.7
			} else if intel.Severity == "low" {
				confidence = 0.4
			}
			
			return intel.Active, confidence, indicators
		}
	}
	
	return false, 0.0, nil
}

// getIOCTypeName converts IOC type to string
func (tim *ThreatIntelManager) getIOCTypeName(iocType IOCType) string {
	switch iocType {
	case IOCTypeDomain:
		return "domain"
	case IOCTypeIP:
		return "ip"
	case IOCTypeHash:
		return "hash"
	case IOCTypeURL:
		return "url"
	case IOCTypeEmail:
		return "email"
	case IOCTypeFile:
		return "file"
	default:
		return "unknown"
	}
}

// GetStatistics returns threat intelligence statistics
func (tim *ThreatIntelManager) GetStatistics() map[string]interface{} {
	stats := map[string]interface{}{
		"total_indicators": len(tim.indicators),
		"active_indicators": tim.getActiveIndicatorCount(),
		"feeds_count":      len(tim.config.Feeds),
		"feeds_enabled":    tim.getEnabledFeedCount(),
		"last_update":      tim.getLastUpdateTime(),
		"is_running":       tim.isRunning,
	}
	return stats
}

// getActiveIndicatorCount returns number of active indicators
func (tim *ThreatIntelManager) getActiveIndicatorCount() int {
	count := 0
	for _, intel := range tim.indicators {
		if intel.Active {
			count++
		}
	}
	return count
}

// getEnabledFeedCount returns number of enabled feeds
func (tim *ThreatIntelManager) getEnabledFeedCount() int {
	count := 0
	for _, feed := range tim.config.Feeds {
		if feed.Enabled {
			count++
		}
	}
	return count
}

// getLastUpdateTime returns the last update time (placeholder)
func (tim *ThreatIntelManager) getLastUpdateTime() time.Time {
	// In a real implementation, this would track the last successful update
	return time.Now()
}

// GetTopMaliciousIOCs returns top N most malicious IOCs
func (tim *ThreatIntelManager) GetTopMaliciousIOCs(limit int) []ThreatIndicator {
	var indicators []ThreatIndicator
	
	// Convert indicators to ThreatIndicator format
	for _, intel := range tim.indicators {
		if intel.Active {
			indicator := ThreatIndicator{
				Type:   intel.Indicator.Type,
				Value:  intel.Indicator.Value,
				Tags:   intel.Indicator.Tags,
				Active: intel.Active,
			}
			indicators = append(indicators, indicator)
		}
	}
	
	// Sort by severity (simplified - would use confidence in real implementation)
	if len(indicators) > limit {
		indicators = indicators[:limit]
	}
	
	return indicators
}

// SearchIOCs searches IOCs by various criteria
func (tim *ThreatIntelManager) SearchIOCs(query string, iocType IOCType, severity string, source string) []ThreatIndicator {
	var results []ThreatIndicator
	typeStr := tim.getIOCTypeName(iocType)
	
	for _, intel := range tim.indicators {
		if !intel.Active {
			continue
		}
		
		// Filter by type
		if iocType != -1 && intel.Indicator.Type != typeStr {
			continue
		}
		
		// Filter by severity
		if severity != "" && intel.Severity != severity {
			continue
		}
		
		// Filter by source
		if source != "" && intel.Source != source {
			continue
		}
		
		// Search in value and tags
		if query != "" {
			match := false
			if strings.Contains(strings.ToLower(intel.Indicator.Value), strings.ToLower(query)) {
				match = true
			}
			for _, tag := range intel.Indicator.Tags {
				if strings.Contains(strings.ToLower(tag), strings.ToLower(query)) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		
		indicator := ThreatIndicator{
			Type:   intel.Indicator.Type,
			Value:  intel.Indicator.Value,
			Tags:   intel.Indicator.Tags,
			Active: intel.Active,
		}
		results = append(results, indicator)
	}
	
	return results
}

// ExportIOCs exports IOCs in various formats
func (tim *ThreatIntelManager) ExportIOCs(format string) ([]byte, error) {
	var indicators []ThreatIndicator
	
	// Convert to ThreatIndicator format
	for _, intel := range tim.indicators {
		if intel.Active {
			indicator := ThreatIndicator{
				Type:   intel.Indicator.Type,
				Value:  intel.Indicator.Value,
				Tags:   intel.Indicator.Tags,
				Active: intel.Active,
			}
			indicators = append(indicators, indicator)
		}
	}
	
	switch strings.ToLower(format) {
	case "json":
		return json.MarshalIndent(indicators, "", "  ")
	case "csv":
		return tim.exportToCSV(indicators)
	case "stix":
		return tim.exportToSTIX(indicators)
	default:
		return nil, fmt.Errorf("unsupported export format: %s", format)
	}
}

// exportToCSV exports indicators to CSV format
func (tim *ThreatIntelManager) exportToCSV(indicators []ThreatIndicator) ([]byte, error) {
	var lines []string
	lines = append(lines, "Type,Value,Tags,Active")
	
	for _, indicator := range indicators {
		tags := strings.Join(indicator.Tags, ";")
		line := fmt.Sprintf("%s,%s,%s,%t", indicator.Type, indicator.Value, tags, indicator.Active)
		lines = append(lines, line)
	}
	
	return []byte(strings.Join(lines, "\n")), nil
}

// exportToSTIX exports indicators to STIX format (simplified)
func (tim *ThreatIntelManager) exportToSTIX(indicators []ThreatIndicator) ([]byte, error) {
	// Simplified STIX export
	stix := map[string]interface{}{
		"type": "bundle",
		"id":   fmt.Sprintf("bundle--%s", time.Now().Format("20060102150405")),
		"objects": []map[string]interface{}{},
	}
	
	for _, indicator := range indicators {
		obj := map[string]interface{}{
			"type":    tim.getSTIXObjectType(indicator.Type),
			"id":      fmt.Sprintf("%s--%s", tim.getSTIXObjectType(indicator.Type), indicator.Value),
			"created": time.Now().Format(time.RFC3339),
			"modified": time.Now().Format(time.RFC3339),
			"pattern": fmt.Sprintf("[%s:value = '%s']", tim.getSTIXPatternType(indicator.Type), indicator.Value),
			"labels":  []string{"malicious-activity"},
		}
		stix["objects"] = append(stix["objects"].([]map[string]interface{}), obj)
	}
	
	return json.MarshalIndent(stix, "", "  ")
}

// getSTIXObjectType maps indicator type to STIX object type
func (tim *ThreatIntelManager) getSTIXObjectType(indicatorType string) string {
	switch indicatorType {
	case "domain":
		return "domain-name"
	case "ip":
		return "ipv4-addr"
	case "hash":
		return "file"
	case "url":
		return "url"
	case "email":
		return "email-addr"
	default:
		return "indicator"
	}
}

// getSTIXPatternType maps indicator type to STIX pattern type
func (tim *ThreatIntelManager) getSTIXPatternType(indicatorType string) string {
	switch indicatorType {
	case "domain":
		return "domain-name"
	case "ip":
		return "ipv4-addr"
	case "hash":
		return "file"
	case "url":
		return "url"
	case "email":
		return "email-addr"
	default:
		return "indicator"
	}
}

// EnrichIOC enriches an IOC with additional information
func (tim *ThreatIntelManager) EnrichIOC(indicator ThreatIndicator) (ThreatIndicator, error) {
	// In a real implementation, this would query external sources
	// For now, return the indicator unchanged
	return indicator, nil
}
