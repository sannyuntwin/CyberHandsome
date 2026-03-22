package main

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// EvidenceType represents different types of evidence
type EvidenceType string

const (
	EvidenceTypeProcess    EvidenceType = "process"
	EvidenceTypeFile       EvidenceType = "file"
	EvidenceTypeNetwork    EvidenceType = "network"
	EvidenceTypeMemory     EvidenceType = "memory"
	EvidenceTypeRegistry   EvidenceType = "registry"
	EvidenceTypeLog        EvidenceType = "log"
	EvidenceTypeSystem     EvidenceType = "system"
	EvidenceTypeBrowser    EvidenceType = "browser"
	EvidenceTypeEmail      EvidenceType = "email"
)

// InvestigationStatus represents investigation status
type InvestigationStatus string

const (
	StatusNew        InvestigationStatus = "new"
	StatusActive     InvestigationStatus = "active"
	StatusSuspended  InvestigationStatus = "suspended"
	StatusClosed     InvestigationStatus = "closed"
	StatusArchived   InvestigationStatus = "archived"
)

// Priority represents investigation priority
type Priority string

const (
	PriorityLow      Priority = "low"
	PriorityMedium   Priority = "medium"
	PriorityHigh     Priority = "high"
	PriorityCritical Priority = "critical"
)

// ForensicsEvidence represents a piece of forensic evidence
type ForensicsEvidence struct {
	ID              string                 `json:"id" bson:"_id"`
	Type            EvidenceType           `json:"type"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	DeviceID        string                 `json:"device_id"`
	FilePath        string                 `json:"file_path"`
	FileSize        int64                  `json:"file_size"`
	FileHash        string                 `json:"file_hash"`
	CreatedAt       time.Time              `json:"created_at"`
	ModifiedAt      time.Time              `json:"modified_at"`
	AccessedAt      time.Time              `json:"accessed_at"`
	CollectedAt     time.Time              `json:"collected_at"`
	CollectedBy     string                 `json:"collected_by"`
	Hashes          map[string]string      `json:"hashes"` // MD5, SHA1, SHA256
	Metadata        map[string]interface{} `json:"metadata"`
	Tags            []string               `json:"tags"`
	ChainOfCustody  []CustodyEntry         `json:"chain_of_custody"`
	IsDeleted       bool                   `json:"is_deleted"`
	IsEncrypted     bool                   `json:"is_encrypted"`
	IsCompressed    bool                   `json:"is_compressed"`
	ParentID        string                 `json:"parent_id,omitempty"`
	ChildIDs        []string               `json:"child_ids,omitempty"`
}

// CustodyEntry represents an entry in the chain of custody
type CustodyEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	Action      string    `json:"action"`
	PerformedBy string    `json:"performed_by"`
	Location    string    `json:"location"`
	Description string    `json:"description"`
	Signature   string    `json:"signature"`
}

// Investigation represents a forensic investigation
type Investigation struct {
	ID              string                 `json:"id" bson:"_id"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Status          InvestigationStatus    `json:"status"`
	Priority        Priority               `json:"priority"`
	CaseNumber      string                 `json:"case_number"`
	AssignedTo      string                 `json:"assigned_to"`
	CreatedBy       string                 `json:"created_by"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	ClosedAt        *time.Time             `json:"closed_at,omitempty"`
	Evidence        []string               `json:"evidence"` // Evidence IDs
	Timeline        []TimelineEvent        `json:"timeline"`
	Findings        []Finding              `json:"findings"`
	Recommendations []Recommendation       `json:"recommendations"`
	Notes           []InvestigationNote    `json:"notes"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"` // "public", "internal", "confidential", "secret"
	RelatedCases    []string               `json:"related_cases"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// TimelineEvent represents an event in the investigation timeline
type TimelineEvent struct {
	ID          string                 `json:"id"`
	Timestamp   time.Time              `json:"timestamp"`
	Type        string                 `json:"type"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Source      string                 `json:"source"`
	EvidenceID  string                 `json:"evidence_id,omitempty"`
	Severity    string                 `json:"severity"`
	Confidence  float64                `json:"confidence"`
	Metadata    map[string]interface{} `json:"metadata"`
}

// Finding represents a finding from the investigation
type Finding struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Confidence  float64                `json:"confidence"`
	Evidence    []string               `json:"evidence"` // Evidence IDs
	Timestamp   time.Time              `json:"timestamp"`
	Status      string                 `json:"status"` // "new", "confirmed", "false_positive"
	Metadata    map[string]interface{} `json:"metadata"`
}

// Recommendation represents a recommendation from the investigation
type Recommendation struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"` // "immediate", "short_term", "long_term"
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Priority    string    `json:"priority"`
	Status      string    `json:"status"` // "pending", "in_progress", "completed"
	DueDate     *time.Time `json:"due_date,omitempty"`
	AssignedTo  string    `json:"assigned_to"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// InvestigationNote represents a note in the investigation
type InvestigationNote struct {
	ID        string    `json:"id"`
	Content   string    `json:"content"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Type      string    `json:"type"` // "note", "observation", "hypothesis"
}

// ForensicsManager manages forensics and investigation operations
type ForensicsManager struct {
	investigations  map[string]*Investigation
	evidence        map[string]*ForensicsEvidence
	activeCases     map[string]bool
	logger          *logrus.Logger
	mu              sync.RWMutex
	db              *Database
	alertSystem     *RealTimeAlertingSystem
	isRunning       bool
	stopChan        chan struct{}
	cleanupTicker   *time.Ticker
}

// NewForensicsManager creates a new forensics manager
func NewForensicsManager(db *Database, alertSystem *RealTimeAlertingSystem) *ForensicsManager {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &ForensicsManager{
		investigations: make(map[string]*Investigation),
		evidence:       make(map[string]*ForensicsEvidence),
		activeCases:    make(map[string]bool),
		logger:         logger,
		db:             db,
		alertSystem:    alertSystem,
		stopChan:       make(chan struct{}),
	}
}

// Start starts the forensics manager
func (fm *ForensicsManager) Start() error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if fm.isRunning {
		return fmt.Errorf("forensics manager is already running")
	}

	// Load investigations from database
	if err := fm.loadInvestigationsFromDatabase(); err != nil {
		fm.logger.Errorf("Failed to load investigations: %v", err)
	}

	// Load evidence from database
	if err := fm.loadEvidenceFromDatabase(); err != nil {
		fm.logger.Errorf("Failed to load evidence: %v", err)
	}

	fm.isRunning = true
	go fm.cleanupLoop()

	fm.logger.Info("Forensics manager started")
	return nil
}

// Stop stops the forensics manager
func (fm *ForensicsManager) Stop() {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if !fm.isRunning {
		return
	}

	close(fm.stopChan)
	if fm.cleanupTicker != nil {
		fm.cleanupTicker.Stop()
	}
	fm.isRunning = false
	fm.logger.Info("Forensics manager stopped")
}

// CreateInvestigation creates a new investigation
func (fm *ForensicsManager) CreateInvestigation(investigation *Investigation) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	investigation.ID = fmt.Sprintf("inv_%d", time.Now().UnixNano())
	investigation.CreatedAt = time.Now()
	investigation.UpdatedAt = time.Now()
	investigation.Status = StatusNew

	fm.investigations[investigation.ID] = investigation
	fm.activeCases[investigation.ID] = true

	// Save to database
	collection := fm.db.database.Collection("investigations")
	_, err := collection.InsertOne(context.Background(), investigation)
	if err != nil {
		return fmt.Errorf("failed to save investigation: %v", err)
	}

	// Create alert for new investigation
	alert := &RealTimeAlert{
		ID:          fmt.Sprintf("forensics-%d", time.Now().Unix()),
		Timestamp:   time.Now(),
		Type:        TypeSystem,
		Severity:    SeverityMedium,
		Title:       "Forensics Investigation Created",
		Description: fmt.Sprintf("Investigation '%s' has been created", investigation.Title),
		DeviceID:    "system", // Use system as DeviceID since investigation doesn't have DeviceID
		Status:      "open",
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	fm.alertSystem.CreateAlert(alert)

	fm.logger.Infof("Created investigation: %s", investigation.ID)
	return nil
}

// UpdateInvestigation updates an existing investigation
func (fm *ForensicsManager) UpdateInvestigation(investigationID string, investigation *Investigation) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if _, exists := fm.investigations[investigationID]; !exists {
		return fmt.Errorf("investigation not found: %s", investigationID)
	}

	investigation.ID = investigationID
	investigation.UpdatedAt = time.Now()
	fm.investigations[investigationID] = investigation

	// Update in database
	collection := fm.db.database.Collection("investigations")
	filter := map[string]interface{}{"_id": investigationID}
	update := map[string]interface{}{"$set": investigation}
	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		return fmt.Errorf("failed to update investigation: %v", err)
	}

	fm.logger.Infof("Updated investigation: %s", investigationID)
	return nil
}

// CloseInvestigation closes an investigation
func (fm *ForensicsManager) CloseInvestigation(investigationID string, reason string) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	investigation, exists := fm.investigations[investigationID]
	if !exists {
		return fmt.Errorf("investigation not found: %s", investigationID)
	}

	investigation.Status = StatusClosed
	now := time.Now()
	investigation.ClosedAt = &now
	investigation.UpdatedAt = now

	delete(fm.activeCases, investigationID)

	// Update in database
	collection := fm.db.database.Collection("investigations")
	filter := map[string]interface{}{"_id": investigationID}
	update := map[string]interface{}{"$set": map[string]interface{}{
		"status":     StatusClosed,
		"closed_at":  now,
		"updated_at": now,
	}}
	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		return fmt.Errorf("failed to close investigation: %v", err)
	}

	// Create alert for closed investigation
	alert := &RealTimeAlert{
		ID:          fmt.Sprintf("forensics-close-%d", time.Now().Unix()),
		Timestamp:   time.Now(),
		Type:        TypeSystem,
		Severity:    SeverityLow,
		Title:       "Forensics Investigation Closed",
		Description: fmt.Sprintf("Investigation '%s' has been closed: %s", investigation.Title, reason),
		DeviceID:    "system",
		Status:      "open",
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	fm.alertSystem.CreateAlert(alert)

	fm.logger.Infof("Closed investigation: %s", investigationID)
	return nil
}

// AddEvidence adds evidence to an investigation
func (fm *ForensicsManager) AddEvidence(evidence *ForensicsEvidence, investigationID string) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	evidence.ID = fmt.Sprintf("evidence_%d", time.Now().UnixNano())
	evidence.CollectedAt = time.Now()
	evidence.ChainOfCustody = []CustodyEntry{
		{
			Timestamp:   time.Now(),
			Action:      "collected",
			PerformedBy: evidence.CollectedBy,
			Location:    evidence.FilePath,
			Description: "Evidence collected during investigation",
		},
	}

	fm.evidence[evidence.ID] = evidence

	// Add to investigation
	if investigation, exists := fm.investigations[investigationID]; exists {
		investigation.Evidence = append(investigation.Evidence, evidence.ID)
		investigation.UpdatedAt = time.Now()
	}

	// Save evidence to database
	collection := fm.db.database.Collection("forensics_evidence")
	_, err := collection.InsertOne(context.Background(), evidence)
	if err != nil {
		return fmt.Errorf("failed to save evidence: %v", err)
	}

	fm.logger.Infof("Added evidence: %s to investigation: %s", evidence.ID, investigationID)
	return nil
}

// CreateTimeline creates a timeline for an investigation
func (fm *ForensicsManager) CreateTimeline(investigationID string) ([]TimelineEvent, error) {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	investigation, exists := fm.investigations[investigationID]
	if !exists {
		return nil, fmt.Errorf("investigation not found: %s", investigationID)
	}

	var timeline []TimelineEvent

	// Add evidence events to timeline
	for _, evidenceID := range investigation.Evidence {
		if evidence, exists := fm.evidence[evidenceID]; exists {
			event := TimelineEvent{
				ID:          fmt.Sprintf("event_%d", time.Now().UnixNano()),
				Timestamp:   evidence.CreatedAt,
				Type:        "evidence_created",
				Title:       fmt.Sprintf("Evidence Created: %s", evidence.Name),
				Description: evidence.Description,
				Source:      "forensics",
				EvidenceID:  evidenceID,
				Severity:    "medium",
				Confidence:  1.0,
			}
			timeline = append(timeline, event)
		}
	}

	// Add existing timeline events
	timeline = append(timeline, investigation.Timeline...)

	// Sort timeline by timestamp
	sort.Slice(timeline, func(i, j int) bool {
		return timeline[i].Timestamp.Before(timeline[j].Timestamp)
	})

	return timeline, nil
}

// AnalyzeEvidence performs automated analysis on evidence
func (fm *ForensicsManager) AnalyzeEvidence(evidenceID string) (*AnalysisResult, error) {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	evidence, exists := fm.evidence[evidenceID]
	if !exists {
		return nil, fmt.Errorf("evidence not found: %s", evidenceID)
	}

	result := &AnalysisResult{
		EvidenceID: evidenceID,
		AnalyzedAt: time.Now(),
		Findings:   []string{},
		RiskScore:  0.0,
		Recommendations: []string{},
	}

	// Analyze based on evidence type
	switch evidence.Type {
	case EvidenceTypeFile:
		result = fm.analyzeFileEvidence(evidence, result)
	case EvidenceTypeProcess:
		result = fm.analyzeProcessEvidence(evidence, result)
	case EvidenceTypeNetwork:
		result = fm.analyzeNetworkEvidence(evidence, result)
	}

	return result, nil
}

// AnalysisResult represents the result of evidence analysis
type AnalysisResult struct {
	EvidenceID     string    `json:"evidence_id"`
	AnalyzedAt     time.Time `json:"analyzed_at"`
	Findings       []string  `json:"findings"`
	RiskScore      float64   `json:"risk_score"`
	Recommendations []string  `json:"recommendations"`
}

func (fm *ForensicsManager) analyzeFileEvidence(evidence *ForensicsEvidence, result *AnalysisResult) *AnalysisResult {
	// Check file extensions
	ext := strings.ToLower(filepath.Ext(evidence.FilePath))
	suspiciousExtensions := []string{".exe", ".bat", ".cmd", ".scr", ".vbs", ".js", ".jar"}
	
	for _, suspiciousExt := range suspiciousExtensions {
		if ext == suspiciousExt {
			result.Findings = append(result.Findings, fmt.Sprintf("Suspicious file extension: %s", ext))
			result.RiskScore += 0.3
		}
	}

	// Check file size
	if evidence.FileSize > 100*1024*1024 { // > 100MB
		result.Findings = append(result.Findings, "Large file size detected")
		result.RiskScore += 0.2
	}

	// Check if file is in suspicious location
	suspiciousPaths := []string{"temp", "downloads", "desktop", "appdata"}
	for _, suspiciousPath := range suspiciousPaths {
		if strings.Contains(strings.ToLower(evidence.FilePath), suspiciousPath) {
			result.Findings = append(result.Findings, fmt.Sprintf("File in suspicious location: %s", suspiciousPath))
			result.RiskScore += 0.2
		}
	}

	// Add recommendations
	if result.RiskScore > 0.5 {
		result.Recommendations = append(result.Recommendations, "Review file content and origin")
		result.Recommendations = append(result.Recommendations, "Check file against malware databases")
	}

	return result
}

func (fm *ForensicsManager) analyzeProcessEvidence(evidence *ForensicsEvidence, result *AnalysisResult) *AnalysisResult {
	// Analyze process evidence
	result.Findings = append(result.Findings, "Process evidence detected")
	result.RiskScore += 0.1
	
	return result
}

func (fm *ForensicsManager) analyzeNetworkEvidence(evidence *ForensicsEvidence, result *AnalysisResult) *AnalysisResult {
	// Analyze network evidence
	result.Findings = append(result.Findings, "Network evidence detected")
	result.RiskScore += 0.1
	
	return result
}

// GenerateReport generates a comprehensive investigation report
func (fm *ForensicsManager) GenerateReport(investigationID string) (*InvestigationReport, error) {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	investigation, exists := fm.investigations[investigationID]
	if !exists {
		return nil, fmt.Errorf("investigation not found: %s", investigationID)
	}

	report := &InvestigationReport{
		InvestigationID: investigationID,
		GeneratedAt:     time.Now(),
		GeneratedBy:     "system",
		ExecutiveSummary: fm.generateExecutiveSummary(investigation),
		Timeline:        investigation.Timeline,
		EvidenceSummary: fm.generateEvidenceSummary(investigation),
		Findings:        investigation.Findings,
		Recommendations: investigation.Recommendations,
		RiskAssessment:  fm.generateRiskAssessment(investigation),
	}

	return report, nil
}

// InvestigationReport represents a comprehensive investigation report
type InvestigationReport struct {
	InvestigationID   string                 `json:"investigation_id"`
	GeneratedAt       time.Time              `json:"generated_at"`
	GeneratedBy       string                 `json:"generated_by"`
	ExecutiveSummary  string                 `json:"executive_summary"`
	Timeline          []TimelineEvent        `json:"timeline"`
	EvidenceSummary   EvidenceSummary        `json:"evidence_summary"`
	Findings          []Finding              `json:"findings"`
	Recommendations   []Recommendation       `json:"recommendations"`
	RiskAssessment    RiskAssessment         `json:"risk_assessment"`
}

// EvidenceSummary represents a summary of collected evidence
type EvidenceSummary struct {
	TotalEvidence      int                    `json:"total_evidence"`
	EvidenceByType     map[EvidenceType]int   `json:"evidence_by_type"`
	EvidenceByDevice   map[string]int         `json:"evidence_by_device"`
	CollectedDateRange DateRange             `json:"collected_date_range"`
	HashAnalysis       map[string]int         `json:"hash_analysis"`
}

// RiskAssessment represents a risk assessment
type RiskAssessment struct {
	OverallRisk    string  `json:"overall_risk"`
	RiskScore      float64 `json:"risk_score"`
	RiskFactors    []string `json:"risk_factors"`
	Mitigation     []string `json:"mitigation"`
}

// DateRange represents a date range
type DateRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (fm *ForensicsManager) generateExecutiveSummary(investigation *Investigation) string {
	return fmt.Sprintf("Investigation '%s' (Case: %s) was opened on %s and is currently %s. "+
		"The investigation has collected %d pieces of evidence and identified %d findings. "+
		"Priority level: %s", investigation.Title, investigation.CaseNumber, 
		investigation.CreatedAt.Format("2006-01-02"), investigation.Status,
		len(investigation.Evidence), len(investigation.Findings), investigation.Priority)
}

func (fm *ForensicsManager) generateEvidenceSummary(investigation *Investigation) EvidenceSummary {
	summary := EvidenceSummary{
		TotalEvidence:    len(investigation.Evidence),
		EvidenceByType:   make(map[EvidenceType]int),
		EvidenceByDevice: make(map[string]int),
		HashAnalysis:     make(map[string]int),
	}

	var earliest, latest time.Time
	first := true

	for _, evidenceID := range investigation.Evidence {
		if evidence, exists := fm.evidence[evidenceID]; exists {
			summary.EvidenceByType[evidence.Type]++
			summary.EvidenceByDevice[evidence.DeviceID]++

			if first {
				earliest = evidence.CollectedAt
				latest = evidence.CollectedAt
				first = false
			} else {
				if evidence.CollectedAt.Before(earliest) {
					earliest = evidence.CollectedAt
				}
				if evidence.CollectedAt.After(latest) {
					latest = evidence.CollectedAt
				}
			}

			// Hash analysis
			if evidence.FileHash != "" {
				summary.HashAnalysis["hashed"]++
			} else {
				summary.HashAnalysis["unhashed"]++
			}
		}
	}

	if !first {
		summary.CollectedDateRange = DateRange{Start: earliest, End: latest}
	}

	return summary
}

func (fm *ForensicsManager) generateRiskAssessment(investigation *Investigation) RiskAssessment {
	assessment := RiskAssessment{
		RiskFactors: []string{},
		Mitigation:  []string{},
	}

	riskScore := 0.0

	// Calculate risk based on findings
	for _, finding := range investigation.Findings {
		switch finding.Severity {
		case "critical":
			riskScore += 0.4
		case "high":
			riskScore += 0.3
		case "medium":
			riskScore += 0.2
		case "low":
			riskScore += 0.1
		}
	}

	// Determine overall risk
	if riskScore >= 0.8 {
		assessment.OverallRisk = "critical"
	} else if riskScore >= 0.6 {
		assessment.OverallRisk = "high"
	} else if riskScore >= 0.4 {
		assessment.OverallRisk = "medium"
	} else {
		assessment.OverallRisk = "low"
	}

	assessment.RiskScore = riskScore

	// Add risk factors
	if len(investigation.Evidence) > 50 {
		assessment.RiskFactors = append(assessment.RiskFactors, "Large volume of evidence")
	}
	if len(investigation.Findings) > 10 {
		assessment.RiskFactors = append(assessment.RiskFactors, "Multiple findings identified")
	}

	// Add mitigation recommendations
	assessment.Mitigation = append(assessment.Mitigation, "Implement continuous monitoring")
	assessment.Mitigation = append(assessment.Mitigation, "Enhance security controls")

	return assessment
}

// cleanupLoop runs periodic cleanup tasks
func (fm *ForensicsManager) cleanupLoop() {
	fm.cleanupTicker = time.NewTicker(24 * time.Hour)
	defer fm.cleanupTicker.Stop()

	for {
		select {
		case <-fm.cleanupTicker.C:
			fm.performCleanup()
		case <-fm.stopChan:
			return
		}
	}
}

func (fm *ForensicsManager) performCleanup() {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	// Archive old closed investigations
	cutoff := time.Now().AddDate(0, -6, 0) // 6 months ago
	for id, investigation := range fm.investigations {
		if investigation.Status == StatusClosed && investigation.UpdatedAt.Before(cutoff) {
			investigation.Status = StatusArchived
			delete(fm.activeCases, id)
			fm.logger.Infof("Archived old investigation: %s", id)
		}
	}
}

// Database loading methods (simplified)

func (fm *ForensicsManager) loadInvestigationsFromDatabase() error {
	// Implementation would load investigations from MongoDB
	return nil
}

func (fm *ForensicsManager) loadEvidenceFromDatabase() error {
	// Implementation would load evidence from MongoDB
	return nil
}

// API methods

func (fm *ForensicsManager) GetInvestigations() []*Investigation {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	investigations := make([]*Investigation, 0, len(fm.investigations))
	for _, investigation := range fm.investigations {
		investigations = append(investigations, investigation)
	}
	return investigations
}

func (fm *ForensicsManager) GetInvestigation(id string) (*Investigation, error) {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	investigation, exists := fm.investigations[id]
	if !exists {
		return nil, fmt.Errorf("investigation not found: %s", id)
	}
	return investigation, nil
}

func (fm *ForensicsManager) GetEvidence() []*ForensicsEvidence {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	evidence := make([]*ForensicsEvidence, 0, len(fm.evidence))
	for _, e := range fm.evidence {
		evidence = append(evidence, e)
	}
	return evidence
}

func (fm *ForensicsManager) GetActiveCases() map[string]bool {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	return fm.activeCases
}
