package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// ComplianceStandard represents different compliance standards
type ComplianceStandard string

const (
	StandardGDPR    ComplianceStandard = "gdpr"
	StandardHIPAA   ComplianceStandard = "hipaa"
	StandardSOX     ComplianceStandard = "sox"
	StandardPCIDSS  ComplianceStandard = "pci_dss"
	StandardNIST    ComplianceStandard = "nist"
	StandardISO27001 ComplianceStandard = "iso_27001"
	StandardCCPA    ComplianceStandard = "ccpa"
)

// ReportType represents different report types
type ReportType string

const (
	ReportTypeDaily      ReportType = "daily"
	ReportTypeWeekly     ReportType = "weekly"
	ReportTypeMonthly    ReportType = "monthly"
	ReportTypeQuarterly  ReportType = "quarterly"
	ReportTypeAnnual     ReportType = "annual"
	ReportTypeOnDemand   ReportType = "on_demand"
)

// ReportStatus represents report generation status
type ReportStatus string

const (
	StatusPending    ReportStatus = "pending"
	StatusGenerating ReportStatus = "generating"
	StatusCompleted  ReportStatus = "completed"
	StatusFailed     ReportStatus = "failed"
	StatusScheduled  ReportStatus = "scheduled"
)

// ComplianceReport represents a compliance report
type ComplianceReport struct {
	ID              string                 `json:"id" bson:"_id"`
	TenantID        string                 `json:"tenant_id"`
	Standard        ComplianceStandard     `json:"standard"`
	Type            ReportType             `json:"type"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Status          ReportStatus           `json:"status"`
	Period          ReportPeriod           `json:"period"`
	GeneratedAt     time.Time              `json:"generated_at"`
	GeneratedBy     string                 `json:"generated_by"`
	CompletedAt     *time.Time             `json:"completed_at,omitempty"`
	FileURL         string                 `json:"file_url,omitempty"`
	FileSize        int64                  `json:"file_size,omitempty"`
	FileHash        string                 `json:"file_hash,omitempty"`
	Content         ReportContent          `json:"content"`
	ComplianceScore float64               `json:"compliance_score,omitempty"`
	Metadata        map[string]interface{} `json:"metadata"`
	ScheduledFor    *time.Time             `json:"scheduled_for,omitempty"`
	Recipients      []string               `json:"recipients"`
	Errors          []string               `json:"errors,omitempty"`
}

// ReportPeriod represents the reporting period
type ReportPeriod struct {
	StartDate time.Time `json:"start_date"`
	EndDate   time.Time `json:"end_date"`
}

// ReportContent represents the content of a compliance report
type ReportContent struct {
	Summary            ReportSummary            `json:"summary"`
	Findings           []ComplianceFinding      `json:"findings"`
	Metrics            map[string]interface{}   `json:"metrics"`
	Recommendations    []Recommendation         `json:"recommendations"`
	Evidence           []EvidenceReference      `json:"evidence"`
	RiskAssessment     RiskAssessment           `json:"risk_assessment"`
	ComplianceScore    float64                  `json:"compliance_score"`
	ControlAssessment  map[string]ControlStatus `json:"control_assessment"`
}

// ReportSummary represents a high-level summary
type ReportSummary struct {
	TotalControls      int     `json:"total_controls"`
	CompliantControls  int     `json:"compliant_controls"`
	NonCompliantControls int   `json:"non_compliant_controls"`
	PartialCompliantControls int `json:"partial_compliant_controls"`
	OverallScore      float64 `json:"overall_score"`
	KeyFindings        []string `json:"key_findings"`
	RiskLevel         string  `json:"risk_level"`
}

// ComplianceFinding represents a compliance finding
type ComplianceFinding struct {
	ID              string                 `json:"id"`
	ControlID       string                 `json:"control_id"`
	ControlTitle    string                 `json:"control_title"`
	Status          string                 `json:"status"` // "compliant", "non_compliant", "partial", "not_assessed"
	Severity        string                 `json:"severity"`
	Description     string                 `json:"description"`
	Evidence        []string               `json:"evidence"`
	Recommendations []string               `json:"recommendations"`
	DueDate         *time.Time             `json:"due_date,omitempty"`
	AssignedTo      string                 `json:"assigned_to,omitempty"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// EvidenceReference represents a reference to evidence
type EvidenceReference struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	URL         string    `json:"url"`
	CollectedAt time.Time `json:"collected_at"`
}

// ControlStatus represents the status of a control
type ControlStatus struct {
	Status       string    `json:"status"`
	LastAssessed time.Time `json:"last_assessed"`
	Score        float64   `json:"score"`
	Evidence     []string  `json:"evidence"`
	Notes        string    `json:"notes"`
}

// ComplianceTemplate represents a report template
type ComplianceTemplate struct {
	ID          string                 `json:"id" bson:"_id"`
	Standard    ComplianceStandard     `json:"standard"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Controls    []ComplianceControl    `json:"controls"`
	Metrics     []ComplianceMetric     `json:"metrics"`
	Sections    []ReportSection        `json:"sections"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	Version     string                 `json:"version"`
}

// ComplianceControl represents a compliance control
type ComplianceControl struct {
	ID          string                 `json:"id"`
	Number      string                 `json:"number"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Category    string                 `json:"category"`
	Type        string                 `json:"type"` // "preventive", "detective", "corrective"
	Frequency   string                 `json:"frequency"`
	Automatable bool                   `json:"automatable"`
	Evidence    []EvidenceRequirement  `json:"evidence"`
	Metadata    map[string]interface{} `json:"metadata"`
}

// EvidenceRequirement represents required evidence for a control
type EvidenceRequirement struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
	Sources     []string `json:"sources"`
}

// ComplianceMetric represents a compliance metric
type ComplianceMetric struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Unit        string  `json:"unit"`
	Target      float64 `json:"target"`
	Threshold   float64 `json:"threshold"`
}

// ReportSection represents a section in a report
type ReportSection struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Order       int                    `json:"order"`
	Required    bool                   `json:"required"`
	Template    string                 `json:"template"`
	Metadata    map[string]interface{} `json:"metadata"`
}

// ComplianceSchedule represents a scheduled report
type ComplianceSchedule struct {
	ID          string                 `json:"id" bson:"_id"`
	TenantID    string                 `json:"tenant_id"`
	Standard    ComplianceStandard     `json:"standard"`
	Type        ReportType             `json:"type"`
	Frequency   string                 `json:"frequency"` // "daily", "weekly", "monthly", "quarterly", "annual"
	NextRun     time.Time              `json:"next_run"`
	LastRun     *time.Time             `json:"last_run,omitempty"`
	Enabled     bool                   `json:"enabled"`
	Recipients  []string               `json:"recipients"`
	Settings    ScheduleSettings       `json:"settings"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// ScheduleSettings represents schedule settings
type ScheduleSettings struct {
	TimeZone      string    `json:"time_zone"`
	RunTime       string    `json:"run_time"` // HH:MM format
	DayOfWeek     int       `json:"day_of_week"` // 0-6, Sunday=0
	DayOfMonth    int       `json:"day_of_month"` // 1-31
	Month         int       `json:"month"` // 1-12
	AutoApprove   bool      `json:"auto_approve"`
	NotifyOnFail  bool      `json:"notify_on_fail"`
	RetentionDays int       `json:"retention_days"`
}

// ComplianceReportingManager manages compliance reporting
type ComplianceReportingManager struct {
	reports     map[string]*ComplianceReport
	templates   map[string]*ComplianceTemplate
	schedules   map[string]*ComplianceSchedule
	logger      *logrus.Logger
	mu          sync.RWMutex
	db          *Database
	alertSystem *RealTimeAlertingSystem
	isRunning   bool
	stopChan    chan struct{}
	scheduler   *time.Ticker
}

// NewComplianceReportingManager creates a new compliance reporting manager
func NewComplianceReportingManager(db *Database, alertSystem *RealTimeAlertingSystem) *ComplianceReportingManager {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &ComplianceReportingManager{
		reports:     make(map[string]*ComplianceReport),
		templates:   make(map[string]*ComplianceTemplate),
		schedules:   make(map[string]*ComplianceSchedule),
		logger:      logger,
		db:          db,
		alertSystem: alertSystem,
		stopChan:    make(chan struct{}),
	}
}

// Start starts the compliance reporting manager
func (crm *ComplianceReportingManager) Start() error {
	crm.mu.Lock()
	defer crm.mu.Unlock()

	if crm.isRunning {
		return fmt.Errorf("compliance reporting manager is already running")
	}

	// Load templates from database
	if err := crm.loadTemplatesFromDatabase(); err != nil {
		crm.logger.Errorf("Failed to load templates: %v", err)
	}

	// Load schedules from database
	if err := crm.loadSchedulesFromDatabase(); err != nil {
		crm.logger.Errorf("Failed to load schedules: %v", err)
	}

	// Load reports from database
	if err := crm.loadReportsFromDatabase(); err != nil {
		crm.logger.Errorf("Failed to load reports: %v", err)
	}

	crm.isRunning = true
	go crm.schedulerLoop()

	crm.logger.Info("Compliance reporting manager started")
	return nil
}

// Stop stops the compliance reporting manager
func (crm *ComplianceReportingManager) Stop() {
	crm.mu.Lock()
	defer crm.mu.Unlock()

	if !crm.isRunning {
		return
	}

	close(crm.stopChan)
	if crm.scheduler != nil {
		crm.scheduler.Stop()
	}
	crm.isRunning = false
	crm.logger.Info("Compliance reporting manager stopped")
}

// CreateReport creates a new compliance report
func (crm *ComplianceReportingManager) CreateReport(report *ComplianceReport) error {
	crm.mu.Lock()
	defer crm.mu.Unlock()

	report.ID = fmt.Sprintf("report_%d", time.Now().UnixNano())
	report.GeneratedAt = time.Now()
	report.Status = StatusPending

	crm.reports[report.ID] = report

	// Save to database
	collection := crm.db.database.Collection("compliance_reports")
	_, err := collection.InsertOne(context.Background(), report)
	if err != nil {
		return fmt.Errorf("failed to save report: %v", err)
	}

	// Generate report asynchronously
	go crm.generateReport(report.ID)

	crm.logger.Infof("Created compliance report: %s", report.ID)
	return nil
}

// generateReport generates the actual report content
func (crm *ComplianceReportingManager) generateReport(reportID string) {
	crm.mu.Lock()
	report, exists := crm.reports[reportID]
	if !exists {
		crm.mu.Unlock()
		return
	}
	report.Status = StatusGenerating
	crm.mu.Unlock()

	// Get template for the standard
	template, err := crm.getTemplateForStandard(report.Standard)
	if err != nil {
		crm.handleReportError(reportID, fmt.Sprintf("Template not found: %v", err))
		return
	}

	// Generate report content
	content, err := crm.generateReportContent(report, template)
	if err != nil {
		crm.handleReportError(reportID, fmt.Sprintf("Failed to generate content: %v", err))
		return
	}

	// Update report with generated content
	crm.mu.Lock()
	defer crm.mu.Unlock()

	report.Content = content
	report.Status = StatusCompleted
	now := time.Now()
	report.CompletedAt = &now
	report.ComplianceScore = content.ComplianceScore

	// Save to database
	collection := crm.db.database.Collection("compliance_reports")
	filter := map[string]interface{}{"_id": reportID}
	update := map[string]interface{}{"$set": report}
	collection.UpdateOne(context.Background(), filter, update)

	// Send notifications
	crm.sendReportNotifications(report)

	crm.logger.Infof("Generated compliance report: %s", reportID)
}

// generateReportContent generates the content for a report
func (crm *ComplianceReportingManager) generateReportContent(report *ComplianceReport, template *ComplianceTemplate) (ReportContent, error) {
	content := ReportContent{
		Findings:          []ComplianceFinding{},
		Metrics:           make(map[string]interface{}),
		Recommendations:  []Recommendation{},
		Evidence:          []EvidenceReference{},
		ControlAssessment: make(map[string]ControlStatus),
	}

	// Generate findings for each control
	for _, control := range template.Controls {
		finding := crm.assessControl(control, report.Period)
		content.Findings = append(content.Findings, finding)
		content.ControlAssessment[control.ID] = ControlStatus{
			Status:       finding.Status,
			LastAssessed: time.Now(),
			Score:        crm.calculateControlScore(finding),
		}
	}

	// Generate summary
	content.Summary = crm.generateSummary(content.Findings)

	// Calculate overall compliance score
	content.ComplianceScore = crm.calculateComplianceScore(content.Findings)

	// Generate risk assessment
	content.RiskAssessment = crm.generateRiskAssessment(content.Findings)

	// Generate metrics
	content.Metrics = crm.generateMetrics(content.Findings)

	return content, nil
}

// assessControl assesses a single control
func (crm *ComplianceReportingManager) assessControl(control ComplianceControl, period ReportPeriod) ComplianceFinding {
	// Simulate control assessment
	status := "compliant"
	severity := "low"
	description := "Control is operating effectively"

	// Randomly generate different statuses for demonstration
	rand := time.Now().UnixNano() % 100
	if rand < 20 {
		status = "non_compliant"
		severity = "high"
		description = "Control requires immediate attention"
	} else if rand < 40 {
		status = "partial"
		severity = "medium"
		description = "Control is partially implemented"
	}

	return ComplianceFinding{
		ID:           fmt.Sprintf("finding_%d", time.Now().UnixNano()),
		ControlID:    control.ID,
		ControlTitle: control.Title,
		Status:       status,
		Severity:     severity,
		Description:  description,
		Evidence:     []string{},
		Recommendations: []string{
			"Review control implementation",
			"Update documentation",
		},
	}
}

// calculateControlScore calculates a score for a control
func (crm *ComplianceReportingManager) calculateControlScore(finding ComplianceFinding) float64 {
	switch finding.Status {
	case "compliant":
		return 1.0
	case "partial":
		return 0.5
	case "non_compliant":
		return 0.0
	default:
		return 0.0
	}
}

// generateSummary generates a summary of findings
func (crm *ComplianceReportingManager) generateSummary(findings []ComplianceFinding) ReportSummary {
	summary := ReportSummary{
		TotalControls: len(findings),
	}

	for _, finding := range findings {
		switch finding.Status {
		case "compliant":
			summary.CompliantControls++
		case "non_compliant":
			summary.NonCompliantControls++
		case "partial":
			summary.PartialCompliantControls++
		}
	}

	summary.OverallScore = float64(summary.CompliantControls) / float64(summary.TotalControls) * 100

	// Determine risk level
	if summary.NonCompliantControls > 0 {
		summary.RiskLevel = "high"
	} else if summary.PartialCompliantControls > 0 {
		summary.RiskLevel = "medium"
	} else {
		summary.RiskLevel = "low"
	}

	return summary
}

// calculateComplianceScore calculates overall compliance score
func (crm *ComplianceReportingManager) calculateComplianceScore(findings []ComplianceFinding) float64 {
	if len(findings) == 0 {
		return 0.0
	}

	totalScore := 0.0
	for _, finding := range findings {
		totalScore += crm.calculateControlScore(finding)
	}

	return totalScore / float64(len(findings))
}

// generateRiskAssessment generates risk assessment
func (crm *ComplianceReportingManager) generateRiskAssessment(findings []ComplianceFinding) RiskAssessment {
	assessment := RiskAssessment{
		RiskFactors: []string{},
		Mitigation:  []string{},
	}

	highRiskCount := 0
	for _, finding := range findings {
		if finding.Severity == "high" {
			highRiskCount++
		}
	}

	if highRiskCount > 5 {
		assessment.OverallRisk = "critical"
		assessment.RiskScore = 0.8
	} else if highRiskCount > 2 {
		assessment.OverallRisk = "high"
		assessment.RiskScore = 0.6
	} else if highRiskCount > 0 {
		assessment.OverallRisk = "medium"
		assessment.RiskScore = 0.4
	} else {
		assessment.OverallRisk = "low"
		assessment.RiskScore = 0.2
	}

	assessment.Mitigation = append(assessment.Mitigation, "Implement continuous monitoring")
	assessment.Mitigation = append(assessment.Mitigation, "Regular compliance reviews")

	return assessment
}

// generateMetrics generates compliance metrics
func (crm *ComplianceReportingManager) generateMetrics(findings []ComplianceFinding) map[string]interface{} {
	metrics := make(map[string]interface{})

	metrics["total_findings"] = len(findings)
	metrics["compliance_percentage"] = crm.calculateComplianceScore(findings) * 100

	severityCounts := make(map[string]int)
	for _, finding := range findings {
		severityCounts[finding.Severity]++
	}
	metrics["findings_by_severity"] = severityCounts

	statusCounts := make(map[string]int)
	for _, finding := range findings {
		statusCounts[finding.Status]++
	}
	metrics["findings_by_status"] = statusCounts

	return metrics
}

// CreateSchedule creates a new scheduled report
func (crm *ComplianceReportingManager) CreateSchedule(schedule *ComplianceSchedule) error {
	crm.mu.Lock()
	defer crm.mu.Unlock()

	schedule.ID = fmt.Sprintf("schedule_%d", time.Now().UnixNano())
	schedule.CreatedAt = time.Now()
	schedule.UpdatedAt = time.Now()

	// Calculate next run time
	schedule.NextRun = crm.calculateNextRun(schedule)

	crm.schedules[schedule.ID] = schedule

	// Save to database
	collection := crm.db.database.Collection("compliance_schedules")
	_, err := collection.InsertOne(context.Background(), schedule)
	if err != nil {
		return fmt.Errorf("failed to save schedule: %v", err)
	}

	crm.logger.Infof("Created compliance schedule: %s", schedule.ID)
	return nil
}

// calculateNextRun calculates the next run time for a schedule
func (crm *ComplianceReportingManager) calculateNextRun(schedule *ComplianceSchedule) time.Time {
	now := time.Now()

	switch schedule.Frequency {
	case "daily":
		return now.AddDate(0, 0, 1)
	case "weekly":
		return now.AddDate(0, 0, 7)
	case "monthly":
		return now.AddDate(0, 1, 0)
	case "quarterly":
		return now.AddDate(0, 3, 0)
	case "annual":
		return now.AddDate(1, 0, 0)
	default:
		return now.AddDate(0, 0, 1)
	}
}

// schedulerLoop runs the scheduler loop
func (crm *ComplianceReportingManager) schedulerLoop() {
	crm.scheduler = time.NewTicker(1 * time.Hour)
	defer crm.scheduler.Stop()

	for {
		select {
		case <-crm.scheduler.C:
			crm.checkAndRunScheduledReports()
		case <-crm.stopChan:
			return
		}
	}
}

// checkAndRunScheduledReports checks for and runs scheduled reports
func (crm *ComplianceReportingManager) checkAndRunScheduledReports() {
	crm.mu.RLock()
	schedules := make([]*ComplianceSchedule, 0, len(crm.schedules))
	for _, schedule := range crm.schedules {
		if schedule.Enabled && time.Now().After(schedule.NextRun) {
			schedules = append(schedules, schedule)
		}
	}
	crm.mu.RUnlock()

	for _, schedule := range schedules {
		crm.runScheduledReport(schedule)
	}
}

// runScheduledReport runs a scheduled report
func (crm *ComplianceReportingManager) runScheduledReport(schedule *ComplianceSchedule) {
	// Create report
	period := ReportPeriod{
		StartDate: time.Now().AddDate(0, 0, -30), // Last 30 days
		EndDate:   time.Now(),
	}

	report := &ComplianceReport{
		TenantID:    schedule.TenantID,
		Standard:    schedule.Standard,
		Type:        schedule.Type,
		Title:       fmt.Sprintf("%s %s Report", schedule.Standard, schedule.Type),
		Description: fmt.Sprintf("Automated %s compliance report", schedule.Standard),
		Period:      period,
		GeneratedBy: "system",
		Recipients:  schedule.Recipients,
	}

	if err := crm.CreateReport(report); err != nil {
		crm.logger.Errorf("Failed to run scheduled report: %v", err)
		return
	}

	// Update schedule
	crm.mu.Lock()
	defer crm.mu.Unlock()
	
	if s, exists := crm.schedules[schedule.ID]; exists {
		now := time.Now()
		s.LastRun = &now
		s.NextRun = crm.calculateNextRun(s)
		s.UpdatedAt = now

		// Save to database
		collection := crm.db.database.Collection("compliance_schedules")
		filter := map[string]interface{}{"_id": schedule.ID}
		update := map[string]interface{}{"$set": s}
		collection.UpdateOne(context.Background(), filter, update)
	}
}

// handleReportError handles report generation errors
func (crm *ComplianceReportingManager) handleReportError(reportID, errorMsg string) {
	crm.mu.Lock()
	defer crm.mu.Unlock()

	if report, exists := crm.reports[reportID]; exists {
		report.Status = StatusFailed
		report.Errors = append(report.Errors, errorMsg)

		// Save to database
		collection := crm.db.database.Collection("compliance_reports")
		filter := map[string]interface{}{"_id": reportID}
		update := map[string]interface{}{"$set": report}
		collection.UpdateOne(context.Background(), filter, update)
	}

	crm.logger.Errorf("Report generation failed: %s - %s", reportID, errorMsg)
}

// sendReportNotifications sends notifications for completed reports
func (crm *ComplianceReportingManager) sendReportNotifications(report *ComplianceReport) {
	// Create alert for completed report
	alert := &RealTimeAlert{
		ID:          fmt.Sprintf("compliance-%d", time.Now().Unix()),
		Timestamp:   time.Now(),
		Type:        TypeSystem,
		Severity:    SeverityLow,
		Title:       "Compliance Report Generated",
		Description: fmt.Sprintf("%s report for %s has been generated", report.Standard, report.Type),
		Status:      "open",
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	crm.alertSystem.CreateAlert(alert)

	// TODO: Send email notifications to recipients
}

// Helper methods

func (crm *ComplianceReportingManager) getTemplateForStandard(standard ComplianceStandard) (*ComplianceTemplate, error) {
	// For demonstration, return a mock template
	template := &ComplianceTemplate{
		ID:          fmt.Sprintf("template_%s", standard),
		Standard:    standard,
		Name:        fmt.Sprintf("%s Template", standard),
		Description: fmt.Sprintf("Template for %s compliance", standard),
		Controls:    []ComplianceControl{},
		Metrics:     []ComplianceMetric{},
		Sections:    []ReportSection{},
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		Version:     "1.0",
	}

	// Add standard-specific controls
	switch standard {
	case StandardGDPR:
		template.Controls = []ComplianceControl{
			{ID: "gdpr_1", Number: "Art.32", Title: "Security of processing", Description: "Security measures for data protection"},
			{ID: "gdpr_2", Number: "Art.33", Title: "Notification of personal data breach", Description: "Breach notification requirements"},
		}
	case StandardHIPAA:
		template.Controls = []ComplianceControl{
			{ID: "hipaa_1", Number: "164.306", Title: "Security standards", Description: "Administrative safeguards"},
			{ID: "hipaa_2", Number: "164.312", Title: "Technical safeguards", Description: "Access control and audit controls"},
		}
	}

	return template, nil
}

// Database loading methods (simplified)

func (crm *ComplianceReportingManager) loadTemplatesFromDatabase() error {
	// Implementation would load templates from MongoDB
	return nil
}

func (crm *ComplianceReportingManager) loadSchedulesFromDatabase() error {
	// Implementation would load schedules from MongoDB
	return nil
}

func (crm *ComplianceReportingManager) loadReportsFromDatabase() error {
	// Implementation would load reports from MongoDB
	return nil
}

// API methods

func (crm *ComplianceReportingManager) GetReports() []*ComplianceReport {
	crm.mu.RLock()
	defer crm.mu.RUnlock()

	reports := make([]*ComplianceReport, 0, len(crm.reports))
	for _, report := range crm.reports {
		reports = append(reports, report)
	}
	return reports
}

func (crm *ComplianceReportingManager) GetSchedules() []*ComplianceSchedule {
	crm.mu.RLock()
	defer crm.mu.RUnlock()

	schedules := make([]*ComplianceSchedule, 0, len(crm.schedules))
	for _, schedule := range crm.schedules {
		schedules = append(schedules, schedule)
	}
	return schedules
}

func (crm *ComplianceReportingManager) GetTemplates() []*ComplianceTemplate {
	crm.mu.RLock()
	defer crm.mu.RUnlock()

	templates := make([]*ComplianceTemplate, 0, len(crm.templates))
	for _, template := range crm.templates {
		templates = append(templates, template)
	}
	return templates
}
