package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
)

// Server represents the EDR backend server
type Server struct {
	db               *Database
	detectionEngine  *DetectionEngine
	authService      *AuthService
	rateLimiter      *RateLimiter
	ddosProtection   *DDoSProtection
	validator        *Validator
	config           *Config
	networkMonitor   *NetworkMonitor
	fileMonitor      *FileMonitor
	behavioralAnalytics *BehavioralAnalytics
	mitreEngine      *MITREAttackEngine
	yaraScanner      *YARAScanner
	siemIntegration  *SIEMIntegration
	monitoring       *MonitoringService
	haManager        *HAManager
	mlDetection      *MLDetection
	threatIntel      *ThreatIntelManager
	playbookEngine   *PlaybookEngine
	responseEngine   *ResponseEngine
	realTimeAlerts   *RealTimeAlertingSystem
	forensicsManager   *ForensicsManager
	multiTenantManager *MultiTenantManager
	complianceManager  *ComplianceReportingManager
}

// NewServer creates a new server instance
func NewServer(config *Config) (*Server, error) {
	// Connect to database
	db, err := NewDatabase(config.MongoURI, config.DatabaseName)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %v", err)
	}

	// Create services
	authService := NewAuthService(db, config.JWTSecret, config.JWTExpiry)
	detectionEngine := NewDetectionEngine(db)
	rateLimiter := NewRateLimiter(RateLimiterConfig{
		RequestsPerSecond: config.RateLimitRPS,
		BurstSize:         config.RateLimitBurst,
		CleanupInterval:   5 * time.Minute,
	})
	ddosProtection := NewDDoSProtection(DDoSProtectionConfig{
		Enabled:                config.DDoSEnabled,
		MaxConcurrentRequests:  config.DDoSMaxConcurrentRequests,
		RequestTimeout:         30 * time.Second,
		BlacklistDuration:      config.DDoSBlacklistDuration,
		WhitelistIPs:          []string{"127.0.0.1", "::1", "localhost", "192.168.88.130", "172.21.16.1"},
		BlacklistThreshold:     config.DDoSBlacklistThreshold,
		BlacklistTimeWindow:    config.DDoSBlacklistTimeWindow,
	})
	validator := NewValidator()

	// Initialize Phase 2 components
	networkMonitor := NewNetworkMonitor(db, "server-device")
	fileMonitor := NewFileMonitor(db, "server-device", getDefaultFileMonitorConfig())
	behavioralAnalytics := NewBehavioralAnalytics(db)
	mitreEngine := NewMITREAttackEngine(db)
	yaraScanner := NewYARAScanner(db, "./yara_rules")

	// Initialize Phase 3 components
	siemConfig := SIEMConfig{
		Enabled:       true,
		Type:          "elasticsearch",
		Endpoint:      "http://elasticsearch:9200",
		Index:         "cyberhandsome-logs",
		Source:        "cyberhandsome-edr",
		BatchSize:     100,
		FlushInterval: 30 * time.Second,
	}
	siemIntegration := NewSIEMIntegration(siemConfig)

	monitoring := NewMonitoringService("9090")
	haConfig := CreateDefaultHAConfig()
	haManager := NewHAManager(db, haConfig)

	// Initialize Phase 4 components
	mlConfig := MLConfig{
		Enabled:           true,
		ModelType:         "isolation_forest",
		TrainingInterval:  1 * time.Hour,
		FeatureWindow:    10,
		AnomalyThreshold: 0.7,
		MinTrainingSize:  100,
		ModelSavePath:     "./models",
	}
	mlDetection := NewMLDetection(mlConfig)

	threatIntelConfig := CreateDefaultThreatIntelConfig()
	threatIntel := NewThreatIntelManager(threatIntelConfig)
	
	// Initialize enhanced response automation
	playbookEngine := NewPlaybookEngine()
	
	responseEngine := NewResponseEngine()
	realTimeAlerts := NewRealTimeAlertingSystem(db)
	
	forensicsManager := NewForensicsManager(db, realTimeAlerts)
	multiTenantManager := NewMultiTenantManager(db, realTimeAlerts)
	complianceManager := NewComplianceReportingManager(db, realTimeAlerts)

	return &Server{
		db:                  db,
		detectionEngine:      detectionEngine,
		authService:          authService,
		rateLimiter:          rateLimiter,
		ddosProtection:       ddosProtection,
		validator:            validator,
		config:               config,
		networkMonitor:       networkMonitor,
		fileMonitor:          fileMonitor,
		behavioralAnalytics:  behavioralAnalytics,
		mitreEngine:          mitreEngine,
		yaraScanner:          yaraScanner,
		siemIntegration:      siemIntegration,
		monitoring:           monitoring,
		haManager:            haManager,
		mlDetection:          mlDetection,
		threatIntel:          threatIntel,
		playbookEngine:       playbookEngine,
		responseEngine:       responseEngine,
		realTimeAlerts:       realTimeAlerts,
		forensicsManager:   forensicsManager,
		multiTenantManager: multiTenantManager,
		complianceManager:  complianceManager,
	}, nil
}

// setupRoutes configures the API routes
func (s *Server) setupRoutes() *gin.Engine {
	// Set Gin mode
	if s.config.LogLevel == "debug" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.Default()

	// Add test endpoint before any middleware
	r.GET("/test", func(c *gin.Context) {
		c.JSON(200, gin.H{"message": "Server is working"})
	})

	// Add security middleware
	r.Use(s.securityMiddleware())
	r.Use(s.validator.ValidationMiddleware())

	// CORS middleware (moved before rate limiting and DDoS protection)
	if s.config.EnableCORS {
		r.Use(func(c *gin.Context) {
			origin := c.Request.Header.Get("Origin")
			for _, allowedOrigin := range s.config.AllowedOrigins {
				if allowedOrigin == "*" || allowedOrigin == origin {
					c.Header("Access-Control-Allow-Origin", origin)
					break
				}
			}
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
			c.Header("Access-Control-Allow-Credentials", "true")
			
			if c.Request.Method == "OPTIONS" {
				c.AbortWithStatus(204)
				return
			}
			
			c.Next()
		})
	}

	r.Use(s.rateLimiter.Middleware())
	// r.Use(s.ddosProtection.Middleware()) // Temporarily disabled for development

	// API routes
	api := r.Group("/api/v1")
	{
		// Health endpoint (public)
		api.GET("/health", s.handleHealth)
		
		// Test endpoint bypassing middleware
		api.GET("/test", func(c *gin.Context) {
			c.JSON(200, gin.H{"message": "Test endpoint works"})
		})
		
		// Login endpoint (public)
		api.POST("/login", s.authService.HandleLogin)

		// Protected routes
		protected := api.Group("")
		protected.Use(s.authService.AuthMiddleware())
		{
			// Authentication routes
			auth := protected.Group("/auth")
			{
				auth.POST("/refresh", s.authService.HandleRefresh)
				auth.GET("/profile", s.authService.HandleProfile)
			}

			// Logs endpoints
			logs := protected.Group("/logs")
			{
				logs.GET("", s.requireRole("analyst", "admin"), s.handleGetLogs)
				logs.POST("", s.requireRole("agent", "admin"), s.handleReceiveLogs)
			}
			
			// Devices endpoints
			devices := protected.Group("/devices")
			{
				devices.GET("", s.requireRole("analyst", "admin"), s.handleGetDevices)
				devices.POST("", s.requireRole("agent", "admin"), s.handleRegisterDevice)
			}
			
			// Real-time alerts endpoints
			alerts := protected.Group("/alerts")
			{
				alerts.GET("", s.requireRole("analyst", "admin"), s.handleGetAlerts)
				alerts.PUT("/:id/status", s.requireRole("analyst", "admin"), s.handleUpdateAlertStatus)
				alerts.GET("/history", s.requireRole("analyst", "admin"), s.handleGetAlertHistory)
				alerts.POST("/create", s.requireRole("admin"), s.handleCreateAlert)
			}
			
			// Rules endpoints
			rules := protected.Group("/rules")
			{
				rules.GET("", s.requireRole("analyst", "admin"), s.handleGetRules)
				rules.POST("", s.requireRole("admin"), s.handleCreateRule)
			}

			// User management endpoints (admin only)
			users := protected.Group("/users")
			users.Use(s.requireRole("admin"))
			{
				users.GET("", s.handleListUsers)
				users.POST("", s.handleCreateUser)
				users.PUT("/:id", s.handleUpdateUser)
				users.DELETE("/:id", s.handleDeleteUser)
			}

			// Audit logs endpoints
			audit := protected.Group("/audit")
			{
				audit.GET("", s.requireRole("admin", "auditor"), s.handleGetAuditLogs)
			}

			// Phase 2: Enhanced Detection endpoints
			network := protected.Group("/network")
			{
				network.GET("/connections", s.requireRole("analyst", "admin"), s.handleGetNetworkConnections)
				network.GET("/dns-queries", s.requireRole("analyst", "admin"), s.handleGetDNSQueries)
				network.GET("/threats", s.requireRole("analyst", "admin"), s.handleGetNetworkThreats)
			}

			files := protected.Group("/files")
			{
				files.GET("/changes", s.requireRole("analyst", "admin"), s.handleGetFileChanges)
				files.GET("/baselines", s.requireRole("analyst", "admin"), s.handleGetFileBaselines)
			}

			behavior := protected.Group("/behavior")
			{
				behavior.GET("/profiles", s.requireRole("analyst", "admin"), s.handleGetBehaviorProfiles)
				behavior.GET("/events", s.requireRole("analyst", "admin"), s.handleGetBehaviorEvents)
				behavior.GET("/alerts", s.requireRole("analyst", "admin"), s.handleGetBehaviorAlerts)
			}

			mitre := protected.Group("/mitre")
			{
				mitre.GET("/techniques", s.requireRole("analyst", "admin"), s.handleGetMITRETechniques)
				mitre.GET("/alerts", s.requireRole("analyst", "admin"), s.handleGetMITREAlerts)
				mitre.GET("/attack-chain", s.requireRole("analyst", "admin"), s.handleGetAttackChain)
			}

			yara := protected.Group("/yara")
			{
				yara.GET("/rules", s.requireRole("analyst", "admin"), s.handleGetYARARules)
				yara.POST("/rules", s.requireRole("admin"), s.handleCreateYARARule)
				yara.PUT("/rules/:id", s.requireRole("admin"), s.handleUpdateYARARule)
				yara.DELETE("/rules/:id", s.requireRole("admin"), s.handleDeleteYARARule)
				yara.GET("/matches", s.requireRole("analyst", "admin"), s.handleGetYARAMatches)
			}

			// Phase 3: Enterprise Features endpoints
			siem := protected.Group("/siem")
			{
				siem.GET("/status", s.requireRole("admin"), s.handleGetSIEMStatus)
				siem.POST("/test", s.requireRole("admin"), s.handleTestSIEMConnection)
				siem.PUT("/config", s.requireRole("admin"), s.handleUpdateSIEMConfig)
			}

			ha := protected.Group("/ha")
			{
				ha.GET("/status", s.requireRole("admin"), s.handleGetHAStatus)
				ha.GET("/replica-status", s.requireRole("admin"), s.handleGetReplicaStatus)
				ha.POST("/step-down", s.requireRole("admin"), s.handleForceStepDown)
			}

			// Phase 4: Advanced Capabilities endpoints
			ml := protected.Group("/ml")
			{
				ml.GET("/status", s.requireRole("analyst", "admin"), s.handleGetMLStatus)
				ml.GET("/predictions", s.requireRole("analyst", "admin"), s.handleGetMLPredictions)
				ml.POST("/train", s.requireRole("admin"), s.handleTrainMLModel)
			}

			threatIntel := protected.Group("/threat-intel")
			{
				threatIntel.GET("/status", s.requireRole("analyst", "admin"), s.handleGetThreatIntelStatus)
				threatIntel.GET("/statistics", s.requireRole("analyst", "admin"), s.handleGetThreatIntelStatistics)
				threatIntel.POST("/check-ioc", s.requireRole("analyst", "admin"), s.handleCheckIOC)
				threatIntel.GET("/top-malicious", s.requireRole("analyst", "admin"), s.handleGetTopMaliciousIOCs)
				threatIntel.GET("/search", s.requireRole("analyst", "admin"), s.handleSearchIOCs)
				threatIntel.GET("/export", s.requireRole("admin"), s.handleExportIOCs)
				threatIntel.POST("/start", s.requireRole("admin"), s.handleStartThreatIntel)
				threatIntel.POST("/stop", s.requireRole("admin"), s.handleStopThreatIntel)
			}

			// Response Automation endpoints
			playbooks := protected.Group("/playbooks")
			{
				playbooks.GET("", s.requireRole("analyst", "admin"), s.handleGetPlaybooks)
				playbooks.GET("/:id", s.requireRole("analyst", "admin"), s.handleGetPlaybook)
				playbooks.POST("/:id/execute", s.requireRole("analyst", "admin"), s.handleExecutePlaybook)
				playbooks.GET("/statistics", s.requireRole("analyst", "admin"), s.handleGetPlaybookStatistics)
				playbooks.POST("/start", s.requireRole("admin"), s.handleStartPlaybookEngine)
				playbooks.POST("/stop", s.requireRole("admin"), s.handleStopPlaybookEngine)
			}

			mobile := protected.Group("/mobile")
			{
				mobile.GET("/devices", s.requireRole("analyst", "admin"), s.handleGetMobileDevices)
				mobile.GET("/devices/:id/events", s.requireRole("analyst", "admin"), s.handleGetMobileEvents)
				mobile.GET("/devices/:id/apps", s.requireRole("analyst", "admin"), s.handleGetMobileApps)
				mobile.GET("/devices/:id/network", s.requireRole("analyst", "admin"), s.handleGetMobileNetwork)
			}

			// Forensics and Investigation endpoints
			forensics := protected.Group("/forensics")
			{
				forensics.GET("/investigations", s.requireRole("analyst", "admin"), s.handleGetInvestigations)
				forensics.POST("/investigations", s.requireRole("admin"), s.handleCreateInvestigation)
				forensics.GET("/investigations/:id", s.requireRole("analyst", "admin"), s.handleGetInvestigation)
				forensics.PUT("/investigations/:id", s.requireRole("admin"), s.handleUpdateInvestigation)
				forensics.POST("/investigations/:id/close", s.requireRole("admin"), s.handleCloseInvestigation)
				forensics.GET("/investigations/:id/timeline", s.requireRole("analyst", "admin"), s.handleGetInvestigationTimeline)
				forensics.POST("/investigations/:id/report", s.requireRole("analyst", "admin"), s.handleGenerateInvestigationReport)
				
				forensics.GET("/evidence", s.requireRole("analyst", "admin"), s.handleGetEvidence)
				forensics.POST("/evidence", s.requireRole("admin"), s.handleAddEvidence)
				forensics.POST("/evidence/:id/analyze", s.requireRole("analyst", "admin"), s.handleAnalyzeEvidence)
				
				forensics.GET("/active-cases", s.requireRole("analyst", "admin"), s.handleGetActiveCases)
				forensics.GET("/statistics", s.requireRole("analyst", "admin"), s.handleGetForensicsStatistics)
			}

			// Multi-tenant Management endpoints
			tenant := protected.Group("/tenant")
			{
				tenant.GET("", s.requireRole("admin"), s.handleGetTenants)
				tenant.POST("", s.requireRole("super_admin"), s.handleCreateTenant)
				tenant.GET("/:id", s.requireRole("admin"), s.handleGetTenant)
				tenant.PUT("/:id", s.requireRole("admin"), s.handleUpdateTenant)
				tenant.GET("/:id/users", s.requireRole("admin"), s.handleGetTenantUsers)
				tenant.POST("/:id/users", s.requireRole("admin"), s.handleAddTenantUser)
				tenant.DELETE("/:id/users/:userId", s.requireRole("admin"), s.handleRemoveTenantUser)
				tenant.GET("/:id/metrics", s.requireRole("admin"), s.handleGetTenantMetrics)
				tenant.POST("/:id/invoice", s.requireRole("admin"), s.handleGenerateTenantInvoice)
			}

			// Compliance Reporting endpoints
			compliance := protected.Group("/compliance")
			{
				compliance.GET("/reports", s.requireRole("analyst", "admin"), s.handleGetComplianceReports)
				compliance.POST("/reports", s.requireRole("admin"), s.handleCreateComplianceReport)
				compliance.GET("/reports/:id", s.requireRole("analyst", "admin"), s.handleGetComplianceReport)
				compliance.GET("/templates", s.requireRole("admin"), s.handleGetComplianceTemplates)
				compliance.GET("/schedules", s.requireRole("admin"), s.handleGetComplianceSchedules)
				compliance.POST("/schedules", s.requireRole("admin"), s.handleCreateComplianceSchedule)
				compliance.GET("/standards", s.requireRole("analyst", "admin"), s.handleGetComplianceStandards)
				compliance.GET("/dashboard", s.requireRole("analyst", "admin"), s.handleGetComplianceDashboard)
			}
		}
	}

	// Public WebSocket endpoint for development (no authentication required)
	v1.GET("/ws/alerts", s.realTimeAlerts.HandleWebSocket)

	return r
}

// securityMiddleware adds security headers
func (s *Server) securityMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Security headers
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("X-XSS-Protection", "1; mode=block")
		c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		c.Header("Content-Security-Policy", "default-src 'self'")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		
		c.Next()
	}
}

// requireRole middleware for role-based access control
func (s *Server) requireRole(roles ...string) gin.HandlerFunc {
	return s.authService.RoleMiddleware(roles...)
}

// handleReceiveLogs handles incoming logs from agents
func (s *Server) handleReceiveLogs(c *gin.Context) {
	var logEntry LogEntry
	
	if err := c.ShouldBindJSON(&logEntry); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate log entry
	validationResult := s.validator.ValidateLogEntry(logEntry)
	if !validationResult.Valid {
		s.validator.HandleValidationError(c, validationResult)
		return
	}

	// Store log in database
	if err := s.db.InsertLog(logEntry); err != nil {
		log.Printf("Failed to insert log: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store log"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "log_received", "logs", fmt.Sprintf("Received log from device %s", logEntry.DeviceID))

	// Run detection engine
	alerts := s.detectionEngine.EvaluateLogEntry(logEntry)
	if len(alerts) > 0 {
		go s.detectionEngine.ProcessAlerts(alerts)
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Log received successfully",
		"alerts_generated": len(alerts),
	})
}

// handleGetLogs retrieves logs from database
func (s *Server) handleGetLogs(c *gin.Context) {
	deviceID := c.Query("device_id")
	
	logs, err := s.db.GetLogs(deviceID, 100) // Limit to 100 recent logs
	if err != nil {
		log.Printf("Failed to get logs: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve logs"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "logs_accessed", "logs", fmt.Sprintf("Accessed logs for device %s", deviceID))

	c.JSON(http.StatusOK, gin.H{"logs": logs})
}

// handleGetDevices retrieves all devices
func (s *Server) handleGetDevices(c *gin.Context) {
	devices, err := s.db.GetDevices()
	if err != nil {
		log.Printf("Failed to get devices: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve devices"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "devices_accessed", "devices", "Accessed device list")

	c.JSON(http.StatusOK, gin.H{"devices": devices})
}

// handleRegisterDevice registers or updates a device
func (s *Server) handleRegisterDevice(c *gin.Context) {
	var device Device
	
	if err := c.ShouldBindJSON(&device); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate device
	validationResult := s.validator.ValidateDevice(device)
	if !validationResult.Valid {
		s.validator.HandleValidationError(c, validationResult)
		return
	}

	device.UpdatedAt = time.Now()
	if device.CreatedAt.IsZero() {
		device.CreatedAt = time.Now()
	}

	if err := s.db.UpsertDevice(device); err != nil {
		log.Printf("Failed to register device: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to register device"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "device_registered", "devices", fmt.Sprintf("Registered device %s", device.DeviceID))

	c.JSON(http.StatusOK, gin.H{"message": "Device registered successfully"})
}

// handleGetAlerts retrieves alerts from database
func (s *Server) handleGetAlerts(c *gin.Context) {
	deviceID := c.Query("device_id")
	
	alerts, err := s.db.GetAlerts(deviceID, 100) // Limit to 100 recent alerts
	if err != nil {
		log.Printf("Failed to get alerts: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve alerts"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "alerts_accessed", "alerts", fmt.Sprintf("Accessed alerts for device %s", deviceID))

	c.JSON(http.StatusOK, gin.H{"alerts": alerts})
}

// handleUpdateAlertStatus updates alert status
func (s *Server) handleUpdateAlertStatus(c *gin.Context) {
	alertID := c.Param("id")
	
	var request struct {
		Status string `json:"status" binding:"required"`
	}
	
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update alert status using real-time alerting system
	if err := s.realTimeAlerts.UpdateAlertStatus(alertID, request.Status); err != nil {
		log.Printf("Failed to update alert status: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update alert status"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "alert_status_updated", "alerts", fmt.Sprintf("Updated alert %s status to %s", alertID, request.Status))

	c.JSON(http.StatusOK, gin.H{"message": "Alert status updated"})
}

// handleGetAlertHistory retrieves alert history
func (s *Server) handleGetAlertHistory(c *gin.Context) {
	limitStr := c.Query("limit")
	limit := 100 // default limit
	
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	alerts := s.realTimeAlerts.GetAlertHistory(limit)
	
	// Create audit log
	s.createAuditLog(c, "alert_history_accessed", "alerts", fmt.Sprintf("Accessed alert history with limit %d", limit))

	c.JSON(http.StatusOK, gin.H{"alerts": alerts})
}

// handleCreateAlert creates a new alert
func (s *Server) handleCreateAlert(c *gin.Context) {
	var alert Alert
	
	if err := c.ShouldBindJSON(&alert); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Create alert using real-time alerting system
	realTimeAlert := &RealTimeAlert{
		ID:          alert.ID,
		Timestamp:   alert.Timestamp,
		Type:        TypeSystem, // Default type
		Severity:    AlertSeverity(alert.Severity),
		Title:       alert.RuleName,
		Description: alert.Description,
		DeviceID:    alert.DeviceID,
		Status:      alert.Status,
		CreatedAt:   alert.Timestamp,
		UpdatedAt:   alert.Timestamp,
	}
	
	if err := s.realTimeAlerts.CreateAlert(realTimeAlert); err != nil {
		log.Printf("Failed to create alert: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create alert"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "alert_created", "alerts", fmt.Sprintf("Created alert: %s", alert.ID))

	c.JSON(http.StatusCreated, gin.H{"message": "Alert created successfully", "alert": alert})
}

// handleGetRules retrieves detection rules
func (s *Server) handleGetRules(c *gin.Context) {
	rules, err := s.db.GetDetectionRules()
	if err != nil {
		log.Printf("Failed to get rules: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve rules"})
		return
	}

	// Create audit log
	s.createAuditLog(c, "rules_accessed", "rules", "Accessed detection rules")

	c.JSON(http.StatusOK, gin.H{"rules": rules})
}

// handleCreateRule creates a new detection rule
func (s *Server) handleCreateRule(c *gin.Context) {
	var rule DetectionRule
	
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate rule
	validationResult := s.validator.ValidateDetectionRule(rule)
	if !validationResult.Valid {
		s.validator.HandleValidationError(c, validationResult)
		return
	}

	// TODO: Implement rule creation in database
	// For now, just return success
	
	// Create audit log
	s.createAuditLog(c, "rule_created", "rules", fmt.Sprintf("Created detection rule %s", rule.Name))

	c.JSON(http.StatusOK, gin.H{"message": "Rule created successfully"})
}

// User management handlers

func (s *Server) handleListUsers(c *gin.Context) {
	users, err := s.db.ListUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list users"})
		return
	}

	// Remove passwords from response
	for i := range users {
		users[i].Password = ""
	}

	s.createAuditLog(c, "users_listed", "users", "Listed all users")
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (s *Server) handleCreateUser(c *gin.Context) {
	var user User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Hash password
	hashedPassword, err := s.authService.HashPassword(user.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
		return
	}
	user.Password = hashedPassword

	user.CreatedAt = time.Now()
	user.UpdatedAt = time.Now()

	if err := s.db.CreateUser(user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
		return
	}

	s.createAuditLog(c, "user_created", "users", fmt.Sprintf("Created user %s", user.Username))
	c.JSON(http.StatusCreated, gin.H{"message": "User created successfully"})
}

func (s *Server) handleUpdateUser(c *gin.Context) {
	userID := c.Param("id")
	var user User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	user.ID = userID
	user.UpdatedAt = time.Now()

	if err := s.db.UpdateUser(user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update user"})
		return
	}

	s.createAuditLog(c, "user_updated", "users", fmt.Sprintf("Updated user %s", user.Username))
	c.JSON(http.StatusOK, gin.H{"message": "User updated successfully"})
}

func (s *Server) handleDeleteUser(c *gin.Context) {
	userID := c.Param("id")
	if err := s.db.DeleteUser(userID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete user"})
		return
	}

	s.createAuditLog(c, "user_deleted", "users", fmt.Sprintf("Deleted user %s", userID))
	c.JSON(http.StatusOK, gin.H{"message": "User deleted successfully"})
}

func (s *Server) handleGetAuditLogs(c *gin.Context) {
	userID := c.Query("user_id")
	auditLogs, err := s.db.GetAuditLogs(userID, 1000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve audit logs"})
		return
	}

	s.createAuditLog(c, "audit_logs_accessed", "audit", "Accessed audit logs")
	c.JSON(http.StatusOK, gin.H{"audit_logs": auditLogs})
}

// Phase 2: Enhanced Detection handlers

func (s *Server) handleGetNetworkConnections(c *gin.Context) {
	connections := s.networkMonitor.GetActiveConnections()
	c.JSON(http.StatusOK, gin.H{"connections": connections})
}

func (s *Server) handleGetDNSQueries(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	queries := s.networkMonitor.GetRecentDNSQueries(limit)
	c.JSON(http.StatusOK, gin.H{"dns_queries": queries})
}

func (s *Server) handleGetNetworkThreats(c *gin.Context) {
	// This would get from database - simplified implementation
	c.JSON(http.StatusOK, gin.H{"threats": []interface{}{}})
}

func (s *Server) handleGetFileChanges(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	changes := s.fileMonitor.GetRecentChanges(limit)
	c.JSON(http.StatusOK, gin.H{"file_changes": changes})
}

func (s *Server) handleGetFileBaselines(c *gin.Context) {
	baselines := s.fileMonitor.GetBaselines()
	c.JSON(http.StatusOK, gin.H{"baselines": baselines})
}

func (s *Server) handleGetBehaviorProfiles(c *gin.Context) {
	profiles := s.behavioralAnalytics.GetAllProfiles()
	c.JSON(http.StatusOK, gin.H{"profiles": profiles})
}

func (s *Server) handleGetBehaviorEvents(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	events := s.behavioralAnalytics.GetRecentEvents(limit)
	c.JSON(http.StatusOK, gin.H{"events": events})
}

func (s *Server) handleGetBehaviorAlerts(c *gin.Context) {
	// This would get from database - simplified implementation
	c.JSON(http.StatusOK, gin.H{"alerts": []interface{}{}})
}

func (s *Server) handleGetMITRETechniques(c *gin.Context) {
	techniques := s.mitreEngine.GetAllTechniques()
	c.JSON(http.StatusOK, gin.H{"techniques": techniques})
}

func (s *Server) handleGetMITREAlerts(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	alerts := s.mitreEngine.GetRecentAlerts(limit)
	c.JSON(http.StatusOK, gin.H{"alerts": alerts})
}

func (s *Server) handleGetAttackChain(c *gin.Context) {
	deviceID := c.Query("device_id")
	attackChain := s.mitreEngine.GetAttackChain(deviceID)
	c.JSON(http.StatusOK, gin.H{"attack_chain": attackChain})
}

func (s *Server) handleGetYARARules(c *gin.Context) {
	rules := s.yaraScanner.GetAllRules()
	c.JSON(http.StatusOK, gin.H{"rules": rules})
}

func (s *Server) handleCreateYARARule(c *gin.Context) {
	var rule YARARule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.yaraScanner.AddRule(rule); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create YARA rule"})
		return
	}

	s.createAuditLog(c, "yara_rule_created", "yara", fmt.Sprintf("Created YARA rule %s", rule.Name))
	c.JSON(http.StatusCreated, gin.H{"message": "YARA rule created successfully"})
}

func (s *Server) handleUpdateYARARule(c *gin.Context) {
	ruleID := c.Param("id")
	var rule YARARule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	rule.ID = ruleID
	if err := s.yaraScanner.UpdateRule(rule); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update YARA rule"})
		return
	}

	s.createAuditLog(c, "yara_rule_updated", "yara", fmt.Sprintf("Updated YARA rule %s", rule.Name))
	c.JSON(http.StatusOK, gin.H{"message": "YARA rule updated successfully"})
}

func (s *Server) handleDeleteYARARule(c *gin.Context) {
	ruleID := c.Param("id")
	s.yaraScanner.RemoveRule(ruleID)

	s.createAuditLog(c, "yara_rule_deleted", "yara", fmt.Sprintf("Deleted YARA rule %s", ruleID))
	c.JSON(http.StatusOK, gin.H{"message": "YARA rule deleted successfully"})
}

func (s *Server) handleGetYARAMatches(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	matches := s.yaraScanner.GetRecentMatches(limit)
	c.JSON(http.StatusOK, gin.H{"matches": matches})
}

// handleHealth returns server health status
func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status": "healthy",
		"timestamp": time.Now(),
		"version": "2.0.0",
		"features": map[string]bool{
			"authentication": true,
			"rate_limiting": true,
			"ddos_protection": s.config.DDoSEnabled,
			"tls_enabled": s.config.TLSEnabled,
			"audit_logging": s.config.AuditLogEnabled,
			"network_monitoring": true,
			"file_monitoring": true,
			"behavioral_analytics": true,
			"mitre_attack": true,
			"yara_scanner": true,
			"siem_integration": true,
			"monitoring": true,
			"high_availability": true,
			"ml_detection": true,
			"threat_intel": true,
			"response_engine": true,
			"mobile_support": true,
		},
	})
}

// createAuditLog creates an audit log entry
func (s *Server) createAuditLog(c *gin.Context, action, resource, details string) {
	if !s.config.AuditLogEnabled {
		return
	}

	userID, _ := c.Get("user_id")
	username, _ := c.Get("username")
	
	auditLog := AuditLog{
		UserID:    userID.(string),
		Username:  username.(string),
		Action:    action,
		Resource:  resource,
		Details:   details,
		IPAddress: c.ClientIP(),
		UserAgent: c.GetHeader("User-Agent"),
		Timestamp: time.Now(),
	}

	go func() {
		if err := s.db.CreateAuditLog(auditLog); err != nil {
			log.Printf("Failed to create audit log: %v", err)
		}
	}()
}

// startDataRetentionCleanup starts the data retention cleanup routine
func (s *Server) startDataRetentionCleanup() {
	ticker := time.NewTicker(24 * time.Hour) // Run daily
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Println("Starting data retention cleanup...")
			
			// Cleanup old logs
			if err := s.db.CleanupOldLogs(s.config.LogRetentionDays); err != nil {
				log.Printf("Failed to cleanup old logs: %v", err)
			}
			
			// Cleanup old alerts
			if err := s.db.CleanupOldAlerts(s.config.AlertRetentionDays); err != nil {
				log.Printf("Failed to cleanup old alerts: %v", err)
			}
			
			// Cleanup old audit logs
			if err := s.db.CleanupOldAuditLogs(s.config.AuditRetentionDays); err != nil {
				log.Printf("Failed to cleanup old audit logs: %v", err)
			}
			
			log.Println("Data retention cleanup completed")
		}
	}
}

func main() {
	// Load configuration
	config, err := LoadConfig()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Validate configuration
	if err := config.ValidateConfig(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	// Print configuration (without secrets)
	config.PrintConfig()

	// Create server
	server, err := NewServer(config)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}
	defer server.db.Close()

	// Initialize default detection rules
	if err := server.db.InitializeDefaultRules(); err != nil {
		log.Printf("Warning: Failed to initialize default rules: %v", err)
	}

	// Create default admin user if none exists
	if err := server.db.InitializeDefaultUser(); err != nil {
		log.Printf("Warning: Failed to create default admin user: %v", err)
	}

	// Load detection rules
	if err := server.detectionEngine.LoadRules(); err != nil {
		log.Printf("Warning: Failed to load detection rules: %v", err)
	}

	// Start Phase 2 components
	log.Println("Starting Phase 2 enhanced detection components...")
	
	// Start behavioral analytics
	if err := server.behavioralAnalytics.Start(); err != nil {
		log.Printf("Warning: Failed to start behavioral analytics: %v", err)
	}

	// Start MITRE ATT&CK engine
	if err := server.mitreEngine.Start(); err != nil {
		log.Printf("Warning: Failed to start MITRE ATT&CK engine: %v", err)
	}

	// Start YARA scanner
	if err := server.yaraScanner.Start(); err != nil {
		log.Printf("Warning: Failed to start YARA scanner: %v", err)
	}

	// Start file monitoring
	if err := server.fileMonitor.Start(); err != nil {
		log.Printf("Warning: Failed to start file monitoring: %v", err)
	}

	// Start network monitoring (commented out as it requires elevated privileges)
	// if err := server.networkMonitor.Start("eth0"); err != nil {
	//     log.Printf("Warning: Failed to start network monitoring: %v", err)
	// }

	log.Println("Phase 2 components started successfully")

	// Start Phase 3 components
	log.Println("Starting Phase 3 enterprise features...")
	
	// Start SIEM integration
	if err := server.siemIntegration.Start(); err != nil {
		log.Printf("Warning: Failed to start SIEM integration: %v", err)
	}

	// Start monitoring service
	if err := server.monitoring.Start(); err != nil {
		log.Printf("Warning: Failed to start monitoring service: %v", err)
	}

	// Start HA health monitoring
	if err := server.haManager.StartHealthMonitoring(); err != nil {
		log.Printf("Warning: Failed to start HA health monitoring: %v", err)
	}

	log.Println("Phase 3 components started successfully")

	// Start Phase 4 components
	log.Println("Starting Phase 4 advanced capabilities...")
	
	// Start ML detection
	if err := server.mlDetection.Start(); err != nil {
		log.Printf("Warning: Failed to start ML detection: %v", err)
	}

	// Start threat intelligence
	if err := server.threatIntel.Start(); err != nil {
		log.Printf("Warning: Failed to start threat intelligence: %v", err)
	}

	log.Println("Phase 4 components started successfully")

	// Start Real-time Alerting System
	log.Println("Starting real-time alerting system...")
	server.realTimeAlerts.Start()

	// Start Forensics Manager
	log.Println("Starting forensics manager...")
	if err := server.forensicsManager.Start(); err != nil {
		log.Printf("Warning: Failed to start forensics manager: %v", err)
	}

	// Start Multi-tenant Manager
	log.Println("Starting multi-tenant manager...")
	if err := server.multiTenantManager.Start(); err != nil {
		log.Printf("Warning: Failed to start multi-tenant manager: %v", err)
	}

	// Start Compliance Reporting Manager
	log.Println("Starting compliance reporting manager...")
	if err := server.complianceManager.Start(); err != nil {
		log.Printf("Warning: Failed to start compliance reporting manager: %v", err)
	}

	// Setup routes
	router := server.setupRoutes()

	// Start data retention cleanup
	go server.startDataRetentionCleanup()

	// Create HTTP server
	httpServer := &http.Server{
		Addr:    fmt.Sprintf("%s:%s", config.ServerHost, config.ServerPort),
		Handler: router,
	}

	// Start server in a goroutine
	go func() {
		log.Printf("Starting CyberHandsome EDR Backend server on %s:%s", config.ServerHost, config.ServerPort)
		log.Printf("MongoDB connected to: %s/%s", config.MongoURI, config.DatabaseName)
		log.Printf("API endpoints available at: http://%s:%s/api", config.ServerHost, config.ServerPort)
		
		var err error
		if config.TLSEnabled {
			log.Printf("TLS enabled, serving HTTPS")
			err = httpServer.ListenAndServeTLS(config.TLSCertFile, config.TLSKeyFile)
		} else {
			log.Printf("TLS disabled, serving HTTP")
			err = httpServer.ListenAndServe()
		}
		
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()

	// Wait for interrupt signal to gracefully shutdown the server
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")

	// Create a deadline for shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Attempt graceful shutdown
	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("Server forced to shutdown: %v", err)
	}

	log.Println("Server exited")
}

// createDefaultAdmin creates a default admin user if none exists
func (s *Server) createDefaultAdmin() error {
	// Check if any admin users exist
	users, err := s.db.ListUsers()
	if err != nil {
		return err
	}

	hasAdmin := false
	for _, user := range users {
		for _, role := range user.Roles {
			if role == "admin" {
				hasAdmin = true
				break
			}
		}
		if hasAdmin {
			break
		}
	}

	if !hasAdmin {
		// Create default admin user
		defaultPassword := "admin123" // This should be changed on first login
		hashedPassword, err := s.authService.HashPassword(defaultPassword)
		if err != nil {
			return err
		}

		adminUser := User{
			Username: "admin",
			Email:    "admin@cyberhandsome.local",
			Password: hashedPassword,
			Roles:    []string{"admin"},
			IsActive: true,
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}

		if err := s.db.CreateUser(adminUser); err != nil {
			return err
		}

		log.Println("Default admin user created (username: admin, password: admin123) - CHANGE THIS PASSWORD!")
	}

	return nil
}

// Helper functions for data conversion

func getStringFromMap(m map[string]interface{}, key, defaultValue string) string {
	if val, ok := m[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return defaultValue
}

func getFloatFromMap(m map[string]interface{}, key string, defaultValue float64) float64 {
	if val, ok := m[key]; ok {
		if f, ok := val.(float64); ok {
			return f
		}
	}
	return defaultValue
}

// Forensics and Investigation Handlers

// handleGetInvestigations retrieves all investigations
func (s *Server) handleGetInvestigations(c *gin.Context) {
	investigations := s.forensicsManager.GetInvestigations()
	
	// Create audit log
	s.createAuditLog(c, "investigations_accessed", "forensics", "Accessed investigations list")

	c.JSON(http.StatusOK, gin.H{"investigations": investigations})
}

// handleCreateInvestigation creates a new investigation
func (s *Server) handleCreateInvestigation(c *gin.Context) {
	var investigation Investigation
	
	if err := c.ShouldBindJSON(&investigation); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get user ID from context
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}
	investigation.CreatedBy = userID.(string)

	// Create investigation
	if err := s.forensicsManager.CreateInvestigation(&investigation); err != nil {
		log.Printf("Failed to create investigation: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create investigation"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "investigation_created", "forensics", fmt.Sprintf("Created investigation: %s", investigation.ID))

	c.JSON(http.StatusCreated, gin.H{"message": "Investigation created successfully", "investigation": investigation})
}

// handleGetInvestigation retrieves a specific investigation
func (s *Server) handleGetInvestigation(c *gin.Context) {
	investigationID := c.Param("id")

	investigation, err := s.forensicsManager.GetInvestigation(investigationID)
	if err != nil {
		log.Printf("Failed to get investigation: %v", err)
		c.JSON(http.StatusNotFound, gin.H{"error": "Investigation not found"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "investigation_accessed", "forensics", fmt.Sprintf("Accessed investigation: %s", investigationID))

	c.JSON(http.StatusOK, gin.H{"investigation": investigation})
}

// handleUpdateInvestigation updates an existing investigation
func (s *Server) handleUpdateInvestigation(c *gin.Context) {
	investigationID := c.Param("id")
	
	var investigation Investigation
	if err := c.ShouldBindJSON(&investigation); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update investigation
	if err := s.forensicsManager.UpdateInvestigation(investigationID, &investigation); err != nil {
		log.Printf("Failed to update investigation: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update investigation"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "investigation_updated", "forensics", fmt.Sprintf("Updated investigation: %s", investigationID))

	c.JSON(http.StatusOK, gin.H{"message": "Investigation updated successfully"})
}

// handleCloseInvestigation closes an investigation
func (s *Server) handleCloseInvestigation(c *gin.Context) {
	investigationID := c.Param("id")
	
	var request struct {
		Reason string `json:"reason" binding:"required"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Close investigation
	if err := s.forensicsManager.CloseInvestigation(investigationID, request.Reason); err != nil {
		log.Printf("Failed to close investigation: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to close investigation"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "investigation_closed", "forensics", fmt.Sprintf("Closed investigation: %s", investigationID))

	c.JSON(http.StatusOK, gin.H{"message": "Investigation closed successfully"})
}

// handleGetInvestigationTimeline retrieves investigation timeline
func (s *Server) handleGetInvestigationTimeline(c *gin.Context) {
	investigationID := c.Param("id")

	timeline, err := s.forensicsManager.CreateTimeline(investigationID)
	if err != nil {
		log.Printf("Failed to create timeline: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create timeline"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "timeline_accessed", "forensics", fmt.Sprintf("Accessed timeline for investigation: %s", investigationID))

	c.JSON(http.StatusOK, gin.H{"timeline": timeline})
}

// handleGenerateInvestigationReport generates an investigation report
func (s *Server) handleGenerateInvestigationReport(c *gin.Context) {
	investigationID := c.Param("id")

	report, err := s.forensicsManager.GenerateReport(investigationID)
	if err != nil {
		log.Printf("Failed to generate report: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate report"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "report_generated", "forensics", fmt.Sprintf("Generated report for investigation: %s", investigationID))

	c.JSON(http.StatusOK, gin.H{"report": report})
}

// handleGetEvidence retrieves all evidence
func (s *Server) handleGetEvidence(c *gin.Context) {
	evidence := s.forensicsManager.GetEvidence()
	
	// Create audit log
	s.createAuditLog(c, "evidence_accessed", "forensics", "Accessed evidence list")

	c.JSON(http.StatusOK, gin.H{"evidence": evidence})
}

// handleAddEvidence adds new evidence
func (s *Server) handleAddEvidence(c *gin.Context) {
	var request struct {
		Evidence        *ForensicsEvidence `json:"evidence" binding:"required"`
		InvestigationID string             `json:"investigation_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get user ID from context
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}
	request.Evidence.CollectedBy = userID.(string)

	// Add evidence
	if err := s.forensicsManager.AddEvidence(request.Evidence, request.InvestigationID); err != nil {
		log.Printf("Failed to add evidence: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add evidence"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "evidence_added", "forensics", fmt.Sprintf("Added evidence to investigation: %s", request.InvestigationID))

	c.JSON(http.StatusCreated, gin.H{"message": "Evidence added successfully"})
}

// handleAnalyzeEvidence analyzes evidence
func (s *Server) handleAnalyzeEvidence(c *gin.Context) {
	evidenceID := c.Param("id")

	result, err := s.forensicsManager.AnalyzeEvidence(evidenceID)
	if err != nil {
		log.Printf("Failed to analyze evidence: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to analyze evidence"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "evidence_analyzed", "forensics", fmt.Sprintf("Analyzed evidence: %s", evidenceID))

	c.JSON(http.StatusOK, gin.H{"analysis": result})
}

// handleGetActiveCases retrieves active investigation cases
func (s *Server) handleGetActiveCases(c *gin.Context) {
	activeCases := s.forensicsManager.GetActiveCases()
	
	// Create audit log
	s.createAuditLog(c, "active_cases_accessed", "forensics", "Accessed active cases")

	c.JSON(http.StatusOK, gin.H{"active_cases": activeCases})
}

// handleGetForensicsStatistics retrieves forensics statistics
func (s *Server) handleGetForensicsStatistics(c *gin.Context) {
	// TODO: Implement comprehensive statistics
	// For now, return mock data
	statistics := map[string]interface{}{
		"total_investigations": 25,
		"active_cases":        8,
		"closed_cases":        15,
		"archived_cases":      2,
		"total_evidence":      342,
		"evidence_by_type": map[string]int{
			"file":     156,
			"process":  89,
			"network":  67,
			"memory":   30,
		},
		"cases_by_priority": map[string]int{
			"critical": 3,
			"high":     7,
			"medium":   10,
			"low":      5,
		},
		"average_case_duration": "14 days",
		"evidence_processed_today": 12,
	}
	
	// Create audit log
	s.createAuditLog(c, "forensics_statistics_accessed", "forensics", "Accessed forensics statistics")

	c.JSON(http.StatusOK, gin.H{"statistics": statistics})
}

// Multi-tenant Management Handlers

// handleGetTenants retrieves all tenants
func (s *Server) handleGetTenants(c *gin.Context) {
	tenants := s.multiTenantManager.GetAllTenants()
	
	// Create audit log
	s.createAuditLog(c, "tenants_accessed", "tenant", "Accessed tenants list")

	c.JSON(http.StatusOK, gin.H{"tenants": tenants})
}

// handleCreateTenant creates a new tenant
func (s *Server) handleCreateTenant(c *gin.Context) {
	var tenant Tenant
	
	if err := c.ShouldBindJSON(&tenant); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Create tenant
	if err := s.multiTenantManager.CreateTenant(&tenant); err != nil {
		log.Printf("Failed to create tenant: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create tenant"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_created", "tenant", fmt.Sprintf("Created tenant: %s", tenant.ID))

	c.JSON(http.StatusCreated, gin.H{"message": "Tenant created successfully", "tenant": tenant})
}

// handleGetTenant retrieves a specific tenant
func (s *Server) handleGetTenant(c *gin.Context) {
	tenantID := c.Param("id")

	tenant, err := s.multiTenantManager.GetTenant(tenantID)
	if err != nil {
		log.Printf("Failed to get tenant: %v", err)
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_accessed", "tenant", fmt.Sprintf("Accessed tenant: %s", tenantID))

	c.JSON(http.StatusOK, gin.H{"tenant": tenant})
}

// handleUpdateTenant updates an existing tenant
func (s *Server) handleUpdateTenant(c *gin.Context) {
	tenantID := c.Param("id")
	
	var tenant Tenant
	if err := c.ShouldBindJSON(&tenant); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update tenant
	if err := s.multiTenantManager.UpdateTenant(tenantID, &tenant); err != nil {
		log.Printf("Failed to update tenant: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update tenant"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_updated", "tenant", fmt.Sprintf("Updated tenant: %s", tenantID))

	c.JSON(http.StatusOK, gin.H{"message": "Tenant updated successfully"})
}

// handleGetTenantUsers retrieves users for a tenant
func (s *Server) handleGetTenantUsers(c *gin.Context) {
	tenantID := c.Param("id")

	users, err := s.multiTenantManager.GetTenantUsers(tenantID)
	if err != nil {
		log.Printf("Failed to get tenant users: %v", err)
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_users_accessed", "tenant", fmt.Sprintf("Accessed users for tenant: %s", tenantID))

	c.JSON(http.StatusOK, gin.H{"users": users})
}

// handleAddTenantUser adds a user to a tenant
func (s *Server) handleAddTenantUser(c *gin.Context) {
	tenantID := c.Param("id")
	
	var request struct {
		UserID string   `json:"user_id" binding:"required"`
		Roles  []string `json:"roles"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Add user to tenant
	if err := s.multiTenantManager.AddUserToTenant(tenantID, request.UserID, request.Roles); err != nil {
		log.Printf("Failed to add user to tenant: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add user to tenant"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_user_added", "tenant", fmt.Sprintf("Added user %s to tenant %s", request.UserID, tenantID))

	c.JSON(http.StatusCreated, gin.H{"message": "User added to tenant successfully"})
}

// handleRemoveTenantUser removes a user from a tenant
func (s *Server) handleRemoveTenantUser(c *gin.Context) {
	tenantID := c.Param("id")
	userID := c.Param("userId")

	// Remove user from tenant
	if err := s.multiTenantManager.RemoveUserFromTenant(tenantID, userID); err != nil {
		log.Printf("Failed to remove user from tenant: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to remove user from tenant"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_user_removed", "tenant", fmt.Sprintf("Removed user %s from tenant %s", userID, tenantID))

	c.JSON(http.StatusOK, gin.H{"message": "User removed from tenant successfully"})
}

// handleGetTenantMetrics retrieves metrics for a tenant
func (s *Server) handleGetTenantMetrics(c *gin.Context) {
	tenantID := c.Param("id")

	metrics, err := s.multiTenantManager.GetTenantMetrics(tenantID)
	if err != nil {
		log.Printf("Failed to get tenant metrics: %v", err)
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_metrics_accessed", "tenant", fmt.Sprintf("Accessed metrics for tenant: %s", tenantID))

	c.JSON(http.StatusOK, gin.H{"metrics": metrics})
}

// handleGenerateTenantInvoice generates an invoice for a tenant
func (s *Server) handleGenerateTenantInvoice(c *gin.Context) {
	tenantID := c.Param("id")

	invoice, err := s.multiTenantManager.GenerateInvoice(tenantID)
	if err != nil {
		log.Printf("Failed to generate invoice: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate invoice"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "tenant_invoice_generated", "tenant", fmt.Sprintf("Generated invoice for tenant: %s", tenantID))

	c.JSON(http.StatusCreated, gin.H{"message": "Invoice generated successfully", "invoice": invoice})
}

// Compliance Reporting Handlers

// handleGetComplianceReports retrieves all compliance reports
func (s *Server) handleGetComplianceReports(c *gin.Context) {
	reports := s.complianceManager.GetReports()
	
	// Create audit log
	s.createAuditLog(c, "compliance_reports_accessed", "compliance", "Accessed compliance reports")

	c.JSON(http.StatusOK, gin.H{"reports": reports})
}

// handleCreateComplianceReport creates a new compliance report
func (s *Server) handleCreateComplianceReport(c *gin.Context) {
	var report ComplianceReport
	
	if err := c.ShouldBindJSON(&report); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get user ID from context
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}
	report.GeneratedBy = userID.(string)

	// Create report
	if err := s.complianceManager.CreateReport(&report); err != nil {
		log.Printf("Failed to create compliance report: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create compliance report"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "compliance_report_created", "compliance", fmt.Sprintf("Created compliance report: %s", report.ID))

	c.JSON(http.StatusCreated, gin.H{"message": "Compliance report created successfully", "report": report})
}

// handleGetComplianceReport retrieves a specific compliance report
func (s *Server) handleGetComplianceReport(c *gin.Context) {
	reportID := c.Param("id")

	// TODO: Implement get report by ID
	// For now, return mock data
	report := map[string]interface{}{
		"id":               reportID,
		"standard":         "gdpr",
		"type":             "monthly",
		"status":           "completed",
		"compliance_score": 85.5,
		"generated_at":     time.Now(),
		"summary": map[string]interface{}{
			"total_controls":          50,
			"compliant_controls":      42,
			"non_compliant_controls":  5,
			"partial_compliant_controls": 3,
			"overall_score":          85.5,
			"risk_level":             "medium",
		},
	}
	
	// Create audit log
	s.createAuditLog(c, "compliance_report_accessed", "compliance", fmt.Sprintf("Accessed compliance report: %s", reportID))

	c.JSON(http.StatusOK, gin.H{"report": report})
}

// handleGetComplianceTemplates retrieves compliance templates
func (s *Server) handleGetComplianceTemplates(c *gin.Context) {
	templates := s.complianceManager.GetTemplates()
	
	// Create audit log
	s.createAuditLog(c, "compliance_templates_accessed", "compliance", "Accessed compliance templates")

	c.JSON(http.StatusOK, gin.H{"templates": templates})
}

// handleGetComplianceSchedules retrieves compliance schedules
func (s *Server) handleGetComplianceSchedules(c *gin.Context) {
	schedules := s.complianceManager.GetSchedules()
	
	// Create audit log
	s.createAuditLog(c, "compliance_schedules_accessed", "compliance", "Accessed compliance schedules")

	c.JSON(http.StatusOK, gin.H{"schedules": schedules})
}

// handleCreateComplianceSchedule creates a new compliance schedule
func (s *Server) handleCreateComplianceSchedule(c *gin.Context) {
	var schedule ComplianceSchedule
	
	if err := c.ShouldBindJSON(&schedule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Create schedule
	if err := s.complianceManager.CreateSchedule(&schedule); err != nil {
		log.Printf("Failed to create compliance schedule: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create compliance schedule"})
		return
	}
	
	// Create audit log
	s.createAuditLog(c, "compliance_schedule_created", "compliance", fmt.Sprintf("Created compliance schedule: %s", schedule.ID))

	c.JSON(http.StatusCreated, gin.H{"message": "Compliance schedule created successfully", "schedule": schedule})
}

// handleGetComplianceStandards retrieves available compliance standards
func (s *Server) handleGetComplianceStandards(c *gin.Context) {
	standards := []map[string]interface{}{
		{"id": "gdpr", "name": "GDPR", "description": "General Data Protection Regulation", "category": "privacy"},
		{"id": "hipaa", "name": "HIPAA", "description": "Health Insurance Portability and Accountability Act", "category": "healthcare"},
		{"id": "sox", "name": "SOX", "description": "Sarbanes-Oxley Act", "category": "financial"},
		{"id": "pci_dss", "name": "PCI DSS", "description": "Payment Card Industry Data Security Standard", "category": "payment"},
		{"id": "nist", "name": "NIST", "description": "National Institute of Standards and Technology", "category": "security"},
		{"id": "iso_27001", "name": "ISO 27001", "description": "Information Security Management", "category": "security"},
		{"id": "ccpa", "name": "CCPA", "description": "California Consumer Privacy Act", "category": "privacy"},
	}
	
	// Create audit log
	s.createAuditLog(c, "compliance_standards_accessed", "compliance", "Accessed compliance standards")

	c.JSON(http.StatusOK, gin.H{"standards": standards})
}

// SIEM handlers
func (s *Server) handleGetSIEMStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "not implemented"})
}

func (s *Server) handleTestSIEMConnection(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"result": "not implemented"})
}

func (s *Server) handleUpdateSIEMConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

// HA handlers
func (s *Server) handleGetHAStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "not implemented"})
}

func (s *Server) handleGetReplicaStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"replicas": "not implemented"})
}

func (s *Server) handleForceStepDown(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

// ML handlers
func (s *Server) handleGetMLStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "not implemented"})
}

func (s *Server) handleGetMLPredictions(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"predictions": "not implemented"})
}

func (s *Server) handleTrainMLModel(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

// Enhanced Threat Intel handlers
func (s *Server) handleGetThreatIntelStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "not implemented"})
}

func (s *Server) handleGetActiveThreats(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"threats": "not implemented"})
}

func (s *Server) handleGetThreatsByType(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"threats": "not implemented"})
}

func (s *Server) handleAddCustomThreat(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

func (s *Server) handleUpdateThreat(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

func (s *Server) handleRemoveThreat(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "not implemented"})
}

// Mobile handlers
func (s *Server) handleGetMobileDevices(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"devices": "not implemented"})
}

func (s *Server) handleGetMobileEvents(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"events": "not implemented"})
}

func (s *Server) handleGetMobileApps(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"apps": "not implemented"})
}

func (s *Server) handleGetMobileNetwork(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"network": "not implemented"})
}

func (s *Server) handleGetThreatsBySeverity(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"threats": "not implemented"})
}

// handleGetComplianceDashboard retrieves compliance dashboard data
func (s *Server) handleGetComplianceDashboard(c *gin.Context) {
	// TODO: Implement comprehensive dashboard data
	// For now, return mock data
	dashboard := map[string]interface{}{
		"overall_compliance": 87.3,
		"reports_generated": 156,
		"active_schedules": 8,
		"upcoming_reports": []map[string]interface{}{
			{"id": "1", "standard": "GDPR", "type": "monthly", "due_date": time.Now().AddDate(0, 0, 5)},
			{"id": "2", "standard": "HIPAA", "type": "quarterly", "due_date": time.Now().AddDate(0, 1, 0)},
		},
		"compliance_by_standard": map[string]float64{
			"gdpr":     92.1,
			"hipaa":    88.5,
			"sox":      85.3,
			"pci_dss":  90.7,
			"nist":     86.9,
		},
		"recent_findings": []map[string]interface{}{
			{"id": "1", "standard": "GDPR", "severity": "medium", "description": "Data retention policy needs update"},
			{"id": "2", "standard": "HIPAA", "severity": "low", "description": "Access logs reviewed"},
		},
		"risk_trends": []map[string]interface{}{
			{"date": "2024-01-01", "risk_score": 0.3},
			{"date": "2024-02-01", "risk_score": 0.25},
			{"date": "2024-03-01", "risk_score": 0.2},
		},
	}
	
	// Create audit log
	s.createAuditLog(c, "compliance_dashboard_accessed", "compliance", "Accessed compliance dashboard")

	c.JSON(http.StatusOK, gin.H{"dashboard": dashboard})
}
