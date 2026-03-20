package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
)

// Server represents the EDR backend server
type Server struct {
	db             *Database
	detectionEngine *DetectionEngine
}

// NewServer creates a new server instance
func NewServer(db *Database) *Server {
	detectionEngine := NewDetectionEngine(db)
	return &Server{
		db:             db,
		detectionEngine: detectionEngine,
	}
}

// setupRoutes configures the API routes
func (s *Server) setupRoutes() *gin.Engine {
	r := gin.Default()

	// Enable CORS for React dashboard
	r.Use(func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
		
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		
		c.Next()
	})

	// API routes
	api := r.Group("/api")
	{
		// Logs endpoints
		api.POST("/logs", s.handleReceiveLogs)
		api.GET("/logs", s.handleGetLogs)
		
		// Devices endpoints
		api.GET("/devices", s.handleGetDevices)
		api.POST("/devices", s.handleRegisterDevice)
		
		// Alerts endpoints
		api.GET("/alerts", s.handleGetAlerts)
		api.PUT("/alerts/:id/status", s.handleUpdateAlertStatus)
		
		// Rules endpoints
		api.GET("/rules", s.handleGetRules)
		api.POST("/rules", s.handleCreateRule)
		
		// Health check
		api.GET("/health", s.handleHealth)
	}

	return r
}

// handleReceiveLogs handles incoming logs from agents
func (s *Server) handleReceiveLogs(c *gin.Context) {
	var logEntry LogEntry
	
	if err := c.ShouldBindJSON(&logEntry); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate log entry
	if logEntry.DeviceID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "device_id is required"})
		return
	}

	// Store log in database
	if err := s.db.InsertLog(logEntry); err != nil {
		log.Printf("Failed to insert log: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store log"})
		return
	}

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

	c.JSON(http.StatusOK, gin.H{"devices": devices})
}

// handleRegisterDevice registers or updates a device
func (s *Server) handleRegisterDevice(c *gin.Context) {
	var device Device
	
	if err := c.ShouldBindJSON(&device); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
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

	// TODO: Implement alert status update in database
	// For now, just return success
	c.JSON(http.StatusOK, gin.H{"message": "Alert status updated"})
}

// handleGetRules retrieves detection rules
func (s *Server) handleGetRules(c *gin.Context) {
	rules, err := s.db.GetDetectionRules()
	if err != nil {
		log.Printf("Failed to get rules: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve rules"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"rules": rules})
}

// handleCreateRule creates a new detection rule
func (s *Server) handleCreateRule(c *gin.Context) {
	var rule DetectionRule
	
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// TODO: Implement rule creation in database
	// For now, just return success
	c.JSON(http.StatusOK, gin.H{"message": "Rule created successfully"})
}

// handleHealth returns server health status
func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status": "healthy",
		"timestamp": time.Now(),
		"version": "1.0.0",
	})
}

func main() {
	// Configuration
	mongoURI := getEnv("MONGO_URI", "mongodb://localhost:27017")
	dbName := getEnv("DB_NAME", "mini_edr")
	port := getEnv("PORT", "8080")

	// Connect to database
	db, err := NewDatabase(mongoURI, dbName)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	// Initialize default detection rules
	if err := db.InitializeDefaultRules(); err != nil {
		log.Printf("Warning: Failed to initialize default rules: %v", err)
	}

	// Create server
	server := NewServer(db)
	
	// Load detection rules
	if err := server.detectionEngine.LoadRules(); err != nil {
		log.Printf("Warning: Failed to load detection rules: %v", err)
	}

	// Setup routes
	router := server.setupRoutes()

	// Start server
	log.Printf("Starting EDR Backend server on port %s", port)
	log.Printf("MongoDB connected to: %s/%s", mongoURI, dbName)
	log.Printf("API endpoints available at: http://localhost:%s/api", port)
	
	if err := router.Run(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

// getEnv gets environment variable with default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
