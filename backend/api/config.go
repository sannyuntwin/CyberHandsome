package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config represents application configuration
type Config struct {
	// Server configuration
	ServerPort string
	ServerHost string
	
	// Database configuration
	MongoURI     string
	DatabaseName string
	
	// JWT configuration
	JWTSecret  string
	JWTExpiry  time.Duration
	
	// Rate limiting configuration
	RateLimitRPS   float64
	RateLimitBurst int
	
	// DDoS protection configuration
	DDoSEnabled               bool
	DDoSMaxConcurrentRequests int
	DDoSBlacklistThreshold    int
	DDoSBlacklistTimeWindow   time.Duration
	DDoSBlacklistDuration     time.Duration
	
	// TLS configuration
	TLSEnabled    bool
	TLSCertFile   string
	TLSKeyFile    string
	
	// Logging configuration
	LogLevel      string
	LogFile       string
	AuditLogEnabled bool
	AuditLogFile  string
	
	// Security configuration
	EnableCORS    bool
	AllowedOrigins []string
	
	// Monitoring configuration
	MetricsEnabled bool
	MetricsPort    string
	
	// Data retention
	LogRetentionDays    int
	AlertRetentionDays  int
	DeviceRetentionDays int
	AuditRetentionDays  int
}

// LoadConfig loads configuration from environment variables
func LoadConfig() (*Config, error) {
	config := &Config{}
	
	// Server configuration
	config.ServerPort = getEnv("SERVER_PORT", "8080")
	config.ServerHost = getEnv("SERVER_HOST", "0.0.0.0")
	
	// Database configuration
	config.MongoURI = getEnv("MONGO_URI", "mongodb://localhost:27017")
	config.DatabaseName = getEnv("DB_NAME", "mini_edr")
	
	// JWT configuration
	jwtSecret := getEnv("JWT_SECRET", "")
	if jwtSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET environment variable is required")
	}
	config.JWTSecret = jwtSecret
	
	jwtExpiryHours := getEnvInt("JWT_EXPIRY_HOURS", 24)
	config.JWTExpiry = time.Duration(jwtExpiryHours) * time.Hour
	
	// Rate limiting configuration
	config.RateLimitRPS = getEnvFloat("RATE_LIMIT_RPS", 10.0)
	config.RateLimitBurst = getEnvInt("RATE_LIMIT_BURST", 20)
	
	// DDoS protection configuration
	config.DDoSEnabled = getEnvBool("DDOS_ENABLED", true)
	config.DDoSMaxConcurrentRequests = getEnvInt("DDOS_MAX_CONCURRENT_REQUESTS", 100)
	config.DDoSBlacklistThreshold = getEnvInt("DDOS_BLACKLIST_THRESHOLD", 50)
	config.DDoSBlacklistTimeWindow = getEnvDuration("DDOS_BLACKLIST_TIME_WINDOW", 5*time.Minute)
	config.DDoSBlacklistDuration = getEnvDuration("DDOS_BLACKLIST_DURATION", time.Hour)
	
	// TLS configuration
	config.TLSEnabled = getEnvBool("TLS_ENABLED", false)
	config.TLSCertFile = getEnv("TLS_CERT_FILE", "")
	config.TLSKeyFile = getEnv("TLS_KEY_FILE", "")
	
	if config.TLSEnabled {
		if config.TLSCertFile == "" || config.TLSKeyFile == "" {
			return nil, fmt.Errorf("TLS_CERT_FILE and TLS_KEY_FILE are required when TLS_ENABLED is true")
		}
	}
	
	// Logging configuration
	config.LogLevel = getEnv("LOG_LEVEL", "info")
	config.LogFile = getEnv("LOG_FILE", "")
	config.AuditLogEnabled = getEnvBool("AUDIT_LOG_ENABLED", true)
	config.AuditLogFile = getEnv("AUDIT_LOG_FILE", "audit.log")
	
	// Security configuration
	config.EnableCORS = getEnvBool("ENABLE_CORS", true)
	allowedOrigins := getEnv("ALLOWED_ORIGINS", "*")
	if allowedOrigins == "*" {
		config.AllowedOrigins = []string{"*"}
	} else {
		config.AllowedOrigins = strings.Split(allowedOrigins, ",")
	}
	
	// Monitoring configuration
	config.MetricsEnabled = getEnvBool("METRICS_ENABLED", false)
	config.MetricsPort = getEnv("METRICS_PORT", "9090")
	
	// Data retention
	config.LogRetentionDays = getEnvInt("LOG_RETENTION_DAYS", 30)
	config.AlertRetentionDays = getEnvInt("ALERT_RETENTION_DAYS", 90)
	config.DeviceRetentionDays = getEnvInt("DEVICE_RETENTION_DAYS", 365)
	config.AuditRetentionDays = getEnvInt("AUDIT_RETENTION_DAYS", 90)
	
	return config, nil
}

// ValidateConfig validates the configuration
func (c *Config) ValidateConfig() error {
	// Validate required fields
	if c.JWTSecret == "" {
		return fmt.Errorf("JWT_SECRET is required")
	}
	
	if len(c.JWTSecret) < 32 {
		return fmt.Errorf("JWT_SECRET must be at least 32 characters long")
	}
	
	// Validate port numbers
	if port, err := strconv.Atoi(c.ServerPort); err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid SERVER_PORT: %s", c.ServerPort)
	}
	
	if c.MetricsEnabled {
		if port, err := strconv.Atoi(c.MetricsPort); err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid METRICS_PORT: %s", c.MetricsPort)
		}
	}
	
	// Validate rate limiting
	if c.RateLimitRPS <= 0 {
		return fmt.Errorf("RATE_LIMIT_RPS must be positive")
	}
	
	if c.RateLimitBurst <= 0 {
		return fmt.Errorf("RATE_LIMIT_BURST must be positive")
	}
	
	// Validate DDoS protection
	if c.DDoSEnabled {
		if c.DDoSMaxConcurrentRequests <= 0 {
			return fmt.Errorf("DDOS_MAX_CONCURRENT_REQUESTS must be positive")
		}
		
		if c.DDoSBlacklistThreshold <= 0 {
			return fmt.Errorf("DDOS_BLACKLIST_THRESHOLD must be positive")
		}
	}
	
	// Validate data retention
	if c.LogRetentionDays <= 0 {
		return fmt.Errorf("LOG_RETENTION_DAYS must be positive")
	}
	
	if c.AlertRetentionDays <= 0 {
		return fmt.Errorf("ALERT_RETENTION_DAYS must be positive")
	}
	
	if c.DeviceRetentionDays <= 0 {
		return fmt.Errorf("DEVICE_RETENTION_DAYS must be positive")
	}
	
	return nil
}

// PrintConfig prints the configuration (without secrets)
func (c *Config) PrintConfig() {
	fmt.Println("=== CyberHandsome EDR Configuration ===")
	fmt.Printf("Server: %s:%s\n", c.ServerHost, c.ServerPort)
	fmt.Printf("Database: %s/%s\n", c.MongoURI, c.DatabaseName)
	fmt.Printf("JWT Expiry: %v\n", c.JWTExpiry)
	fmt.Printf("Rate Limit: %.1f RPS, Burst: %d\n", c.RateLimitRPS, c.RateLimitBurst)
	fmt.Printf("DDoS Protection: %t\n", c.DDoSEnabled)
	fmt.Printf("TLS Enabled: %t\n", c.TLSEnabled)
	fmt.Printf("CORS Enabled: %t\n", c.EnableCORS)
	fmt.Printf("Log Level: %s\n", c.LogLevel)
	fmt.Printf("Audit Log: %t\n", c.AuditLogEnabled)
	fmt.Printf("Metrics Enabled: %t\n", c.MetricsEnabled)
	fmt.Printf("Log Retention: %d days\n", c.LogRetentionDays)
	fmt.Printf("Alert Retention: %d days\n", c.AlertRetentionDays)
	fmt.Printf("Device Retention: %d days\n", c.DeviceRetentionDays)
	fmt.Println("==========================================")
}

// Helper functions for environment variable parsing

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.Atoi(value); err == nil {
			return intValue
		}
	}
	return defaultValue
}

func getEnvFloat(key string, defaultValue float64) float64 {
	if value := os.Getenv(key); value != "" {
		if floatValue, err := strconv.ParseFloat(value, 64); err == nil {
			return floatValue
		}
	}
	return defaultValue
}

func getEnvBool(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		if boolValue, err := strconv.ParseBool(value); err == nil {
			return boolValue
		}
	}
	return defaultValue
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if duration, err := time.ParseDuration(value); err == nil {
			return duration
		}
	}
	return defaultValue
}
