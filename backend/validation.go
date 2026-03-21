package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

// ValidationError represents a validation error
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationResult represents validation result
type ValidationResult struct {
	Valid  bool              `json:"valid"`
	Errors []ValidationError `json:"errors,omitempty"`
}

// Validator provides input validation functions
type Validator struct {
	// Precompiled regex patterns
	emailRegex    *regexp.Regexp
	hostnameRegex *regexp.Regexp
	deviceIDRegex *regexp.Regexp
	processNameRegex *regexp.Regexp
	filePathRegex *regexp.Regexp
}

// NewValidator creates a new validator instance
func NewValidator() *Validator {
	return &Validator{
		emailRegex:         regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`),
		hostnameRegex:      regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`),
		deviceIDRegex:      regexp.MustCompile(`^[a-zA-Z0-9\-_\.]{3,64}$`),
		processNameRegex:   regexp.MustCompile(`^[a-zA-Z0-9\-\._\s]{1,255}$`),
		filePathRegex:      regexp.MustCompile(`^[a-zA-Z0-9\/\\\-_.\s]+$`),
	}
}

// ValidateEmail validates email format
func (v *Validator) ValidateEmail(email string) error {
	if !v.emailRegex.MatchString(email) {
		return fmt.Errorf("invalid email format")
	}
	if len(email) > 254 {
		return fmt.Errorf("email too long (max 254 characters)")
	}
	return nil
}

// ValidateHostname validates hostname format
func (v *Validator) ValidateHostname(hostname string) error {
	if !v.hostnameRegex.MatchString(hostname) {
		return fmt.Errorf("invalid hostname format")
	}
	if len(hostname) > 253 {
		return fmt.Errorf("hostname too long (max 253 characters)")
	}
	return nil
}

// ValidateDeviceID validates device ID format
func (v *Validator) ValidateDeviceID(deviceID string) error {
	if !v.deviceIDRegex.MatchString(deviceID) {
		return fmt.Errorf("invalid device ID format (alphanumeric, dash, underscore, dot, 3-64 chars)")
	}
	return nil
}

// ValidateProcessName validates process name
func (v *Validator) ValidateProcessName(name string) error {
	if !v.processNameRegex.MatchString(name) {
		return fmt.Errorf("invalid process name format")
	}
	if len(strings.TrimSpace(name)) == 0 {
		return fmt.Errorf("process name cannot be empty")
	}
	return nil
}

// ValidateFilePath validates file path
func (v *Validator) ValidateFilePath(path string) error {
	if !v.filePathRegex.MatchString(path) {
		return fmt.Errorf("invalid file path format")
	}
	
	// Check for path traversal attempts
	if strings.Contains(path, "../") || strings.Contains(path, "..\\") {
		return fmt.Errorf("path traversal detected")
	}
	
	return nil
}

// ValidateLogEntry validates a log entry
func (v *Validator) ValidateLogEntry(logEntry LogEntry) ValidationResult {
	var errors []ValidationError

	// Validate DeviceID
	if err := v.ValidateDeviceID(logEntry.DeviceID); err != nil {
		errors = append(errors, ValidationError{
			Field:   "device_id",
			Message: err.Error(),
		})
	}

	// Validate LogType
	validLogTypes := []string{"process_scan", "new_process", "network_activity", "file_change"}
	validLogType := false
	for _, logType := range validLogTypes {
		if logEntry.LogType == logType {
			validLogType = true
			break
		}
	}
	if !validLogType {
		errors = append(errors, ValidationError{
			Field:   "log_type",
			Message: fmt.Sprintf("invalid log type, must be one of: %v", validLogTypes),
		})
	}

	// Validate Processes
	if len(logEntry.Processes) == 0 && logEntry.LogType != "file_change" {
		errors = append(errors, ValidationError{
			Field:   "processes",
			Message: "at least one process is required",
		})
	}

	for i, process := range logEntry.Processes {
		fieldPrefix := fmt.Sprintf("processes[%d]", i)
		
		if err := v.ValidateProcessName(process.Name); err != nil {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.name", fieldPrefix),
				Message: err.Error(),
			})
		}

		if err := v.ValidateFilePath(process.Executable); err != nil {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.executable", fieldPrefix),
				Message: err.Error(),
			})
		}

		// Validate command line length
		if len(process.CmdLine) > 4096 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.cmdline", fieldPrefix),
				Message: "command line too long (max 4096 characters)",
			})
		}

		// Check for suspicious command line patterns
		suspiciousPatterns := []string{
			"powershell.*-enc",
			"cmd.*\\/c",
			"rundll32",
			"regsvr32",
			"certutil",
		}
		for _, pattern := range suspiciousPatterns {
			if matched, _ := regexp.MatchString(strings.ToLower(pattern), strings.ToLower(process.CmdLine)); matched {
				// This is just validation, not detection - allow but flag for review
				break
			}
		}
	}

	return ValidationResult{
		Valid:  len(errors) == 0,
		Errors: errors,
	}
}

// ValidateDevice validates a device
func (v *Validator) ValidateDevice(device Device) ValidationResult {
	var errors []ValidationError

	// Validate DeviceID
	if err := v.ValidateDeviceID(device.DeviceID); err != nil {
		errors = append(errors, ValidationError{
			Field:   "device_id",
			Message: err.Error(),
		})
	}

	// Validate Hostname
	if err := v.ValidateHostname(device.Hostname); err != nil {
		errors = append(errors, ValidationError{
			Field:   "hostname",
			Message: err.Error(),
		})
	}

	// Validate IP Address (basic format check)
	if device.IPAddress != "" {
		ipRegex := regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)
		if !ipRegex.MatchString(device.IPAddress) {
			errors = append(errors, ValidationError{
				Field:   "ip_address",
				Message: "invalid IP address format",
			})
		}
	}

	// Validate Status
	validStatuses := []string{"online", "offline", "maintenance"}
	validStatus := false
	for _, status := range validStatuses {
		if device.Status == status {
			validStatus = true
			break
		}
	}
	if !validStatus {
		errors = append(errors, ValidationError{
			Field:   "status",
			Message: fmt.Sprintf("invalid status, must be one of: %v", validStatuses),
		})
	}

	return ValidationResult{
		Valid:  len(errors) == 0,
		Errors: errors,
	}
}

// ValidateDetectionRule validates a detection rule
func (v *Validator) ValidateDetectionRule(rule DetectionRule) ValidationResult {
	var errors []ValidationError

	// Validate Name
	if strings.TrimSpace(rule.Name) == "" {
		errors = append(errors, ValidationError{
			Field:   "name",
			Message: "rule name is required",
		})
	}
	if len(rule.Name) > 255 {
		errors = append(errors, ValidationError{
			Field:   "name",
			Message: "rule name too long (max 255 characters)",
		})
	}

	// Validate Description
	if strings.TrimSpace(rule.Description) == "" {
		errors = append(errors, ValidationError{
			Field:   "description",
			Message: "rule description is required",
		})
	}
	if len(rule.Description) > 1000 {
		errors = append(errors, ValidationError{
			Field:   "description",
			Message: "description too long (max 1000 characters)",
		})
	}

	// Validate Severity
	validSeverities := []string{"low", "medium", "high", "critical"}
	validSeverity := false
	for _, severity := range validSeverities {
		if rule.Severity == severity {
			validSeverity = true
			break
		}
	}
	if !validSeverity {
		errors = append(errors, ValidationError{
			Field:   "severity",
			Message: fmt.Sprintf("invalid severity, must be one of: %v", validSeverities),
		})
	}

	// Validate at least one condition is set
	hasCondition := rule.ProcessName != "" || 
		rule.ProcessNameContains != "" || 
		rule.CmdLineContains != "" || 
		rule.ExecutablePath != "" || 
		rule.CPUThreshold > 0 || 
		rule.MemoryThreshold > 0

	if !hasCondition {
		errors = append(errors, ValidationError{
			Field:   "conditions",
			Message: "at least one detection condition must be specified",
		})
	}

	// Validate thresholds
	if rule.CPUThreshold < 0 || rule.CPUThreshold > 100 {
		errors = append(errors, ValidationError{
			Field:   "cpu_threshold",
			Message: "CPU threshold must be between 0 and 100",
		})
	}

	if rule.MemoryThreshold < 0 || rule.MemoryThreshold > 100 {
		errors = append(errors, ValidationError{
			Field:   "memory_threshold",
			Message: "memory threshold must be between 0 and 100",
		})
	}

	return ValidationResult{
		Valid:  len(errors) == 0,
		Errors: errors,
	}
}

// SanitizeInput sanitizes input to prevent injection attacks
func (v *Validator) SanitizeInput(input string) string {
	// Remove potential SQL injection patterns
	sqlPatterns := []string{
		"'",
		"\"",
		";",
		"--",
		"/*",
		"*/",
		"xp_",
		"sp_",
		"DROP",
		"DELETE",
		"INSERT",
		"UPDATE",
		"SELECT",
		"UNION",
		"EXEC",
	}

	sanitized := input
	for _, pattern := range sqlPatterns {
		sanitized = strings.ReplaceAll(sanitized, pattern, "")
	}

	// Remove HTML/JS injection patterns
	htmlPatterns := []string{
		"<script",
		"</script>",
		"javascript:",
		"onload=",
		"onerror=",
		"onclick=",
		"<iframe",
		"<object",
		"<embed",
	}

	for _, pattern := range htmlPatterns {
		sanitized = strings.ReplaceAll(strings.ToLower(sanitized), strings.ToLower(pattern), "")
	}

	return strings.TrimSpace(sanitized)
}

// ValidationMiddleware creates validation middleware
func (v *Validator) ValidationMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Add validator to context
		c.Set("validator", v)
		c.Next()
	}
}

// HandleValidationError handles validation errors
func (v *Validator) HandleValidationError(c *gin.Context, result ValidationResult) {
	if !result.Valid {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Validation failed",
			"details": result.Errors,
		})
		return
	}
}
