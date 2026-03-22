package main

import (
	"time"
)

// NetworkInfo represents network connection information
type NetworkInfo struct {
	LocalAddress  string    `json:"local_address"`
	RemoteAddress string    `json:"remote_address"`
	Port         int       `json:"port"`
	Protocol     string    `json:"protocol"`
	State        string    `json:"state"`
	PID          int32     `json:"pid"`
	ProcessName  string    `json:"process_name"`
	BytesReceived int64     `json:"bytes_received"`
	BytesSent    int64     `json:"bytes_sent"`
	Timestamp    time.Time `json:"timestamp"`
}

// FileInfo represents file operation information
type FileInfo struct {
	Path         string    `json:"path"`
	Operation    string    `json:"operation"` // "create", "modify", "delete"
	Size         int64     `json:"size"`
	Hash         string    `json:"hash"`
	Permissions  string    `json:"permissions"`
	PID          int32     `json:"pid"`
	ProcessName  string    `json:"process_name"`
	Timestamp    time.Time `json:"timestamp"`
}

// ProcessInfo represents process information from agent
type ProcessInfo struct {
	PID            int32     `json:"pid" bson:"pid"`
	Name           string    `json:"name" bson:"name"`
	Executable     string    `json:"executable" bson:"executable"`
	CmdLine        string    `json:"cmdline" bson:"cmdline"`
	CPUPercent     float64   `json:"cpu_percent" bson:"cpu_percent"`
	MemoryPercent  float64   `json:"memory_percent" bson:"memory_percent"`
	CreateTime     time.Time `json:"create_time" bson:"create_time"`
	Timestamp      time.Time `json:"timestamp" bson:"timestamp"`
}

// LogEntry represents a log entry from agent
type LogEntry struct {
	ID        string        `json:"id" bson:"_id,omitempty"`
	DeviceID  string        `json:"device_id" bson:"device_id"`
	Processes []ProcessInfo `json:"processes" bson:"processes"`
	Timestamp time.Time     `json:"timestamp" bson:"timestamp"`
	LogType   string        `json:"log_type" bson:"log_type"` // "process_scan", "new_process"
}

// Device represents an endpoint device
type Device struct {
	ID          string    `json:"id" bson:"_id,omitempty"`
	DeviceID    string    `json:"device_id" bson:"device_id"`
	Hostname    string    `json:"hostname" bson:"hostname"`
	IPAddress   string    `json:"ip_address" bson:"ip_address"`
	OS          string    `json:"os" bson:"os"`
	Status      string    `json:"status" bson:"status"` // "online", "offline"
	LastSeen    time.Time `json:"last_seen" bson:"last_seen"`
	CreatedAt   time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" bson:"updated_at"`
}

// Alert represents a security alert
type Alert struct {
	ID          string    `json:"id" bson:"_id,omitempty"`
	DeviceID    string    `json:"device_id" bson:"device_id"`
	RuleName    string    `json:"rule_name" bson:"rule_name"`
	Severity    string    `json:"severity" bson:"severity"` // "low", "medium", "high", "critical"
	Description string    `json:"description" bson:"description"`
	ProcessInfo ProcessInfo `json:"process_info" bson:"process_info"`
	Timestamp   time.Time `json:"timestamp" bson:"timestamp"`
	Status      string    `json:"status" bson:"status"` // "open", "investigating", "resolved"
}

// DetectionRule represents a security rule
type DetectionRule struct {
	ID          string `json:"id" bson:"_id,omitempty"`
	Name        string `json:"name" bson:"name"`
	Description string `json:"description" bson:"description"`
	Severity    string `json:"severity" bson:"severity"`
	Enabled     bool   `json:"enabled" bson:"enabled"`
	
	// Rule conditions
	ProcessName     string `json:"process_name" bson:"process_name"`      // Exact match
	ProcessNameContains string `json:"process_name_contains" bson:"process_name_contains"` // Contains
	CmdLineContains string `json:"cmdline_contains" bson:"cmdline_contains"` // Command line contains
	ExecutablePath  string `json:"executable_path" bson:"executable_path"`  // Exact path
	CPUThreshold    float64 `json:"cpu_threshold" bson:"cpu_threshold"`    // CPU usage threshold
	MemoryThreshold float64 `json:"memory_threshold" bson:"memory_threshold"` // Memory threshold
}
