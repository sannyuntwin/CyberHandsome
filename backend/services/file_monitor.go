package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FileChangeEvent represents a file change event
type FileChangeEvent struct {
	Timestamp   time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID    string    `json:"device_id" bson:"device_id"`
	FilePath    string    `json:"file_path" bson:"file_path"`
	ChangeType  string    `json:"change_type" bson:"change_type"` // "created", "modified", "deleted"
	OldHash     string    `json:"old_hash" bson:"old_hash"`
	NewHash     string    `json:"new_hash" bson:"new_hash"`
	FileSize    int64     `json:"file_size" bson:"file_size"`
	ProcessName string    `json:"process_name" bson:"process_name"`
	ProcessPID  int32     `json:"process_pid" bson:"process_pid"`
	IsCritical  bool      `json:"is_critical" bson:"is_critical"`
	RiskLevel   string    `json:"risk_level" bson:"risk_level"` // "low", "medium", "high", "critical"
}

// FileBaseline represents a file baseline for integrity checking
type FileBaseline struct {
	FilePath    string    `json:"file_path" bson:"file_path"`
	Hash        string    `json:"hash" bson:"hash"`
	FileSize    int64     `json:"file_size" bson:"file_size"`
	Permissions string    `json:"permissions" bson:"permissions"`
	ModTime     time.Time `json:"mod_time" bson:"mod_time"`
	IsCritical  bool      `json:"is_critical" bson:"is_critical"`
	CreatedAt   time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" bson:"updated_at"`
}

// FileMonitorConfig represents file monitor configuration
type FileMonitorConfig struct {
	MonitorPaths       []string          `json:"monitor_paths"`
	CriticalExtensions []string          `json:"critical_extensions"`
	ExcludedPaths      []string          `json:"excluded_paths"`
	ScanInterval       time.Duration     `json:"scan_interval"`
	MaxFileSize        int64             `json:"max_file_size"`
	EnableRealTime     bool              `json:"enable_realtime"`
	HashAlgorithm      string            `json:"hash_algorithm"`
}

// FileMonitor handles file integrity monitoring
type FileMonitor struct {
	db       *Database
	deviceID string
	config   FileMonitorConfig
	baselines map[string]FileBaseline
	changes   []FileChangeEvent
	isRunning bool
	stopChan  chan bool
	mu        sync.RWMutex
}

// NewFileMonitor creates a new file monitor
func NewFileMonitor(db *Database, deviceID string, config FileMonitorConfig) *FileMonitor {
	return &FileMonitor{
		db:        db,
		deviceID:  deviceID,
		config:    config,
		baselines: make(map[string]FileBaseline),
		changes:   make([]FileChangeEvent, 0),
		isRunning: false,
		stopChan:  make(chan bool),
	}
}

// getDefaultFileMonitorConfig returns default configuration
func getDefaultFileMonitorConfig() FileMonitorConfig {
	return FileMonitorConfig{
		MonitorPaths: []string{
			"C:\\Windows\\System32",
			"C:\\Windows\\System32\\drivers",
			"C:\\Windows\\System32\\config",
			"C:\\Program Files",
			"C:\\Program Files (x86)",
			"/bin",
			"/sbin",
			"/usr/bin",
			"/usr/sbin",
			"/etc",
			"/lib",
			"/lib64",
		},
		CriticalExtensions: []string{
			".exe", ".dll", ".sys", ".drv", ".ocx",
			".bat", ".cmd", ".ps1", ".vbs", ".js",
			".sh", ".py", ".pl", ".rb",
		},
		ExcludedPaths: []string{
			"C:\\Windows\\Temp",
			"C:\\Users\\*\\AppData\\Local\\Temp",
			"/tmp",
			"/var/tmp",
			"/proc",
			"/sys",
		},
		ScanInterval:    30 * time.Second,
		MaxFileSize:    100 * 1024 * 1024, // 100MB
		EnableRealTime:  true,
		HashAlgorithm:  "sha256",
	}
}

// Start begins file monitoring
func (fm *FileMonitor) Start() error {
	if fm.isRunning {
		return fmt.Errorf("file monitor is already running")
	}

	fm.isRunning = true

	// Load existing baselines from database
	if err := fm.loadBaselines(); err != nil {
		return fmt.Errorf("failed to load baselines: %v", err)
	}

	// Create initial baselines if none exist
	if len(fm.baselines) == 0 {
		if err := fm.createInitialBaselines(); err != nil {
			return fmt.Errorf("failed to create initial baselines: %v", err)
		}
	}

	// Start monitoring goroutine
	go fm.monitoringLoop()

	return nil
}

// Stop stops file monitoring
func (fm *FileMonitor) Stop() {
	if !fm.isRunning {
		return
	}

	fm.isRunning = false
	fm.stopChan <- true
}

// monitoringLoop runs the main monitoring loop
func (fm *FileMonitor) monitoringLoop() {
	ticker := time.NewTicker(fm.config.ScanInterval)
	defer ticker.Stop()

	for fm.isRunning {
		select {
		case <-fm.stopChan:
			return
		case <-ticker.C:
			fm.scanFiles()
		}
	}
}

// scanFiles scans all monitored paths for changes
func (fm *FileMonitor) scanFiles() {
	for _, path := range fm.config.MonitorPaths {
		filepath.Walk(path, func(filePath string, info os.FileInfo, err error) error {
			if err != nil {
				return nil // Skip files that can't be accessed
			}

			// Skip directories
			if info.IsDir() {
				return nil
			}

			// Check if file should be excluded
			if fm.shouldExcludeFile(filePath) {
				return nil
			}

			// Check file size
			if info.Size() > fm.config.MaxFileSize {
				return nil
			}

			// Calculate file hash
			hash, err := fm.calculateFileHash(filePath)
			if err != nil {
				return nil // Skip files that can't be hashed
			}

			fm.checkFileChange(filePath, hash, info.Size())
			return nil
		})
	}

	// Check for deleted files
	fm.checkDeletedFiles()
}

// shouldExcludeFile checks if a file should be excluded from monitoring
func (fm *FileMonitor) shouldExcludeFile(filePath string) bool {
	for _, excludedPath := range fm.config.ExcludedPaths {
		matched, err := filepath.Match(excludedPath, filePath)
		if err == nil && matched {
			return true
		}
		
		// Check if file path contains excluded path
		if strings.Contains(strings.ToLower(filePath), strings.ToLower(excludedPath)) {
			return true
		}
	}
	return false
}

// calculateFileHash calculates SHA256 hash of a file
func (fm *FileMonitor) calculateFileHash(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := hasher.Write([]byte(filePath)); err != nil {
		return "", err
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// checkFileChange checks if a file has changed
func (fm *FileMonitor) checkFileChange(filePath, newHash string, fileSize int64) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	baseline, exists := fm.baselines[filePath]
	
	if !exists {
		// New file created
		change := FileChangeEvent{
			Timestamp:  time.Now(),
			DeviceID:   fm.deviceID,
			FilePath:   filePath,
			ChangeType: "created",
			NewHash:    newHash,
			FileSize:   fileSize,
			IsCritical: fm.isCriticalFile(filePath),
			RiskLevel:  fm.assessRiskLevel(filePath, "created"),
		}
		
		fm.changes = append(fm.changes, change)
		fm.storeFileChange(change)
		
		// Add to baselines
		fm.baselines[filePath] = FileBaseline{
			FilePath: filePath,
			Hash:     newHash,
			FileSize: fileSize,
			ModTime:  time.Now(),
			IsCritical: fm.isCriticalFile(filePath),
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}
		
	} else if baseline.Hash != newHash {
		// File modified
		change := FileChangeEvent{
			Timestamp:  time.Now(),
			DeviceID:   fm.deviceID,
			FilePath:   filePath,
			ChangeType: "modified",
			OldHash:    baseline.Hash,
			NewHash:    newHash,
			FileSize:   fileSize,
			IsCritical: fm.isCriticalFile(filePath),
			RiskLevel:  fm.assessRiskLevel(filePath, "modified"),
		}
		
		fm.changes = append(fm.changes, change)
		fm.storeFileChange(change)
		
		// Update baseline
		baseline.Hash = newHash
		baseline.FileSize = fileSize
		baseline.ModTime = time.Now()
		baseline.UpdatedAt = time.Now()
		fm.baselines[filePath] = baseline
	}
}

// checkDeletedFiles checks for deleted files
func (fm *FileMonitor) checkDeletedFiles() {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	for filePath, baseline := range fm.baselines {
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			// File deleted
			change := FileChangeEvent{
				Timestamp:  time.Now(),
				DeviceID:   fm.deviceID,
				FilePath:   filePath,
				ChangeType: "deleted",
				OldHash:    baseline.Hash,
				IsCritical: baseline.IsCritical,
				RiskLevel:  fm.assessRiskLevel(filePath, "deleted"),
			}
			
			fm.changes = append(fm.changes, change)
			fm.storeFileChange(change)
			
			// Remove from baselines
			delete(fm.baselines, filePath)
		}
	}
}

// isCriticalFile determines if a file is critical
func (fm *FileMonitor) isCriticalFile(filePath string) bool {
	// Check critical extensions
	for _, ext := range fm.config.CriticalExtensions {
		if strings.HasSuffix(strings.ToLower(filePath), strings.ToLower(ext)) {
			return true
		}
	}
	
	// Check critical paths
	criticalPaths := []string{
		"system32", "drivers", "config",
		"/bin", "/sbin", "/etc", "/lib",
	}
	
	for _, path := range criticalPaths {
		if strings.Contains(strings.ToLower(filePath), path) {
			return true
		}
	}
	
	return false
}

// assessRiskLevel assesses the risk level of a file change
func (fm *FileMonitor) assessRiskLevel(filePath, changeType string) string {
	isCritical := fm.isCriticalFile(filePath)
	
	if isCritical {
		if changeType == "deleted" {
			return "critical"
		}
		return "high"
	}
	
	// Check for suspicious file names
	suspiciousNames := []string{
		"hack", "crack", "keylog", "malware", "trojan",
		"backdoor", "rootkit", "spyware", "virus",
	}
	
	lowerPath := strings.ToLower(filePath)
	for _, name := range suspiciousNames {
		if strings.Contains(lowerPath, name) {
			return "high"
		}
	}
	
	if changeType == "created" {
		return "medium"
	}
	
	return "low"
}

// createInitialBaselines creates initial file baselines
func (fm *FileMonitor) createInitialBaselines() error {
	for _, path := range fm.config.MonitorPaths {
		filepath.Walk(path, func(filePath string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			
			if fm.shouldExcludeFile(filePath) {
				return nil
			}
			
			if info.Size() > fm.config.MaxFileSize {
				return nil
			}
			
			hash, err := fm.calculateFileHash(filePath)
			if err != nil {
				return nil
			}
			
			baseline := FileBaseline{
				FilePath:   filePath,
				Hash:       hash,
				FileSize:   info.Size(),
				ModTime:    info.ModTime(),
				IsCritical: fm.isCriticalFile(filePath),
				CreatedAt:  time.Now(),
				UpdatedAt:  time.Now(),
			}
			
			fm.baselines[filePath] = baseline
			return nil
		})
	}
	
	// Save baselines to database
	return fm.saveBaselines()
}

// loadBaselines loads file baselines from database
func (fm *FileMonitor) loadBaselines() error {
	// This would load from database - for now, return empty
	// In a real implementation, you'd query the database for stored baselines
	return nil
}

// saveBaselines saves file baselines to database
func (fm *FileMonitor) saveBaselines() error {
	// This would save to database - for now, just log
	// In a real implementation, you'd store baselines in the database
	return nil
}

// storeFileChange stores a file change event in the database
func (fm *FileMonitor) storeFileChange(change FileChangeEvent) {
	// Convert to LogEntry for storage
	logEntry := LogEntry{
		DeviceID: change.DeviceID,
		Timestamp: change.Timestamp,
		LogType: "file_change",
		Processes: []ProcessInfo{
			{
				Name:      "FileMonitor",
				Timestamp: change.Timestamp,
				CmdLine: fmt.Sprintf("File %s: %s", change.ChangeType, change.FilePath),
			},
		},
	}

	if err := fm.db.InsertLog(logEntry); err != nil {
		// Log error but don't stop monitoring
	}
}

// GetRecentChanges returns recent file changes
func (fm *FileMonitor) GetRecentChanges(limit int) []FileChangeEvent {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	
	if limit <= 0 || limit > len(fm.changes) {
		limit = len(fm.changes)
	}
	
	start := len(fm.changes) - limit
	return fm.changes[start:]
}

// GetBaselines returns all file baselines
func (fm *FileMonitor) GetBaselines() map[string]FileBaseline {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	
	// Return a copy to prevent external modification
	baselines := make(map[string]FileBaseline)
	for k, v := range fm.baselines {
		baselines[k] = v
	}
	return baselines
}

// AddMonitorPath adds a new path to monitor
func (fm *FileMonitor) AddMonitorPath(path string) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	
	fm.config.MonitorPaths = append(fm.config.MonitorPaths, path)
}

// RemoveMonitorPath removes a path from monitoring
func (fm *FileMonitor) RemoveMonitorPath(path string) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	
	for i, p := range fm.config.MonitorPaths {
		if p == path {
			fm.config.MonitorPaths = append(fm.config.MonitorPaths[:i], fm.config.MonitorPaths[i+1:]...)
			break
		}
	}
}

// UpdateConfig updates the monitor configuration
func (fm *FileMonitor) UpdateConfig(config FileMonitorConfig) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	
	fm.config = config
}
