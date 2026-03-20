package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

// ProcessInfo represents information about a running process
type ProcessInfo struct {
	PID         int32     `json:"pid"`
	Name        string    `json:"name"`
	Executable  string    `json:"executable"`
	CmdLine     string    `json:"cmdline"`
	CPUPercent  float64   `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	CreateTime  time.Time `json:"create_time"`
	Timestamp   time.Time `json:"timestamp"`
}

// LogEntry represents a log entry to be sent to the backend
type LogEntry struct {
	DeviceID    string        `json:"device_id"`
	Processes   []ProcessInfo `json:"processes"`
	Timestamp   time.Time     `json:"timestamp"`
	LogType     string        `json:"log_type"` // "process_scan", "new_process"
}

// Agent represents the EDR agent
type Agent struct {
	deviceID   string
	backendURL string
	processes  map[int32]ProcessInfo // Track known processes
}

// NewAgent creates a new EDR agent
func NewAgent(backendURL string) *Agent {
	// Generate device ID from hostname
	hostname, _ := os.Hostname()
	deviceID := fmt.Sprintf("device-%s", hostname)

	return &Agent{
		deviceID:   deviceID,
		backendURL: backendURL,
		processes:  make(map[int32]ProcessInfo),
	}
}

// collectProcesses collects all running processes
func (a *Agent) collectProcesses() ([]ProcessInfo, error) {
	var processList []ProcessInfo

	// Get all running processes
	pids, err := process.Pids()
	if err != nil {
		return nil, fmt.Errorf("failed to get PIDs: %v", err)
	}

	for _, pid := range pids {
		p, err := process.NewProcess(pid)
		if err != nil {
			continue // Skip processes we can't access
		}

		// Get process information
		name, _ := p.Name()
		exe, _ := p.Exe()
		cmdline, _ := p.Cmdline()
		cpuPercent, _ := p.CPUPercent()
		memPercent, _ := p.MemoryPercent()
		createTime, _ := p.CreateTime()

		// Convert create time from milliseconds to time.Time
		createTimeSec := time.Unix(createTime/1000, 0)

		processInfo := ProcessInfo{
			PID:           pid,
			Name:          name,
			Executable:    exe,
			CmdLine:       cmdline,
			CPUPercent:    cpuPercent,
			MemoryPercent: memPercent,
			CreateTime:    createTimeSec,
			Timestamp:     time.Now(),
		}

		processList = append(processList, processInfo)
	}

	return processList, nil
}

// detectNewProcesses compares current processes with known ones
func (a *Agent) detectNewProcesses(currentProcesses []ProcessInfo) []ProcessInfo {
	var newProcesses []ProcessInfo

	for _, proc := range currentProcesses {
		if _, exists := a.processes[proc.PID]; !exists {
			newProcesses = append(newProcesses, proc)
		}
	}

	return newProcesses
}

// sendLog sends log data to the backend
func (a *Agent) sendLog(logEntry LogEntry) error {
	jsonData, err := json.Marshal(logEntry)
	if err != nil {
		return fmt.Errorf("failed to marshal log: %v", err)
	}

	resp, err := http.Post(a.backendURL+"/api/logs", "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send log: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend returned status: %d", resp.StatusCode)
	}

	fmt.Printf("Log sent successfully at %v\n", time.Now().Format("15:04:05"))
	return nil
}

// run starts the agent main loop
func (a *Agent) run() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	fmt.Printf("EDR Agent started for device: %s\n", a.deviceID)
	fmt.Printf("Sending logs to: %s\n", a.backendURL)
	fmt.Println("Press Ctrl+C to stop...")

	// Initial process scan
	processes, err := a.collectProcesses()
	if err != nil {
		log.Printf("Error collecting initial processes: %v", err)
	} else {
		// Store initial processes
		for _, proc := range processes {
			a.processes[proc.PID] = proc
		}

		// Send initial scan log
		initialLog := LogEntry{
			DeviceID:  a.deviceID,
			Processes: processes,
			Timestamp: time.Now(),
			LogType:   "process_scan",
		}

		if err := a.sendLog(initialLog); err != nil {
			log.Printf("Error sending initial log: %v", err)
		}
	}

	// Main loop
	for {
		select {
		case <-ticker.C:
			// Collect current processes
			currentProcesses, err := a.collectProcesses()
			if err != nil {
				log.Printf("Error collecting processes: %v", err)
				continue
			}

			// Detect new processes
			newProcesses := a.detectNewProcesses(currentProcesses)

			// Send log if new processes detected
			if len(newProcesses) > 0 {
				logEntry := LogEntry{
					DeviceID:  a.deviceID,
					Processes: newProcesses,
					Timestamp: time.Now(),
					LogType:   "new_process",
				}

				if err := a.sendLog(logEntry); err != nil {
					log.Printf("Error sending new process log: %v", err)
				}

				// Update known processes
				for _, proc := range newProcesses {
					a.processes[proc.PID] = proc
				}
			}

			// Update known processes (remove terminated ones)
			currentProcessMap := make(map[int32]ProcessInfo)
			for _, proc := range currentProcesses {
				currentProcessMap[proc.PID] = proc
			}
			a.processes = currentProcessMap
		}
	}
}

func main() {
	// Configuration - supports both local and Docker environments
	backendURL := getEnv("BACKEND_URL", "http://localhost:8080")

	// Create and start agent
	agent := NewAgent(backendURL)
	agent.run()
}

// getEnv gets environment variable with default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
