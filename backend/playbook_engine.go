package main

import (
	"fmt"
	"time"
)

// PlaybookEngine provides basic playbook automation
type PlaybookEngine struct {
	playbooks map[string]Playbook
	isRunning bool
}

// Playbook represents a basic playbook
type Playbook struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Actions    []PlaybookAction  `json:"actions"`
	Enabled     bool                   `json:"enabled"`
	CreatedAt   time.Time              `json:"created_at"`
}

// PlaybookAction represents a basic action
type PlaybookAction struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Timeout     time.Duration          `json:"timeout"`
}

// NewPlaybookEngine creates a new playbook engine
func NewPlaybookEngine() *PlaybookEngine {
	return &PlaybookEngine{
		playbooks: make(map[string]Playbook),
		isRunning: false,
	}
}

// Start starts the playbook engine
func (pe *PlaybookEngine) Start() error {
	if pe.isRunning {
		return fmt.Errorf("playbook engine is already running")
	}
	
	pe.isRunning = true
	pe.loadDefaultPlaybooks()
	
	return nil
}

// Stop stops the playbook engine
func (pe *PlaybookEngine) Stop() {
	pe.isRunning = false
}

// loadDefaultPlaybooks loads default playbooks
func (pe *PlaybookEngine) loadDefaultPlaybooks() {
	// Malware containment playbook
	malwarePlaybook := Playbook{
		ID:          "playbook-malware-containment",
		Name:        "Malware Containment",
		Description: "Automated response for malware detection",
		Actions: []PlaybookAction{
			{
				ID:         "isolate-endpoint",
				Name:       "Isolate Infected Endpoint",
				Type:       "isolate",
				Parameters: map[string]interface{}{
					"endpoint_id": "${alert.endpoint_id}",
					"method":      "network",
				},
				Timeout: 30 * time.Second,
			},
			{
				ID:         "kill-process",
				Name:       "Terminate Malicious Process",
				Type:       "kill_process",
				Parameters: map[string]interface{}{
					"process_id": "${alert.process_id}",
					"force":      true,
				},
				Timeout: 10 * time.Second,
			},
			{
				ID:         "notify-team",
				Name:       "Notify Security Team",
				Type:       "notify",
				Parameters: map[string]interface{}{
					"recipients": []string{"security-team@company.com"},
					"subject":    "Malware Detected - ${alert.severity}",
					"message":   "Malware detected on endpoint ${alert.endpoint_id}",
				},
				Timeout: 10 * time.Second,
			},
		},
		Enabled:   true,
		CreatedAt: time.Now(),
	}
	
	// Phishing response playbook
	phishingPlaybook := Playbook{
		ID:          "playbook-phishing-response",
		Name:        "Phishing Response",
		Description: "Automated response for phishing attacks",
		Actions: []PlaybookAction{
			{
				ID:         "block-sender",
				Name:       "Block Phishing Sender",
				Type:       "block",
				Parameters: map[string]interface{}{
					"email": "${alert.sender_email}",
					"type":  "email",
				},
				Timeout: 10 * time.Second,
			},
			{
				ID:         "notify-users",
				Name:       "Notify Affected Users",
				Type:       "notify",
				Parameters: map[string]interface{}{
					"recipients": "${alert.email_recipients}",
					"subject":    "Security Alert: Phishing Email Detected",
					"message":    "A phishing email was detected and deleted.",
				},
				Timeout: 60 * time.Second,
			},
		},
		Enabled:   true,
		CreatedAt: time.Now(),
	}
	
	pe.playbooks[malwarePlaybook.ID] = malwarePlaybook
	pe.playbooks[phishingPlaybook.ID] = phishingPlaybook
}

// ListPlaybooks returns all playbooks
func (pe *PlaybookEngine) ListPlaybooks() []Playbook {
	var playbooks []Playbook
	for _, playbook := range pe.playbooks {
		playbooks = append(playbooks, playbook)
	}
	return playbooks
}

// GetPlaybook returns a specific playbook
func (pe *PlaybookEngine) GetPlaybook(id string) (Playbook, error) {
	playbook, exists := pe.playbooks[id]
	if !exists {
		return Playbook{}, fmt.Errorf("playbook not found: %s", id)
	}
	return playbook, nil
}

// ExecutePlaybook executes a playbook
func (pe *PlaybookEngine) ExecutePlaybook(id string, triggerData map[string]interface{}, executedBy string) (string, error) {
	playbook, exists := pe.playbooks[id]
	if !exists {
		return "", fmt.Errorf("playbook not found: %s", id)
	}
	
	if !playbook.Enabled {
		return "", fmt.Errorf("playbook is disabled: %s", id)
	}
	
	// Create execution record
	executionID := fmt.Sprintf("exec-%s-%d", id, time.Now().Unix())
	
	// Execute actions asynchronously
	go pe.executePlaybookAsync(executionID, playbook, triggerData)
	
	return executionID, nil
}

// executePlaybookAsync executes a playbook asynchronously
func (pe *PlaybookEngine) executePlaybookAsync(executionID string, playbook Playbook, triggerData map[string]interface{}) {
	fmt.Printf("Executing playbook %s with execution ID %s\n", playbook.ID, executionID)
	
	// Execute each action
	for _, action := range playbook.Actions {
		fmt.Printf("Executing action: %s (%s)\n", action.Name, action.Type)
		
		// In a real implementation, this would:
		// 1. Substitute variables in parameters
		// 2. Execute the action based on type
		// 3. Handle timeouts and retries
		// 4. Log results
		
		// For now, just simulate execution
		time.Sleep(100 * time.Millisecond)
		fmt.Printf("Action %s completed\n", action.ID)
	}
	
	fmt.Printf("Playbook execution completed: %s\n", executionID)
}

// GetStatistics returns playbook engine statistics
func (pe *PlaybookEngine) GetStatistics() map[string]interface{} {
	return map[string]interface{}{
		"total_playbooks":     len(pe.playbooks),
		"enabled_playbooks":   pe.getEnabledPlaybookCount(),
		"is_running":         pe.isRunning,
	}
}

// getEnabledPlaybookCount returns number of enabled playbooks
func (pe *PlaybookEngine) getEnabledPlaybookCount() int {
	count := 0
	for _, playbook := range pe.playbooks {
		if playbook.Enabled {
			count++
		}
	}
	return count
}
