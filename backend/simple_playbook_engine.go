package main

import (
	"fmt"
	"time"
)

// SimplePlaybookEngine provides basic playbook automation
type SimplePlaybookEngine struct {
	playbooks map[string]SimplePlaybook
	isRunning bool
}

// SimplePlaybook represents a basic playbook
type SimplePlaybook struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Actions    []SimplePlaybookAction  `json:"actions"`
	Enabled     bool                   `json:"enabled"`
	CreatedAt   time.Time              `json:"created_at"`
}

// SimplePlaybookAction represents a basic action
type SimplePlaybookAction struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Timeout     time.Duration          `json:"timeout"`
}

// NewSimplePlaybookEngine creates a new simple playbook engine
func NewSimplePlaybookEngine() *SimplePlaybookEngine {
	return &SimplePlaybookEngine{
		playbooks: make(map[string]SimplePlaybook),
		isRunning: false,
	}
}

// Start starts the playbook engine
func (spe *SimplePlaybookEngine) Start() error {
	if spe.isRunning {
		return fmt.Errorf("playbook engine is already running")
	}
	
	spe.isRunning = true
	spe.loadDefaultPlaybooks()
	
	return nil
}

// Stop stops the playbook engine
func (spe *SimplePlaybookEngine) Stop() {
	spe.isRunning = false
}

// loadDefaultPlaybooks loads default playbooks
func (spe *SimplePlaybookEngine) loadDefaultPlaybooks() {
	// Malware containment playbook
	malwarePlaybook := SimplePlaybook{
		ID:          "playbook-malware-containment",
		Name:        "Malware Containment",
		Description: "Automated response for malware detection",
		Actions: []SimplePlaybookAction{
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
	phishingPlaybook := SimplePlaybook{
		ID:          "playbook-phishing-response",
		Name:        "Phishing Response",
		Description: "Automated response for phishing attacks",
		Actions: []SimplePlaybookAction{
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
	
	spe.playbooks[malwarePlaybook.ID] = malwarePlaybook
	spe.playbooks[phishingPlaybook.ID] = phishingPlaybook
}

// ListPlaybooks returns all playbooks
func (spe *SimplePlaybookEngine) ListPlaybooks() []SimplePlaybook {
	var playbooks []SimplePlaybook
	for _, playbook := range spe.playbooks {
		playbooks = append(playbooks, playbook)
	}
	return playbooks
}

// GetPlaybook returns a specific playbook
func (spe *SimplePlaybookEngine) GetPlaybook(id string) (SimplePlaybook, error) {
	playbook, exists := spe.playbooks[id]
	if !exists {
		return SimplePlaybook{}, fmt.Errorf("playbook not found: %s", id)
	}
	return playbook, nil
}

// ExecutePlaybook executes a playbook
func (spe *SimplePlaybookEngine) ExecutePlaybook(id string, triggerData map[string]interface{}, executedBy string) (string, error) {
	playbook, exists := spe.playbooks[id]
	if !exists {
		return "", fmt.Errorf("playbook not found: %s", id)
	}
	
	if !playbook.Enabled {
		return "", fmt.Errorf("playbook is disabled: %s", id)
	}
	
	// Create execution record
	executionID := fmt.Sprintf("exec-%s-%d", id, time.Now().Unix())
	
	// Execute actions asynchronously
	go spe.executePlaybookAsync(executionID, playbook, triggerData)
	
	return executionID, nil
}

// executePlaybookAsync executes a playbook asynchronously
func (spe *SimplePlaybookEngine) executePlaybookAsync(executionID string, playbook SimplePlaybook, triggerData map[string]interface{}) {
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
func (spe *SimplePlaybookEngine) GetStatistics() map[string]interface{} {
	return map[string]interface{}{
		"total_playbooks":     len(spe.playbooks),
		"enabled_playbooks":   spe.getEnabledPlaybookCount(),
		"is_running":         spe.isRunning,
	}
}

// getEnabledPlaybookCount returns number of enabled playbooks
func (spe *SimplePlaybookEngine) getEnabledPlaybookCount() int {
	count := 0
	for _, playbook := range spe.playbooks {
		if playbook.Enabled {
			count++
		}
	}
	return count
}
