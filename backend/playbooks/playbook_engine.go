package main

import (
	"context"
	"fmt"
	"time"
)

// PlaybookEngine provides advanced playbook automation with SOAR capabilities
type PlaybookEngine struct {
	playbooks    map[string]Playbook
	executions   map[string]PlaybookExecution
	triggers     map[string]PlaybookTrigger
	actions      map[string]ActionHandler
	isRunning    bool
	config       PlaybookConfig
}

// Playbook represents an advanced playbook with conditional logic
type Playbook struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Category    string                 `json:"category"`
	Severity    string                 `json:"severity"`
	Triggers    []PlaybookTrigger      `json:"triggers"`
	Actions     []PlaybookAction       `json:"actions"`
	Conditions  []PlaybookCondition    `json:"conditions"`
	Variables   map[string]interface{} `json:"variables"`
	Enabled     bool                   `json:"enabled"`
	AutoRun     bool                   `json:"auto_run"`
	RetryPolicy RetryPolicy            `json:"retry_policy"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	CreatedBy   string                 `json:"created_by"`
	Tags        []string               `json:"tags"`
}

// PlaybookTrigger represents trigger conditions
type PlaybookTrigger struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "alert", "schedule", "manual", "webhook"
	Conditions  map[string]interface{} `json:"conditions"`
	Enabled     bool                   `json:"enabled"`
}

// PlaybookCondition represents conditional logic
type PlaybookCondition struct {
	ID          string      `json:"id"`
	Type        string      `json:"type"` // "if", "and", "or", "not"
	Expression  string      `json:"expression"`
	TrueActions []string    `json:"true_actions"`
	FalseActions []string   `json:"false_actions"`
}

// PlaybookAction represents an advanced action
type PlaybookAction struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Timeout     time.Duration          `json:"timeout"`
	RetryCount  int                    `json:"retry_count"`
	OnFailure   string                 `json:"on_failure"` // "continue", "stop", "goto"
	DependsOn   []string               `json:"depends_on"`
	Enabled     bool                   `json:"enabled"`
}

// PlaybookExecution represents a playbook execution
type PlaybookExecution struct {
	ID          string                    `json:"id"`
	PlaybookID  string                    `json:"playbook_id"`
	Status      string                    `json:"status"` // "running", "completed", "failed", "cancelled"
	StartTime   time.Time                 `json:"start_time"`
	EndTime     time.Time                 `json:"end_time"`
	TriggerData map[string]interface{}    `json:"trigger_data"`
	ExecutedBy  string                    `json:"executed_by"`
	Actions     []ActionExecution         `json:"actions"`
	Variables   map[string]interface{}    `json:"variables"`
	Error       string                    `json:"error,omitempty"`
	Metrics     ExecutionMetrics          `json:"metrics"`
}

// ActionExecution represents action execution status
type ActionExecution struct {
	ID          string                 `json:"id"`
	ActionID    string                 `json:"action_id"`
	Status      string                 `json:"status"`
	StartTime   time.Time              `json:"start_time"`
	EndTime     time.Time              `json:"end_time"`
	Input       map[string]interface{} `json:"input"`
	Output      map[string]interface{} `json:"output"`
	Error       string                 `json:"error,omitempty"`
	RetryCount  int                    `json:"retry_count"`
}

// RetryPolicy defines retry behavior
type RetryPolicy struct {
	MaxRetries    int           `json:"max_retries"`
	RetryInterval time.Duration `json:"retry_interval"`
	BackoffFactor float64       `json:"backoff_factor"`
}

// ExecutionMetrics tracks execution metrics
type ExecutionMetrics struct {
	TotalActions    int           `json:"total_actions"`
	CompletedActions int          `json:"completed_actions"`
	FailedActions   int           `json:"failed_actions"`
	Duration        time.Duration `json:"duration"`
}

// PlaybookConfig holds engine configuration
type PlaybookConfig struct {
	MaxConcurrentExecutions int           `json:"max_concurrent_executions"`
	DefaultTimeout          time.Duration `json:"default_timeout"`
	EnableLogging           bool          `json:"enable_logging"`
	LogRetentionDays       int           `json:"log_retention_days"`
}

// ActionHandler interface for action implementations
type ActionHandler interface {
	Execute(ctx ActionContext) error
	Validate(params map[string]interface{}) error
	GetMetadata() ActionMetadata
}

// ActionContext provides context for action execution
type ActionContext struct {
	ExecutionID string
	Action      PlaybookAction
	Variables   map[string]interface{}
	TriggerData map[string]interface{}
	Logger      interface{}
}

// ActionMetadata provides action metadata
type ActionMetadata struct {
	Name        string
	Description string
	Parameters  []ParameterDefinition
	Category    string
}

// ParameterDefinition defines action parameters
type ParameterDefinition struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Required    bool        `json:"required"`
	Default     interface{} `json:"default"`
	Description string      `json:"description"`
}

// NewPlaybookEngine creates a new advanced playbook engine
func NewPlaybookEngine() *PlaybookEngine {
	pe := &PlaybookEngine{
		playbooks:  make(map[string]Playbook),
		executions: make(map[string]PlaybookExecution),
		triggers:   make(map[string]PlaybookTrigger),
		actions:    make(map[string]ActionHandler),
		isRunning:  false,
		config: PlaybookConfig{
			MaxConcurrentExecutions: 10,
			DefaultTimeout:          30 * time.Minute,
			EnableLogging:           true,
			LogRetentionDays:        30,
		},
	}
	
	// Register built-in action handlers
	pe.registerBuiltinActions()
	
	return pe
}

// registerBuiltinActions registers built-in action handlers
func (pe *PlaybookEngine) registerBuiltinActions() {
	// Isolate action handler
	pe.actions["isolate"] = &IsolateActionHandler{}
	pe.actions["kill_process"] = &KillProcessActionHandler{}
	pe.actions["block_ip"] = &BlockIPActionHandler{}
	pe.actions["quarantine_file"] = &QuarantineFileActionHandler{}
	pe.actions["notify"] = &NotifyActionHandler{}
	pe.actions["create_ticket"] = &CreateTicketActionHandler{}
	pe.actions["collect_forensics"] = &CollectForensicsActionHandler{}
	pe.actions["run_script"] = &RunScriptActionHandler{}
	pe.actions["siem_forward"] = &SIEMForwardActionHandler{}
	pe.actions["threat_intel_check"] = &ThreatIntelCheckActionHandler{}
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

// loadDefaultPlaybooks loads comprehensive default playbooks
func (pe *PlaybookEngine) loadDefaultPlaybooks() {
	// Ransomware response playbook
	ransomwarePlaybook := Playbook{
		ID:          "playbook-ransomware-response",
		Name:        "Ransomware Response",
		Description: "Comprehensive response for ransomware attacks",
		Category:    "Malware",
		Severity:    "Critical",
		Triggers: []PlaybookTrigger{
			{
				ID:     "ransomware-detect",
				Type:   "alert",
				Conditions: map[string]interface{}{
					"alert_type": "ransomware",
					"severity":   ["high", "critical"],
				},
				Enabled: true,
			},
		},
		Actions: []PlaybookAction{
			{
				ID:     "immediate-isolation",
				Name:   "Immediate Network Isolation",
				Type:   "isolate",
				Parameters: map[string]interface{}{
					"endpoint_id": "${alert.endpoint_id}",
					"method":      "network",
					"preserve_dns": true,
				},
				Timeout:    30 * time.Second,
				RetryCount: 3,
				OnFailure:  "stop",
				Enabled:    true,
			},
			{
				ID:     "kill-malicious-processes",
				Name:   "Terminate Malicious Processes",
				Type:   "kill_process",
				Parameters: map[string]interface{}{
					"process_names": ["*.exe", "*.dll", "crypt*"],
					"force":         true,
					"preserve_system": true,
				},
				Timeout:    60 * time.Second,
				RetryCount: 2,
				OnFailure:  "continue",
				DependsOn:  []string{"immediate-isolation"},
				Enabled:    true,
			},
			{
				ID:     "collect-evidence",
				Name:   "Collect Forensic Evidence",
				Type:   "collect_forensics",
				Parameters: map[string]interface{}{
					"endpoint_id": "${alert.endpoint_id}",
					"evidence_types": ["memory", "disk", "registry", "network"],
					"preserve_chain": true,
				},
				Timeout:    5 * time.Minute,
				RetryCount: 1,
				OnFailure:  "continue",
				DependsOn:  []string{"kill-malicious-processes"},
				Enabled:    true,
			},
			{
				ID:     "block-c2-servers",
				Name:   "Block Command & Control Servers",
				Type:   "block_ip",
				Parameters: map[string]interface{}{
					"ips":        "${alert.c2_servers}",
					"duration":   "72h",
					"scope":      "global",
				},
				Timeout:    30 * time.Second,
				RetryCount: 3,
				OnFailure:  "continue",
				Enabled:    true,
			},
			{
				ID:     "notify-incident-response",
				Name:   "Notify Incident Response Team",
				Type:   "notify",
				Parameters: map[string]interface{}{
					"recipients":    ["incident-response@company.com", "ciso@company.com"],
					"subject":       "🚨 CRITICAL: Ransomware Attack Detected",
					"message":       "Ransomware detected on ${alert.endpoint_id}. Immediate response initiated.",
					"priority":      "critical",
					"channels":      ["email", "slack", "sms"],
				},
				Timeout:    60 * time.Second,
				RetryCount: 3,
				OnFailure:  "continue",
				Enabled:    true,
			},
			{
				ID:     "create-incident-ticket",
				Name:   "Create Incident Ticket",
				Type:   "create_ticket",
				Parameters: map[string]interface{}{
					"title":       "Ransomware Incident - ${alert.endpoint_id}",
					"severity":    "critical",
					"category":    "malware",
					"description": "Ransomware attack detected and contained. Forensic evidence collected.",
					"assignee":    "incident-response-team",
				},
				Timeout:    30 * time.Second,
				RetryCount: 2,
				OnFailure:  "continue",
				Enabled:    true,
			},
		},
		Conditions: []PlaybookCondition{
			{
				ID:         "check-backup",
				Type:       "if",
				Expression: "${has_backup} == true",
				TrueActions: []string{"restore-from-backup"},
				FalseActions: []string{"notify-no-backup"},
			},
		},
		Variables: map[string]interface{}{
			"has_backup": "${check_backup_availability(alert.endpoint_id)}",
		},
		Enabled:   true,
		AutoRun:   true,
		RetryPolicy: RetryPolicy{
			MaxRetries:    3,
			RetryInterval: 5 * time.Minute,
			BackoffFactor: 2.0,
		},
		CreatedAt: time.Now(),
		CreatedBy:  "system",
		Tags:      []string{"ransomware", "malware", "critical", "automated"},
	}
	
	// Advanced threat hunting playbook
	threatHuntingPlaybook := Playbook{
		ID:          "playbook-advanced-threat-hunting",
		Name:        "Advanced Threat Hunting",
		Description: "Automated threat hunting based on IOC indicators",
		Category:    "Threat Hunting",
		Severity:    "High",
		Triggers: []PlaybookTrigger{
			{
				ID:     "ioc-detected",
				Type:   "alert",
				Conditions: map[string]interface{}{
					"alert_type": "threat_intel",
					"confidence": ">= 0.8",
				},
				Enabled: true,
			},
			{
				ID:     "schedule-hunt",
				Type:   "schedule",
				Conditions: map[string]interface{}{
					"cron": "0 2 * * *", // Daily at 2 AM
				},
				Enabled: true,
			},
		},
		Actions: []PlaybookAction{
			{
				ID:     "query-endpoints",
				Name:   "Query Endpoints for IOCs",
				Type:   "run_script",
				Parameters: map[string]interface{}{
					"script":     "ioc_hunter.py",
					"parameters": {
						"iocs":     "${alert.indicators}",
						"timeframe": "7d",
						"scope":    "all",
					},
				},
				Timeout:    10 * time.Minute,
				RetryCount: 2,
				OnFailure:  "stop",
				Enabled:    true,
			},
			{
				ID:     "analyze-results",
				Name:   "Analyze Hunt Results",
				Type:   "threat_intel_check",
				Parameters: map[string]interface{}{
					"data":        "${query-endpoints.results}",
					"enrichment":  true,
					"correlation": true,
				},
				Timeout:    5 * time.Minute,
				RetryCount: 1,
				OnFailure:  "continue",
				DependsOn:  []string{"query-endpoints"},
				Enabled:    true,
			},
			{
				ID:     "generate-report",
				Name:   "Generate Threat Hunt Report",
				Type:   "create_ticket",
				Parameters: map[string]interface{}{
					"title":       "Threat Hunt Report - ${date}",
					"type":        "report",
					"content":     "${analyze-results.summary}",
					"artifacts":   "${analyze-results.artifacts}",
				},
				Timeout:    2 * time.Minute,
				RetryCount: 1,
				OnFailure:  "continue",
				DependsOn:  []string{"analyze-results"},
				Enabled:    true,
			},
		},
		Enabled:   true,
		AutoRun:   true,
		RetryPolicy: RetryPolicy{
			MaxRetries:    2,
			RetryInterval: 10 * time.Minute,
			BackoffFactor: 1.5,
		},
		CreatedAt: time.Now(),
		CreatedBy:  "system",
		Tags:      []string{"threat-hunting", "ioc", "automated", "intelligence"},
	}
	
	// Insider threat response playbook
	insiderThreatPlaybook := Playbook{
		ID:          "playbook-insider-threat-response",
		Name:        "Insider Threat Response",
		Description: "Response for potential insider threat activities",
		Category:    "Insider Threat",
		Severity:    "High",
		Triggers: []PlaybookTrigger{
			{
				ID:     "anomaly-detected",
				Type:   "alert",
				Conditions: map[string]interface{}{
					"alert_type": "behavioral_anomaly",
					"risk_score": ">= 0.7",
				},
				Enabled: true,
			},
		},
		Actions: []PlaybookAction{
			{
				ID:     "escalate-privileges",
				Name:   "Escalate Monitoring Privileges",
				Type:   "run_script",
				Parameters: map[string]interface{}{
					"script":     "escalate_monitoring.sh",
					"user_id":    "${alert.user_id}",
					"duration":   "24h",
				},
				Timeout:    60 * time.Second,
				RetryCount: 2,
				OnFailure:  "continue",
				Enabled:    true,
			},
			{
				ID:     "collect-user-activity",
				Name:   "Collect User Activity Data",
				Type:   "collect_forensics",
				Parameters: map[string]interface{}{
					"user_id":      "${alert.user_id}",
					"timeframe":   "7d",
					"data_types":  ["file_access", "network", "process", "authentication"],
				},
				Timeout:    5 * time.Minute,
				RetryCount: 1,
				OnFailure:  "continue",
				Enabled:    true,
			},
			{
				ID:     "notify-hr-and-legal",
				Name:   "Notify HR and Legal Teams",
				Type:   "notify",
				Parameters: map[string]interface{}{
					"recipients": ["hr@company.com", "legal@company.com"],
					"subject":    "Insider Threat Investigation - ${alert.user_id}",
					"message":    "Potential insider threat activity detected. Investigation initiated.",
					"priority":   "high",
					"confidential": true,
				},
				Timeout:    60 * time.Second,
				RetryCount: 3,
				OnFailure:  "continue",
				Enabled:    true,
			},
		},
		Enabled:   true,
		AutoRun:   false, // Requires manual approval
		RetryPolicy: RetryPolicy{
			MaxRetries:    2,
			RetryInterval: 30 * time.Minute,
			BackoffFactor: 1.5,
		},
		CreatedAt: time.Now(),
		CreatedBy:  "system",
		Tags:      []string{"insider-threat", "behavioral", "investigation"},
	}
	
	pe.playbooks[ransomwarePlaybook.ID] = ransomwarePlaybook
	pe.playbooks[threatHuntingPlaybook.ID] = threatHuntingPlaybook
	pe.playbooks[insiderThreatPlaybook.ID] = insiderThreatPlaybook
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

// ExecutePlaybook executes a playbook with advanced features
func (pe *PlaybookEngine) ExecutePlaybook(id string, triggerData map[string]interface{}, executedBy string) (string, error) {
	playbook, exists := pe.playbooks[id]
	if !exists {
		return "", fmt.Errorf("playbook not found: %s", id)
	}
	
	if !playbook.Enabled {
		return "", fmt.Errorf("playbook is disabled: %s", id)
	}
	
	// Check concurrent execution limit
	if pe.getRunningExecutionCount() >= pe.config.MaxConcurrentExecutions {
		return "", fmt.Errorf("maximum concurrent executions reached")
	}
	
	// Create execution record
	executionID := fmt.Sprintf("exec-%s-%d", id, time.Now().Unix())
	execution := PlaybookExecution{
		ID:          executionID,
		PlaybookID:  id,
		Status:      "running",
		StartTime:   time.Now(),
		TriggerData: triggerData,
		ExecutedBy:  executedBy,
		Actions:     make([]ActionExecution, 0),
		Variables:   make(map[string]interface{}),
		Metrics:     ExecutionMetrics{},
	}
	
	// Initialize variables with trigger data and playbook variables
	for k, v := range triggerData {
		execution.Variables[k] = v
	}
	for k, v := range playbook.Variables {
		execution.Variables[k] = v
	}
	
	pe.executions[executionID] = execution
	
	// Execute actions asynchronously
	go pe.executePlaybookAsync(executionID, playbook)
	
	return executionID, nil
}

// executePlaybookAsync executes a playbook with advanced logic
func (pe *PlaybookEngine) executePlaybookAsync(executionID string, playbook Playbook) {
	execution, exists := pe.executions[executionID]
	if !exists {
		return
	}
	
	defer func() {
		execution.EndTime = time.Now()
		execution.Metrics.Duration = execution.EndTime.Sub(execution.StartTime)
		pe.executions[executionID] = execution
	}()
	
	fmt.Printf("Executing playbook %s with execution ID %s\n", playbook.ID, executionID)
	
	// Execute actions with dependency resolution
	executedActions := make(map[string]bool)
	for _, action := range playbook.Actions {
		if !action.Enabled {
			continue
		}
		
		// Check dependencies
		if !pe.checkDependencies(action.DependsOn, executedActions) {
			continue
		}
		
		// Execute action with retry logic
		err := pe.executeActionWithRetry(executionID, action, execution.Variables, execution.TriggerData)
		if err != nil {
			execution.Error = err.Error()
			if action.OnFailure == "stop" {
				execution.Status = "failed"
				return
			}
		}
		
		executedActions[action.ID] = true
	}
	
	execution.Status = "completed"
	fmt.Printf("Playbook execution completed: %s\n", executionID)
}

// executeActionWithRetry executes an action with retry logic
func (pe *PlaybookEngine) executeActionWithRetry(executionID string, action PlaybookAction, variables, triggerData map[string]interface{}) error {
	execution := pe.executions[executionID]
	
	actionExecution := ActionExecution{
		ID:         fmt.Sprintf("%s-%s", executionID, action.ID),
		ActionID:   action.ID,
		Status:     "running",
		StartTime:  time.Now(),
		Input:      action.Parameters,
		Output:     make(map[string]interface{}),
		RetryCount: 0,
	}
	
	var lastErr error
	for attempt := 0; attempt <= action.RetryCount; attempt++ {
		actionExecution.RetryCount = attempt
		
		// Get action handler
		handler, exists := pe.actions[action.Type]
		if !exists {
			lastErr = fmt.Errorf("action handler not found: %s", action.Type)
			continue
		}
		
		// Create action context
		ctx := ActionContext{
			ExecutionID: executionID,
			Action:      action,
			Variables:   variables,
			TriggerData: triggerData,
			Logger:      nil, // TODO: Implement logger
		}
		
		// Execute action with timeout
		timeoutCtx, cancel := context.WithTimeout(context.Background(), action.Timeout)
		done := make(chan error, 1)
		
		go func() {
			done <- handler.Execute(ctx)
		}()
		
		select {
		case err := <-done:
			cancel()
			if err != nil {
				lastErr = err
				fmt.Printf("Action %s failed (attempt %d): %v\n", action.ID, attempt+1, err)
				time.Sleep(time.Duration(float64(action.Timeout) * 0.1)) // Wait before retry
				continue
			}
			
			// Action succeeded
			actionExecution.Status = "completed"
			actionExecution.EndTime = time.Now()
			lastErr = nil
			break
			
		case <-timeoutCtx.Done():
			cancel()
			lastErr = fmt.Errorf("action timeout after %v", action.Timeout)
			fmt.Printf("Action %s timed out (attempt %d)\n", action.ID, attempt+1)
			continue
		}
	}
	
	if lastErr != nil {
		actionExecution.Status = "failed"
		actionExecution.Error = lastErr.Error()
	}
	
	actionExecution.EndTime = time.Now()
	execution.Actions = append(execution.Actions, actionExecution)
	execution.Metrics.TotalActions++
	if actionExecution.Status == "completed" {
		execution.Metrics.CompletedActions++
	} else {
		execution.Metrics.FailedActions++
	}
	
	pe.executions[executionID] = execution
	return lastErr
}

// checkDependencies checks if action dependencies are satisfied
func (pe *PlaybookEngine) checkDependencies(dependencies []string, executedActions map[string]bool) bool {
	for _, dep := range dependencies {
		if !executedActions[dep] {
			return false
		}
	}
	return true
}

// getRunningExecutionCount returns number of running executions
func (pe *PlaybookEngine) getRunningExecutionCount() int {
	count := 0
	for _, execution := range pe.executions {
		if execution.Status == "running" {
			count++
		}
	}
	return count
}

// GetStatistics returns comprehensive playbook engine statistics
func (pe *PlaybookEngine) GetStatistics() map[string]interface{} {
	stats := map[string]interface{}{
		"total_playbooks":       len(pe.playbooks),
		"enabled_playbooks":     pe.getEnabledPlaybookCount(),
		"is_running":           pe.isRunning,
		"total_executions":     len(pe.executions),
		"running_executions":   pe.getRunningExecutionCount(),
		"completed_executions": pe.getExecutionCountByStatus("completed"),
		"failed_executions":    pe.getExecutionCountByStatus("failed"),
		"max_concurrent":       pe.config.MaxConcurrentExecutions,
	}
	
	// Add execution metrics
	if len(pe.executions) > 0 {
		var totalDuration time.Duration
		var totalActions, completedActions int
		
		for _, execution := range pe.executions {
			totalDuration += execution.Metrics.Duration
			totalActions += execution.Metrics.TotalActions
			completedActions += execution.Metrics.CompletedActions
		}
		
		stats["avg_execution_duration"] = totalDuration / time.Duration(len(pe.executions))
		stats["total_actions_executed"] = totalActions
		stats["action_success_rate"] = float64(completedActions) / float64(totalActions) * 100
	}
	
	return stats
}

// GetExecution returns a specific execution
func (pe *PlaybookEngine) GetExecution(executionID string) (PlaybookExecution, error) {
	execution, exists := pe.executions[executionID]
	if !exists {
		return PlaybookExecution{}, fmt.Errorf("execution not found: %s", executionID)
	}
	return execution, nil
}

// GetAllExecutions returns all executions
func (pe *PlaybookEngine) GetAllExecutions() []PlaybookExecution {
	var executions []PlaybookExecution
	for _, execution := range pe.executions {
		executions = append(executions, execution)
	}
	return executions
}

// CancelExecution cancels a running execution
func (pe *PlaybookEngine) CancelExecution(executionID string) error {
	execution, exists := pe.executions[executionID]
	if !exists {
		return fmt.Errorf("execution not found: %s", executionID)
	}
	
	if execution.Status != "running" {
		return fmt.Errorf("execution is not running: %s", executionID)
	}
	
	execution.Status = "cancelled"
	execution.EndTime = time.Now()
	execution.Metrics.Duration = execution.EndTime.Sub(execution.StartTime)
	pe.executions[executionID] = execution
	
	return nil
}

// CreatePlaybook creates a new playbook
func (pe *PlaybookEngine) CreatePlaybook(playbook Playbook) error {
	if _, exists := pe.playbooks[playbook.ID]; exists {
		return fmt.Errorf("playbook already exists: %s", playbook.ID)
	}
	
	playbook.CreatedAt = time.Now()
	playbook.UpdatedAt = time.Now()
	pe.playbooks[playbook.ID] = playbook
	
	return nil
}

// UpdatePlaybook updates an existing playbook
func (pe *PlaybookEngine) UpdatePlaybook(playbook Playbook) error {
	if _, exists := pe.playbooks[playbook.ID]; !exists {
		return fmt.Errorf("playbook not found: %s", playbook.ID)
	}
	
	playbook.UpdatedAt = time.Now()
	pe.playbooks[playbook.ID] = playbook
	
	return nil
}

// DeletePlaybook deletes a playbook
func (pe *PlaybookEngine) DeletePlaybook(id string) error {
	if _, exists := pe.playbooks[id]; !exists {
		return fmt.Errorf("playbook not found: %s", id)
	}
	
	delete(pe.playbooks, id)
	return nil
}

// getExecutionCountByStatus returns execution count by status
func (pe *PlaybookEngine) getExecutionCountByStatus(status string) int {
	count := 0
	for _, execution := range pe.executions {
		if execution.Status == status {
			count++
		}
	}
	return count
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
