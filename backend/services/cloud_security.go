package main

import (
	"context"
	"fmt"
	"time"
)

// CloudSecurityEngine provides cloud security monitoring and protection
type CloudSecurityEngine struct {
	providers    map[string]CloudProvider
	monitors     map[string]CloudMonitor
	policies     map[string]CloudPolicy
	alerts       []CloudAlert
	isRunning    bool
	config       CloudConfig
}

// CloudProvider represents a cloud service provider
type CloudProvider struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "aws", "azure", "gcp"
	Enabled     bool                   `json:"enabled"`
	Credentials map[string]interface{} `json:"credentials"`
	Regions     []string               `json:"regions"`
	Services    []string               `json:"services"`
	Config      map[string]interface{} `json:"config"`
	LastSync    time.Time              `json:"last_sync"`
	Status      string                 `json:"status"`
}

// CloudMonitor represents a cloud security monitor
type CloudMonitor struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	ProviderID  string                 `json:"provider_id"`
	Type        string                 `json:"type"` // "iam", "storage", "network", "compute", "database"
	Enabled     bool                   `json:"enabled"`
	Schedule    string                 `json:"schedule"` // Cron expression
	Parameters  map[string]interface{} `json:"parameters"`
	LastRun     *time.Time             `json:"last_run,omitempty"`
	NextRun     time.Time              `json:"next_run"`
	AlertCount   int                    `json:"alert_count"`
	RiskScore   int                    `json:"risk_score"`
}

// CloudPolicy represents a cloud security policy
type CloudPolicy struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Category    string                 `json:"category"` // "compliance", "security", "cost"
	Provider    string                 `json:"provider"`
	Service     string                 `json:"service"`
	Rules       []CloudPolicyRule      `json:"rules"`
	Enabled     bool                   `json:"enabled"`
	Severity    string                 `json:"severity"`
	AutoRemediate bool                 `json:"auto_remediate"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// CloudPolicyRule represents a single policy rule
type CloudPolicyRule struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Condition   string                 `json:"condition"`
	Action      string                 `json:"action"` // "alert", "block", "remediate"
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

// CloudAlert represents a cloud security alert
type CloudAlert struct {
	ID          string                 `json:"id"`
	ProviderID  string                 `json:"provider_id"`
	MonitorID   string                 `json:"monitor_id"`
	PolicyID    string                 `json:"policy_id,omitempty"`
	Type        string                 `json:"type"`
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Resource    CloudResource          `json:"resource"`
	Timestamp   time.Time              `json:"timestamp"`
	Status      string                 `json:"status"` // "open", "investigating", "resolved", "false_positive"
	Assignee    string                 `json:"assignee,omitempty"`
	Tags        []string               `json:"tags"`
	Metadata    map[string]interface{} `json:"metadata"`
	Remediated  bool                   `json:"remediated"`
}

// CloudResource represents a cloud resource
type CloudResource struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Type         string                 `json:"type"`
	Provider     string                 `json:"provider"`
	Region       string                 `json:"region"`
	Service      string                 `json:"service"`
	Owner        string                 `json:"owner"`
	CreatedAt    time.Time              `json:"created_at"`
	LastModified time.Time              `json:"last_modified"`
	Tags         map[string]string       `json:"tags"`
	Metadata     map[string]interface{} `json:"metadata"`
	RiskScore    int                    `json:"risk_score"`
}

// CloudConfig holds cloud security configuration
type CloudConfig struct {
	ScanInterval        time.Duration `json:"scan_interval"`
	MaxConcurrentScans int          `json:"max_concurrent_scans"`
	EnableAutoRemediation bool       `json:"enable_auto_remediation"`
	RetentionDays      int          `json:"retention_days"`
	ComplianceFrameworks []string    `json:"compliance_frameworks"`
}

// NewCloudSecurityEngine creates a new cloud security engine
func NewCloudSecurityEngine() *CloudSecurityEngine {
	engine := &CloudSecurityEngine{
		providers: make(map[string]CloudProvider),
		monitors:  make(map[string]CloudMonitor),
		policies:  make(map[string]CloudPolicy),
		alerts:    make([]CloudAlert, 0),
		isRunning: false,
		config: CloudConfig{
			ScanInterval:        30 * time.Minute,
			MaxConcurrentScans: 5,
			EnableAutoRemediation: true,
			RetentionDays:      90,
			ComplianceFrameworks: []string{"CIS", "NIST", "SOC2", "GDPR"},
		},
	}
	
	engine.loadDefaultProviders()
	engine.loadDefaultMonitors()
	engine.loadDefaultPolicies()
	
	return engine
}

// Start starts the cloud security engine
func (cse *CloudSecurityEngine) Start() error {
	if cse.isRunning {
		return fmt.Errorf("cloud security engine is already running")
	}
	
	cse.isRunning = true
	go cse.runScheduledScans()
	
	return nil
}

// Stop stops the cloud security engine
func (cse *CloudSecurityEngine) Stop() {
	cse.isRunning = false
}

// loadDefaultProviders loads default cloud providers
func (cse *CloudSecurityEngine) loadDefaultProviders() {
	providers := []CloudProvider{
		{
			ID:      "aws-prod",
			Name:    "AWS Production",
			Type:    "aws",
			Enabled: true,
			Regions: []string{"us-east-1", "us-west-2", "eu-west-1"},
			Services: []string{"EC2", "S3", "RDS", "IAM", "VPC"},
			Config: map[string]interface{}{
				"account_id": "123456789012",
				"environment": "production",
			},
			Status: "connected",
		},
		{
			ID:      "azure-prod",
			Name:    "Azure Production",
			Type:    "azure",
			Enabled: true,
			Regions: []string{"eastus", "westus2", "westeurope"},
			Services: []string{"Virtual Machines", "Storage", "SQL Database", "Active Directory"},
			Config: map[string]interface{}{
				"subscription_id": "abcdef12-3456-7890-abcd-ef1234567890",
				"tenant_id": "ghijkl12-3456-7890-ghij-kl1234567890",
				"environment": "production",
			},
			Status: "connected",
		},
		{
			ID:      "gcp-prod",
			Name:    "GCP Production",
			Type:    "gcp",
			Enabled: false, // Disabled for demo
			Regions: []string{"us-central1", "us-west1", "europe-west1"},
			Services: []string{"Compute Engine", "Cloud Storage", "Cloud SQL", "IAM"},
			Config: map[string]interface{}{
				"project_id": "my-gcp-project-12345",
				"environment": "production",
			},
			Status: "disconnected",
		},
	}
	
	for _, provider := range providers {
		provider.LastSync = time.Now()
		cse.providers[provider.ID] = provider
	}
}

// loadDefaultMonitors loads default cloud monitors
func (cse *CloudSecurityEngine) loadDefaultMonitors() {
	monitors := []CloudMonitor{
		{
			ID:         "aws-iam-monitor",
			Name:       "AWS IAM Security Monitor",
			ProviderID: "aws-prod",
			Type:       "iam",
			Enabled:    true,
			Schedule:   "0 */15 * * * *", // Every 15 minutes
			Parameters: map[string]interface{}{
				"check_mfa":           true,
				"check_access_keys":     true,
				"check_role_trust":      true,
				"check_password_policy": true,
			},
			NextRun:   time.Now().Add(15 * time.Minute),
			AlertCount: 0,
			RiskScore:  0,
		},
		{
			ID:         "aws-s3-monitor",
			Name:       "AWS S3 Security Monitor",
			ProviderID: "aws-prod",
			Type:       "storage",
			Enabled:    true,
			Schedule:   "0 */30 * * * *", // Every 30 minutes
			Parameters: map[string]interface{}{
				"check_public_buckets":  true,
				"check_encryption":      true,
				"check_versioning":     true,
				"check_logging":        true,
				"check_lifecycle":      true,
			},
			NextRun:   time.Now().Add(30 * time.Minute),
			AlertCount: 0,
			RiskScore:  0,
		},
		{
			ID:         "aws-ec2-monitor",
			Name:       "AWS EC2 Security Monitor",
			ProviderID: "aws-prod",
			Type:       "compute",
			Enabled:    true,
			Schedule:   "0 */10 * * * *", // Every 10 minutes
			Parameters: map[string]interface{}{
				"check_public_ips":     true,
				"check_security_groups": true,
				"check_ami":           true,
				"check_instance_profile": true,
			},
			NextRun:   time.Now().Add(10 * time.Minute),
			AlertCount: 0,
			RiskScore:  0,
		},
		{
			ID:         "azure-ad-monitor",
			Name:       "Azure AD Security Monitor",
			ProviderID: "azure-prod",
			Type:       "iam",
			Enabled:    true,
			Schedule:   "0 */20 * * * *", // Every 20 minutes
			Parameters: map[string]interface{}{
				"check_mfa":           true,
				"check_privileged_roles": true,
				"check_risk_signins":   true,
				"check_external_users": true,
			},
			NextRun:   time.Now().Add(20 * time.Minute),
			AlertCount: 0,
			RiskScore:  0,
		},
	}
	
	for _, monitor := range monitors {
		cse.monitors[monitor.ID] = monitor
	}
}

// loadDefaultPolicies loads default cloud security policies
func (cse *CloudSecurityEngine) loadDefaultPolicies() {
	policies := []CloudPolicy{
		{
			ID:          "aws-s3-public-policy",
			Name:        "S3 Public Access Prevention",
			Description: "Prevent public access to S3 buckets",
			Category:    "security",
			Provider:    "aws",
			Service:     "s3",
			Severity:    "high",
			AutoRemediate: true,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
			Rules: []CloudPolicyRule{
				{
					ID:          "no-public-read",
					Name:        "No Public Read Access",
					Description: "S3 buckets should not have public read access",
					Condition:   "bucket_acl == 'public-read' OR bucket_policy == 'public'",
					Action:      "remediate",
					Parameters: map[string]interface{}{
						"remediation_action": "remove_public_access",
					},
					Enabled: true,
				},
				{
					ID:          "require-encryption",
					Name:        "Require Encryption",
					Description: "S3 buckets should have encryption enabled",
					Condition:   "encryption_enabled == false",
					Action:      "remediate",
					Parameters: map[string]interface{}{
						"remediation_action": "enable_sse",
					},
					Enabled: true,
				},
			},
			Enabled: true,
		},
		{
			ID:          "aws-iam-mfa-policy",
			Name:        "IAM MFA Enforcement",
			Description: "Enforce MFA for IAM users with console access",
			Category:    "security",
			Provider:    "aws",
			Service:     "iam",
			Severity:    "high",
			AutoRemediate: false,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
			Rules: []CloudPolicyRule{
				{
					ID:          "require-console-mfa",
					Name:        "Require Console MFA",
					Description: "IAM users with console access must have MFA enabled",
					Condition:   "has_console_access == true AND mfa_enabled == false",
					Action:      "alert",
					Parameters: map[string]interface{}{
						"notification_channels": []string{"email", "slack"},
					},
					Enabled: true,
				},
			},
			Enabled: true,
		},
		{
			ID:          "azure-mfa-policy",
			Name:        "Azure MFA Enforcement",
			Description: "Enforce MFA for Azure AD users",
			Category:    "security",
			Provider:    "azure",
			Service:     "aad",
			Severity:    "high",
			AutoRemediate: false,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
			Rules: []CloudPolicyRule{
				{
					ID:          "require-azure-mfa",
					Name:        "Require Azure MFA",
					Description: "Azure AD users should have MFA enabled",
					Condition:   "mfa_enabled == false AND account_enabled == true",
					Action:      "alert",
					Parameters: map[string]interface{}{
						"notification_channels": []string{"email", "teams"},
					},
					Enabled: true,
				},
			},
			Enabled: true,
		},
	}
	
	for _, policy := range policies {
		cse.policies[policy.ID] = policy
	}
}

// runScheduledScans runs scheduled cloud security scans
func (cse *CloudSecurityEngine) runScheduledScans() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			if !cse.isRunning {
				return
			}
			
			// Check for monitors that need to run
			for _, monitor := range cse.monitors {
				if monitor.Enabled && time.Now().After(monitor.NextRun) {
					go cse.runMonitor(monitor)
				}
			}
		}
	}
}

// runMonitor executes a cloud security monitor
func (cse *CloudSecurityEngine) runMonitor(monitor CloudMonitor) {
	fmt.Printf("Running cloud monitor: %s\n", monitor.Name)
	
	// Update last run time
	now := time.Now()
	monitor.LastRun = &now
	monitor.NextRun = now.Add(30 * time.Minute) // Simplified scheduling
	cse.monitors[monitor.ID] = monitor
	
	// Simulate monitor execution based on type
	var alerts []CloudAlert
	switch monitor.Type {
	case "iam":
		alerts = cse.runIAMMonitor(monitor)
	case "storage":
		alerts = cse.runStorageMonitor(monitor)
	case "compute":
		alerts = cse.runComputeMonitor(monitor)
	case "network":
		alerts = cse.runNetworkMonitor(monitor)
	case "database":
		alerts = cse.runDatabaseMonitor(monitor)
	}
	
	// Process alerts
	for _, alert := range alerts {
		cse.processAlert(alert)
	}
	
	fmt.Printf("Monitor %s completed, found %d alerts\n", monitor.Name, len(alerts))
}

// runIAMMonitor runs IAM security monitoring
func (cse *CloudSecurityEngine) runIAMMonitor(monitor CloudMonitor) []CloudAlert {
	var alerts []CloudAlert
	
	provider := cse.providers[monitor.ProviderID]
	
	// Simulate IAM security checks
	if provider.Type == "aws" {
		// Check for users without MFA
		alerts = append(alerts, CloudAlert{
			ID:          fmt.Sprintf("alert-%d", time.Now().Unix()),
			ProviderID:  provider.ID,
			MonitorID:   monitor.ID,
			Type:        "iam_mfa_missing",
			Severity:    "high",
			Title:       "IAM User Missing MFA",
			Description: "IAM user john.doe@example.com does not have MFA enabled",
			Resource: CloudResource{
				ID:        "AIDACKCEVSQ6C2EXAMPLE",
				Name:      "john.doe@example.com",
				Type:      "IAM User",
				Provider:  provider.Type,
				Region:    "global",
				Service:   "IAM",
				Owner:     "admin@example.com",
				CreatedAt: time.Now().AddDate(0, -6, 0),
				Tags: map[string]string{
					"Environment": "production",
					"Department": "engineering",
				},
				RiskScore: 75,
			},
			Timestamp: time.Now(),
			Status:    "open",
			Tags:      []string{"iam", "mfa", "security"},
			Metadata: map[string]interface{}{
				"user_name": "john.doe@example.com",
				"policy_violated": "aws-iam-mfa-policy",
			},
		})
	} else if provider.Type == "azure" {
		// Check for Azure AD users without MFA
		alerts = append(alerts, CloudAlert{
			ID:          fmt.Sprintf("alert-%d", time.Now().Unix()),
			ProviderID:  provider.ID,
			MonitorID:   monitor.ID,
			Type:        "azure_ad_mfa_missing",
			Severity:    "high",
			Title:       "Azure AD User Missing MFA",
			Description: "Azure AD user jane.smith@example.com does not have MFA enabled",
			Resource: CloudResource{
				ID:        "12345678-abcd-efgh-ijkl-123456789012",
				Name:      "jane.smith@example.com",
				Type:      "Azure AD User",
				Provider:  provider.Type,
				Region:    "global",
				Service:   "Azure AD",
				Owner:     "admin@example.com",
				CreatedAt: time.Now().AddDate(0, -3, 0),
				Tags: map[string]string{
					"Department": "sales",
					"Role":      "user",
				},
				RiskScore: 70,
			},
			Timestamp: time.Now(),
			Status:    "open",
			Tags:      []string{"azure-ad", "mfa", "security"},
			Metadata: map[string]interface{}{
				"user_principal_name": "jane.smith@example.com",
				"policy_violated": "azure-mfa-policy",
			},
		})
	}
	
	return alerts
}

// runStorageMonitor runs storage security monitoring
func (cse *CloudSecurityEngine) runStorageMonitor(monitor CloudMonitor) []CloudAlert {
	var alerts []CloudAlert
	
	provider := cse.providers[monitor.ProviderID]
	
	if provider.Type == "aws" {
		// Check for public S3 buckets
		alerts = append(alerts, CloudAlert{
			ID:          fmt.Sprintf("alert-%d", time.Now().Unix()),
			ProviderID:  provider.ID,
			MonitorID:   monitor.ID,
			Type:        "s3_public_bucket",
			Severity:    "critical",
			Title:       "Public S3 Bucket Detected",
			Description: "S3 bucket logs-bucket-prod has public read access",
			Resource: CloudResource{
				ID:        "logs-bucket-prod",
				Name:      "logs-bucket-prod",
				Type:      "S3 Bucket",
				Provider:  provider.Type,
				Region:    "us-east-1",
				Service:   "S3",
				Owner:     "devops@example.com",
				CreatedAt: time.Now().AddDate(0, -1, 0),
				Tags: map[string]string{
					"Environment": "production",
					"Application": "backend",
				},
				RiskScore: 95,
			},
			Timestamp: time.Now(),
			Status:    "open",
			Tags:      []string{"s3", "public-access", "critical"},
			Metadata: map[string]interface{}{
				"bucket_acl": "public-read",
				"policy_violated": "aws-s3-public-policy",
				"auto_remediation_available": true,
			},
		})
	}
	
	return alerts
}

// runComputeMonitor runs compute security monitoring
func (cse *CloudSecurityEngine) runComputeMonitor(monitor CloudMonitor) []CloudAlert {
	var alerts []CloudAlert
	
	provider := cse.providers[monitor.ProviderID]
	
	if provider.Type == "aws" {
		// Check for EC2 instances with public IPs
		alerts = append(alerts, CloudAlert{
			ID:          fmt.Sprintf("alert-%d", time.Now().Unix()),
			ProviderID:  provider.ID,
			MonitorID:   monitor.ID,
			Type:        "ec2_public_ip",
			Severity:    "medium",
			Title:       "EC2 Instance with Public IP",
			Description: "EC2 instance i-1234567890abcdef0 has a public IP address",
			Resource: CloudResource{
				ID:        "i-1234567890abcdef0",
				Name:      "web-server-01",
				Type:      "EC2 Instance",
				Provider:  provider.Type,
				Region:    "us-east-1",
				Service:   "EC2",
				Owner:     "devops@example.com",
				CreatedAt: time.Now().AddDate(0, 0, -15),
				Tags: map[string]string{
					"Environment": "production",
					"Role":        "web-server",
				},
				RiskScore: 60,
			},
			Timestamp: time.Now(),
			Status:    "open",
			Tags:      []string{"ec2", "public-ip", "network"},
			Metadata: map[string]interface{}{
				"public_ip": "203.0.113.12",
				"instance_type": "t3.medium",
				"security_groups": []string{"sg-12345678"},
			},
		})
	}
	
	return alerts
}

// runNetworkMonitor runs network security monitoring
func (cse *CloudSecurityEngine) runNetworkMonitor(monitor CloudMonitor) []CloudAlert {
	// Placeholder for network monitoring
	return []CloudAlert{}
}

// runDatabaseMonitor runs database security monitoring
func (cse *CloudSecurityEngine) runDatabaseMonitor(monitor CloudMonitor) []CloudAlert {
	// Placeholder for database monitoring
	return []CloudAlert{}
}

// processAlert processes a cloud security alert
func (cse *CloudSecurityEngine) processAlert(alert CloudAlert) {
	// Check if similar alert already exists
	for _, existingAlert := range cse.alerts {
		if existingAlert.Resource.ID == alert.Resource.ID && 
		   existingAlert.Type == alert.Type && 
		   existingAlert.Status == "open" {
			return // Skip duplicate alert
		}
	}
	
	cse.alerts = append(cse.alerts, alert)
	
	// Check for auto-remediation
	if alert.Metadata["auto_remediation_available"] == true && cse.config.EnableAutoRemediation {
		go cse.autoRemediate(alert)
	}
	
	// Update monitor alert count
	if monitor, exists := cse.monitors[alert.MonitorID]; exists {
		monitor.AlertCount++
		cse.monitors[alert.MonitorID] = monitor
	}
	
	fmt.Printf("Cloud security alert generated: %s - %s\n", alert.Title, alert.Description)
}

// autoRemediate automatically remediates a security issue
func (cse *CloudSecurityEngine) autoRemediate(alert CloudAlert) {
	fmt.Printf("Auto-remediating alert: %s\n", alert.Title)
	
	// Simulate remediation based on alert type
	switch alert.Type {
	case "s3_public_bucket":
		// Remove public access from S3 bucket
		time.Sleep(5 * time.Second)
		alert.Remediated = true
		alert.Status = "resolved"
		fmt.Printf("Successfully remediated S3 bucket: %s\n", alert.Resource.Name)
		
	case "iam_mfa_missing":
		// Enable MFA for IAM user (requires manual intervention)
		fmt.Printf("MFA enablement requires manual action for user: %s\n", alert.Resource.Name)
		
	default:
		fmt.Printf("Auto-remediation not available for alert type: %s\n", alert.Type)
	}
	
	// Update alert status
	for i, existingAlert := range cse.alerts {
		if existingAlert.ID == alert.ID {
			cse.alerts[i] = alert
			break
		}
	}
}

// GetProviders returns all cloud providers
func (cse *CloudSecurityEngine) GetProviders() []CloudProvider {
	var providers []CloudProvider
	for _, provider := range cse.providers {
		providers = append(providers, provider)
	}
	return providers
}

// GetProvider returns a specific cloud provider
func (cse *CloudSecurityEngine) GetProvider(id string) (CloudProvider, error) {
	provider, exists := cse.providers[id]
	if !exists {
		return CloudProvider{}, fmt.Errorf("provider not found: %s", id)
	}
	return provider, nil
}

// GetMonitors returns all cloud monitors
func (cse *CloudSecurityEngine) GetMonitors() []CloudMonitor {
	var monitors []CloudMonitor
	for _, monitor := range cse.monitors {
		monitors = append(monitors, monitor)
	}
	return monitors
}

// GetMonitor returns a specific cloud monitor
func (cse *CloudSecurityEngine) GetMonitor(id string) (CloudMonitor, error) {
	monitor, exists := cse.monitors[id]
	if !exists {
		return CloudMonitor{}, fmt.Errorf("monitor not found: %s", id)
	}
	return monitor, nil
}

// GetPolicies returns all cloud policies
func (cse *CloudSecurityEngine) GetPolicies() []CloudPolicy {
	var policies []CloudPolicy
	for _, policy := range cse.policies {
		policies = append(policies, policy)
	}
	return policies
}

// GetPolicy returns a specific cloud policy
func (cse *CloudSecurityEngine) GetPolicy(id string) (CloudPolicy, error) {
	policy, exists := cse.policies[id]
	if !exists {
		return CloudPolicy{}, fmt.Errorf("policy not found: %s", id)
	}
	return policy, nil
}

// GetAlerts returns all cloud security alerts
func (cse *CloudSecurityEngine) GetAlerts() []CloudAlert {
	return cse.alerts
}

// GetAlert returns a specific cloud security alert
func (cse *CloudSecurityEngine) GetAlert(id string) (CloudAlert, error) {
	for _, alert := range cse.alerts {
		if alert.ID == id {
			return alert, nil
		}
	}
	return CloudAlert{}, fmt.Errorf("alert not found: %s", id)
}

// GetStatistics returns cloud security statistics
func (cse *CloudSecurityEngine) GetStatistics() map[string]interface{} {
	stats := map[string]interface{}{
		"total_providers":      len(cse.providers),
		"enabled_providers":    cse.getEnabledProviderCount(),
		"total_monitors":      len(cse.monitors),
		"enabled_monitors":    cse.getEnabledMonitorCount(),
		"total_policies":      len(cse.policies),
		"enabled_policies":    cse.getEnabledPolicyCount(),
		"total_alerts":       len(cse.alerts),
		"open_alerts":        cse.getAlertCountByStatus("open"),
		"resolved_alerts":     cse.getAlertCountByStatus("resolved"),
		"remediated_alerts":   cse.getRemediatedAlertCount(),
		"is_running":         cse.isRunning,
	}
	
	// Add risk score calculations
	if len(cse.alerts) > 0 {
		var totalRiskScore int
		var criticalAlerts, highAlerts, mediumAlerts, lowAlerts int
		
		for _, alert := range cse.alerts {
			totalRiskScore += alert.Resource.RiskScore
			switch alert.Severity {
			case "critical":
				criticalAlerts++
			case "high":
				highAlerts++
			case "medium":
				mediumAlerts++
			case "low":
				lowAlerts++
			}
		}
		
		stats["avg_risk_score"] = totalRiskScore / len(cse.alerts)
		stats["critical_alerts"] = criticalAlerts
		stats["high_alerts"] = highAlerts
		stats["medium_alerts"] = mediumAlerts
		stats["low_alerts"] = lowAlerts
	}
	
	return stats
}

// Helper functions
func (cse *CloudSecurityEngine) getEnabledProviderCount() int {
	count := 0
	for _, provider := range cse.providers {
		if provider.Enabled {
			count++
		}
	}
	return count
}

func (cse *CloudSecurityEngine) getEnabledMonitorCount() int {
	count := 0
	for _, monitor := range cse.monitors {
		if monitor.Enabled {
			count++
		}
	}
	return count
}

func (cse *CloudSecurityEngine) getEnabledPolicyCount() int {
	count := 0
	for _, policy := range cse.policies {
		if policy.Enabled {
			count++
		}
	}
	return count
}

func (cse *CloudSecurityEngine) getAlertCountByStatus(status string) int {
	count := 0
	for _, alert := range cse.alerts {
		if alert.Status == status {
			count++
		}
	}
	return count
}

func (cse *CloudSecurityEngine) getRemediatedAlertCount() int {
	count := 0
	for _, alert := range cse.alerts {
		if alert.Remediated {
			count++
		}
	}
	return count
}
