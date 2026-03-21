package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// TenantStatus represents tenant status
type TenantStatus string

const (
	TenantStatusActive     TenantStatus = "active"
	TenantStatusSuspended  TenantStatus = "suspended"
	TenantStatusTerminated TenantStatus = "terminated"
	TenantStatusTrial      TenantStatus = "trial"
)

// TenantPlan represents subscription plans
type TenantPlan string

const (
	PlanFree      TenantPlan = "free"
	PlanBasic     TenantPlan = "basic"
	PlanProfessional TenantPlan = "professional"
	PlanEnterprise TenantPlan = "enterprise"
)

// Tenant represents a multi-tenant organization
type Tenant struct {
	ID              string                 `json:"id" bson:"_id"`
	Name            string                 `json:"name"`
	Domain          string                 `json:"domain"`
	Status          TenantStatus           `json:"status"`
	Plan            TenantPlan             `json:"plan"`
	MaxUsers        int                    `json:"max_users"`
	MaxDevices      int                    `json:"max_devices"`
	StorageQuotaGB  int64                  `json:"storage_quota_gb"`
	APIQuotaDaily   int                    `json:"api_quota_daily"`
	Settings        TenantSettings         `json:"settings"`
	Billing         BillingInfo            `json:"billing"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	TrialEndsAt     *time.Time             `json:"trial_ends_at,omitempty"`
	AdminUserID     string                 `json:"admin_user_id"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// TenantSettings represents tenant-specific settings
type TenantSettings struct {
	Timezone           string            `json:"timezone"`
	DateFormat         string            `json:"date_format"`
	Language           string            `json:"language"`
	Theme              string            `json:"theme"`
	Notifications      NotificationSettings `json:"notifications"`
	Security           SecuritySettings  `json:"security"`
	Compliance         ComplianceSettings `json:"compliance"`
	Features           map[string]bool   `json:"features"`
	Customizations     map[string]string `json:"customizations"`
}

// NotificationSettings represents notification preferences
type NotificationSettings struct {
	EmailEnabled    bool     `json:"email_enabled"`
	SMSEnabled      bool     `json:"sms_enabled"`
	WebhookEnabled  bool     `json:"webhook_enabled"`
	AlertTypes      []string `json:"alert_types"`
	DigestFrequency string   `json:"digest_frequency"`
}

// SecuritySettings represents security settings
type SecuritySettings struct {
	MFARequired          bool     `json:"mfa_required"`
	SessionTimeoutMinutes int      `json:"session_timeout_minutes"`
	PasswordPolicy       PasswordPolicy `json:"password_policy"`
	AllowedIPs           []string `json:"allowed_ips"`
	BlockedIPs           []string `json:"blocked_ips"`
}

// PasswordPolicy represents password requirements
type PasswordPolicy struct {
	MinLength        int  `json:"min_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase"`
	RequireNumbers   bool `json:"require_numbers"`
	RequireSymbols   bool `json:"require_symbols"`
	MaxAgeDays       int  `json:"max_age_days"`
}

// ComplianceSettings represents compliance settings
type ComplianceSettings struct {
	DataRetentionDays int      `json:"data_retention_days"`
	AuditEnabled     bool     `json:"audit_enabled"`
	GDPRCompliant    bool     `json:"gdpr_compliant"`
	HIPAACompliant   bool     `json:"hipaa_compliant"`
	SOXCompliant     bool     `json:"sox_compliant"`
	PCICompliant     bool     `json:"pci_compliant"`
	Standards        []string `json:"standards"`
}

// BillingInfo represents billing information
type BillingInfo struct {
	BillingCycle     string    `json:"billing_cycle"` // "monthly", "annual"
	NextBillingDate   time.Time `json:"next_billing_date"`
	LastPaymentDate   *time.Time `json:"last_payment_date,omitempty"`
	PaymentMethod     string    `json:"payment_method"`
	Amount           float64   `json:"amount"`
	Currency         string    `json:"currency"`
	Invoices         []Invoice `json:"invoices"`
}

// Invoice represents billing invoice
type Invoice struct {
	ID          string    `json:"id"`
	Number      string    `json:"number"`
	Date        time.Time `json:"date"`
	DueDate     time.Time `json:"due_date"`
	Amount      float64   `json:"amount"`
	Status      string    `json:"status"` // "paid", "pending", "overdue"
	Description string    `json:"description"`
}

// TenantUser represents a user within a tenant
type TenantUser struct {
	ID         string                 `json:"id" bson:"_id"`
	TenantID   string                 `json:"tenant_id"`
	UserID     string                 `json:"user_id"`
	Roles      []string               `json:"roles"`
	Permissions []string             `json:"permissions"`
	LastLogin  *time.Time             `json:"last_login,omitempty"`
	CreatedAt  time.Time              `json:"created_at"`
	UpdatedAt  time.Time              `json:"updated_at"`
	Status     string                 `json:"status"` // "active", "suspended", "invited"
	Metadata   map[string]interface{} `json:"metadata"`
}

// TenantMetrics represents tenant usage metrics
type TenantMetrics struct {
	TenantID           string    `json:"tenant_id"`
	UsersCount         int       `json:"users_count"`
	DevicesCount       int       `json:"devices_count"`
	StorageUsedGB      float64   `json:"storage_used_gb"`
	APICallsToday      int       `json:"api_calls_today"`
	AlertsCount        int       `json:"alerts_count"`
	LastActivity       time.Time `json:"last_activity"`
	CPUUsagePercent    float64   `json:"cpu_usage_percent"`
	MemoryUsagePercent float64   `json:"memory_usage_percent"`
	BandwidthMB        float64   `json:"bandwidth_mb"`
}

// MultiTenantManager manages multi-tenant operations
type MultiTenantManager struct {
	tenants      map[string]*Tenant
	tenantUsers  map[string][]*TenantUser
	metrics      map[string]*TenantMetrics
	logger       *logrus.Logger
	mu           sync.RWMutex
	db           *Database
	alertSystem  *RealTimeAlertingSystem
	isRunning    bool
	stopChan     chan struct{}
	metricsTicker *time.Ticker
}

// NewMultiTenantManager creates a new multi-tenant manager
func NewMultiTenantManager(db *Database, alertSystem *RealTimeAlertingSystem) *MultiTenantManager {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &MultiTenantManager{
		tenants:      make(map[string]*Tenant),
		tenantUsers:  make(map[string][]*TenantUser),
		metrics:      make(map[string]*TenantMetrics),
		logger:       logger,
		db:           db,
		alertSystem:  alertSystem,
		stopChan:     make(chan struct{}),
	}
}

// Start starts the multi-tenant manager
func (mtm *MultiTenantManager) Start() error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	if mtm.isRunning {
		return fmt.Errorf("multi-tenant manager is already running")
	}

	// Load tenants from database
	if err := mtm.loadTenantsFromDatabase(); err != nil {
		mtm.logger.Errorf("Failed to load tenants: %v", err)
	}

	// Load tenant users from database
	if err := mtm.loadTenantUsersFromDatabase(); err != nil {
		mtm.logger.Errorf("Failed to load tenant users: %v", err)
	}

	mtm.isRunning = true
	go mtm.metricsLoop()

	mtm.logger.Info("Multi-tenant manager started")
	return nil
}

// Stop stops the multi-tenant manager
func (mtm *MultiTenantManager) Stop() {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	if !mtm.isRunning {
		return
	}

	close(mtm.stopChan)
	if mtm.metricsTicker != nil {
		mtm.metricsTicker.Stop()
	}
	mtm.isRunning = false
	mtm.logger.Info("Multi-tenant manager stopped")
}

// CreateTenant creates a new tenant
func (mtm *MultiTenantManager) CreateTenant(tenant *Tenant) error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	tenant.ID = fmt.Sprintf("tenant_%d", time.Now().UnixNano())
	tenant.CreatedAt = time.Now()
	tenant.UpdatedAt = time.Now()
	tenant.Status = TenantStatusTrial

	// Set trial period if not specified
	if tenant.TrialEndsAt == nil && tenant.Plan != PlanFree {
		trialEnds := time.Now().AddDate(0, 1, 0) // 1 month trial
		tenant.TrialEndsAt = &trialEnds
	}

	// Initialize default settings
	if tenant.Settings.Timezone == "" {
		tenant.Settings.Timezone = "UTC"
	}
	if tenant.Settings.DateFormat == "" {
		tenant.Settings.DateFormat = "2006-01-02"
	}
	if tenant.Settings.Language == "" {
		tenant.Settings.Language = "en"
	}

	mtm.tenants[tenant.ID] = tenant

	// Initialize metrics
	mtm.metrics[tenant.ID] = &TenantMetrics{
		TenantID:     tenant.ID,
		LastActivity: time.Now(),
	}

	// Save to database
	collection := mtm.db.client.Database(mtm.db.dbName).Collection("tenants")
	_, err := collection.InsertOne(context.Background(), tenant)
	if err != nil {
		return fmt.Errorf("failed to save tenant: %v", err)
	}

	// Create tenant-specific database/collection
	tenantDBName := fmt.Sprintf("%s_tenant_%s", mtm.db.dbName, tenant.ID)
	mtm.createTenantDatabase(tenantDBName)

	mtm.logger.Infof("Created tenant: %s (%s)", tenant.Name, tenant.ID)
	return nil
}

// UpdateTenant updates an existing tenant
func (mtm *MultiTenantManager) UpdateTenant(tenantID string, tenant *Tenant) error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	if _, exists := mtm.tenants[tenantID]; !exists {
		return fmt.Errorf("tenant not found: %s", tenantID)
	}

	tenant.ID = tenantID
	tenant.UpdatedAt = time.Now()
	mtm.tenants[tenantID] = tenant

	// Update in database
	collection := mtm.db.client.Database(mtm.db.dbName).Collection("tenants")
	filter := map[string]interface{}{"_id": tenantID}
	update := map[string]interface{}{"$set": tenant}
	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		return fmt.Errorf("failed to update tenant: %v", err)
	}

	mtm.logger.Infof("Updated tenant: %s", tenantID)
	return nil
}

// GetTenant retrieves a tenant by ID
func (mtm *MultiTenantManager) GetTenant(tenantID string) (*Tenant, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	tenant, exists := mtm.tenants[tenantID]
	if !exists {
		return nil, fmt.Errorf("tenant not found: %s", tenantID)
	}
	return tenant, nil
}

// GetTenantByDomain retrieves a tenant by domain
func (mtm *MultiTenantManager) GetTenantByDomain(domain string) (*Tenant, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	for _, tenant := range mtm.tenants {
		if strings.EqualFold(tenant.Domain, domain) {
			return tenant, nil
		}
	}
	return nil, fmt.Errorf("tenant not found for domain: %s", domain)
}

// AddUserToTenant adds a user to a tenant
func (mtm *MultiTenantManager) AddUserToTenant(tenantID, userID string, roles []string) error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	tenant, exists := mtm.tenants[tenantID]
	if !exists {
		return fmt.Errorf("tenant not found: %s", tenantID)
	}

	// Check user limit
	currentUsers := len(mtm.tenantUsers[tenantID])
	if currentUsers >= tenant.MaxUsers {
		return fmt.Errorf("tenant user limit exceeded: %d/%d", currentUsers, tenant.MaxUsers)
	}

	tenantUser := &TenantUser{
		ID:        fmt.Sprintf("tenant_user_%d", time.Now().UnixNano()),
		TenantID: tenantID,
		UserID:   userID,
		Roles:    roles,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
		Status:   "active",
	}

	mtm.tenantUsers[tenantID] = append(mtm.tenantUsers[tenantID], tenantUser)

	// Save to database
	collection := mtm.db.client.Database(mtm.db.dbName).Collection("tenant_users")
	_, err := collection.InsertOne(context.Background(), tenantUser)
	if err != nil {
		return fmt.Errorf("failed to save tenant user: %v", err)
	}

	mtm.logger.Infof("Added user %s to tenant %s", userID, tenantID)
	return nil
}

// RemoveUserFromTenant removes a user from a tenant
func (mtm *MultiTenantManager) RemoveUserFromTenant(tenantID, userID string) error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	users, exists := mtm.tenantUsers[tenantID]
	if !exists {
		return fmt.Errorf("tenant not found: %s", tenantID)
	}

	for i, user := range users {
		if user.UserID == userID {
			// Remove user from slice
			mtm.tenantUsers[tenantID] = append(users[:i], users[i+1:]...)
			
			// Delete from database
			collection := mtm.db.client.Database(mtm.db.dbName).Collection("tenant_users")
			filter := map[string]interface{}{"tenant_id": tenantID, "user_id": userID}
			collection.DeleteOne(context.Background(), filter)
			
			mtm.logger.Infof("Removed user %s from tenant %s", userID, tenantID)
			return nil
		}
	}

	return fmt.Errorf("user not found in tenant: %s", userID)
}

// GetTenantUsers retrieves all users for a tenant
func (mtm *MultiTenantManager) GetTenantUsers(tenantID string) ([]*TenantUser, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	users, exists := mtm.tenantUsers[tenantID]
	if !exists {
		return nil, fmt.Errorf("tenant not found: %s", tenantID)
	}
	return users, nil
}

// CheckPermission checks if a user has permission for a resource
func (mtm *MultiTenantManager) CheckPermission(tenantID, userID, resource, action string) (bool, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	users, exists := mtm.tenantUsers[tenantID]
	if !exists {
		return false, fmt.Errorf("tenant not found: %s", tenantID)
	}

	for _, user := range users {
		if user.UserID == userID {
			// Check if user is active
			if user.Status != "active" {
				return false, nil
			}

			// Check if user has admin role
			for _, role := range user.Roles {
				if role == "admin" || role == "super_admin" {
					return true, nil
				}
			}

			// Check specific permissions
			for _, permission := range user.Permissions {
				if permission == fmt.Sprintf("%s:%s", resource, action) || permission == "*" {
					return true, nil
				}
			}

			return false, nil
		}
	}

	return false, fmt.Errorf("user not found in tenant: %s", userID)
}

// GetTenantMetrics retrieves metrics for a tenant
func (mtm *MultiTenantManager) GetTenantMetrics(tenantID string) (*TenantMetrics, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	metrics, exists := mtm.metrics[tenantID]
	if !exists {
		return nil, fmt.Errorf("tenant not found: %s", tenantID)
	}
	return metrics, nil
}

// UpdateTenantMetrics updates metrics for a tenant
func (mtm *MultiTenantManager) UpdateTenantMetrics(tenantID string, metrics *TenantMetrics) error {
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	if _, exists := mtm.tenants[tenantID]; !exists {
		return fmt.Errorf("tenant not found: %s", tenantID)
	}

	metrics.TenantID = tenantID
	metrics.LastActivity = time.Now()
	mtm.metrics[tenantID] = metrics

	// Save to database
	collection := mtm.db.client.Database(mtm.db.dbName).Collection("tenant_metrics")
	filter := map[string]interface{}{"tenant_id": tenantID}
	update := map[string]interface{}{"$set": metrics}
	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		return fmt.Errorf("failed to update tenant metrics: %v", err)
	}

	return nil
}

// CheckResourceLimits checks if tenant is within resource limits
func (mtm *MultiTenantManager) CheckResourceLimits(tenantID string, resourceType string, currentValue int) error {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	tenant, exists := mtm.tenants[tenantID]
	if !exists {
		return fmt.Errorf("tenant not found: %s", tenantID)
	}

	// Check tenant status
	if tenant.Status != TenantStatusActive {
		return fmt.Errorf("tenant is not active: %s", tenant.Status)
	}

	// Check trial expiration
	if tenant.TrialEndsAt != nil && time.Now().After(*tenant.TrialEndsAt) {
		return fmt.Errorf("tenant trial has expired")
	}

	switch resourceType {
	case "users":
		if currentValue >= tenant.MaxUsers {
			return fmt.Errorf("user limit exceeded: %d/%d", currentValue, tenant.MaxUsers)
		}
	case "devices":
		if currentValue >= tenant.MaxDevices {
			return fmt.Errorf("device limit exceeded: %d/%d", currentValue, tenant.MaxDevices)
	}
	case "storage":
		metrics := mtm.metrics[tenantID]
		if metrics.StorageUsedGB >= float64(tenant.StorageQuotaGB) {
			return fmt.Errorf("storage quota exceeded: %.2f/%d GB", metrics.StorageUsedGB, tenant.StorageQuotaGB)
		}
	case "api_calls":
		metrics := mtm.metrics[tenantID]
		if metrics.APICallsToday >= tenant.APIQuotaDaily {
			return fmt.Errorf("API quota exceeded: %d/%d", metrics.APICallsToday, tenant.APIQuotaDaily)
		}
	}

	return nil
}

// GetTenantDatabaseName returns the database name for a tenant
func (mtm *MultiTenantManager) GetTenantDatabaseName(tenantID string) string {
	return fmt.Sprintf("%s_tenant_%s", mtm.db.dbName, tenantID)
}

// IsTenantAdmin checks if user is tenant admin
func (mtm *MultiTenantManager) IsTenantAdmin(tenantID, userID string) bool {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	users, exists := mtm.tenantUsers[tenantID]
	if !exists {
		return false
	}

	for _, user := range users {
		if user.UserID == userID {
			for _, role := range user.Roles {
				if role == "admin" || role == "super_admin" {
					return true
				}
			}
		}
	}

	return false
}

// metricsLoop runs the metrics collection loop
func (mtm *MultiTenantManager) metricsLoop() {
	mtm.metricsTicker = time.NewTicker(1 * time.Hour)
	defer mtm.metricsTicker.Stop()

	// Initial metrics collection
	mtm.collectAllMetrics()

	for {
		select {
		case <-mtm.metricsTicker.C:
			mtm.collectAllMetrics()
		case <-mtm.stopChan:
			return
		}
	}
}

// collectAllMetrics collects metrics for all tenants
func (mtm *MultiTenantManager) collectAllMetrics() {
	mtm.mu.RLock()
	tenants := make([]*Tenant, 0, len(mtm.tenants))
	for _, tenant := range mtm.tenants {
		tenants = append(tenants, tenant)
	}
	mtm.mu.RUnlock()

	for _, tenant := range tenants {
		mtm.collectTenantMetrics(tenant.ID)
	}
}

// collectTenantMetrics collects metrics for a specific tenant
func (mtm *MultiTenantManager) collectTenantMetrics(tenantID string) {
	// This would collect actual metrics from various sources
	// For now, update with simulated data
	mtm.mu.Lock()
	defer mtm.mu.Unlock()

	if metrics, exists := mtm.metrics[tenantID]; exists {
		users := mtm.tenantUsers[tenantID]
		metrics.UsersCount = len(users)
		metrics.LastActivity = time.Now()
		
		// Simulate other metrics
		metrics.DevicesCount = metrics.DevicesCount + 1
		metrics.StorageUsedGB += 0.1
		metrics.APICallsToday += 10
		metrics.CPUUsagePercent = 20.0 + (float64(time.Now().Unix()%80))
		metrics.MemoryUsagePercent = 30.0 + (float64(time.Now().Unix()%60))
	}
}

// createTenantDatabase creates database and collections for a tenant
func (mtm *MultiTenantManager) createTenantDatabase(dbName string) {
	// This would create tenant-specific database and collections
	// For MongoDB, collections are created on first use, so this is mainly for setup
	mtm.logger.Infof("Created tenant database: %s", dbName)
}

// Database loading methods (simplified)

func (mtm *MultiTenantManager) loadTenantsFromDatabase() error {
	// Implementation would load tenants from MongoDB
	return nil
}

func (mtm *MultiTenantManager) loadTenantUsersFromDatabase() error {
	// Implementation would load tenant users from MongoDB
	return nil
}

// API methods

func (mtm *MultiTenantManager) GetAllTenants() []*Tenant {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	tenants := make([]*Tenant, 0, len(mtm.tenants))
	for _, tenant := range mtm.tenants {
		tenants = append(tenants, tenant)
	}
	return tenants
}

func (mtm *MultiTenantManager) GetAllMetrics() map[string]*TenantMetrics {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	metrics := make(map[string]*TenantMetrics)
	for id, metric := range mtm.metrics {
		metrics[id] = metric
	}
	return metrics
}

// Billing methods

func (mtm *MultiTenantManager) GenerateInvoice(tenantID string) (*Invoice, error) {
	mtm.mu.RLock()
	defer mtm.mu.RUnlock()

	tenant, exists := mtm.tenants[tenantID]
	if !exists {
		return nil, fmt.Errorf("tenant not found: %s", tenantID)
	}

	// Calculate amount based on plan
	var amount float64
	switch tenant.Plan {
	case PlanBasic:
		amount = 99.0
	case PlanProfessional:
		amount = 299.0
	case PlanEnterprise:
		amount = 999.0
	default:
		amount = 0.0
	}

	invoice := &Invoice{
		ID:          fmt.Sprintf("inv_%d", time.Now().UnixNano()),
		Number:      fmt.Sprintf("INV-%d-%d", time.Now().Year(), time.Now().UnixNano()%10000),
		Date:        time.Now(),
		DueDate:     time.Now().AddDate(0, 0, 30),
		Amount:      amount,
		Status:      "pending",
		Description: fmt.Sprintf("Monthly subscription for %s plan", tenant.Plan),
	}

	// Add to tenant's billing info
	tenant.Billing.Invoices = append(tenant.Billing.Invoices, *invoice)

	return invoice, nil
}
