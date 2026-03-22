package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// APIMarketplaceEngine manages the API marketplace and integration ecosystem
type APIMarketplaceEngine struct {
	config               MarketplaceConfig
	integrationManager   *IntegrationManager
	appStoreManager     *AppStoreManager
	developerPortal      *DeveloperPortal
	apiGateway          *APIGateway
	monitoringService    *MonitoringService
	billingService      *BillingService
	securityService     *SecurityService
	isRunning           bool
	stopChan            chan bool
}

// MarketplaceConfig represents marketplace configuration
type MarketplaceConfig struct {
	Enabled                 bool          `json:"enabled"`
	PublicAccess            bool          `json:"public_access"`
	DeveloperRegistration  bool          `json:"developer_registration"`
	AppSubmission          bool          `json:"app_submission"`
	RevenueSharing          bool          `json:"revenue_sharing"`
	APIVersioning         bool          `json:"api_versioning"`
	RateLimiting           bool          `json:"rate_limiting"`
	Authentication         string        `json:"authentication"` // "oauth2", "api_key", "jwt"
	Authorization          string        `json:"authorization"` // "rbac", "abac", "hybrid"
	APIDocumentation      bool          `json:"api_documentation"`
	SDKProvisioning        bool          `json:"sdk_provisioning"`
	TestingEnvironment     bool          `json:"testing_environment"`
	SandboxEnvironment      bool          `json:"sandbox_environment"`
	MarketplaceURL         string        `json:"marketplace_url"`
	DeveloperPortalURL     string        `json:"developer_portal_url"`
	APIDocumentationURL   string        `json:"api_documentation_url"`
	IntegrationAPIs        map[string]string `json:"integration_apis"`
	NotificationChannels   []string      `json:"notification_channels"`
	ComplianceFrameworks   []string      `json:"compliance_frameworks"`
	SupportedPlatforms     []string      `json:"supported_platforms"`
}

// IntegrationManager manages API integrations
type IntegrationManager struct {
	config     MarketplaceConfig
	integrations map[string]*APIIntegration
	connectors   map[string]*Connector
	templates   map[string]*IntegrationTemplate
	workflows   map[string]*IntegrationWorkflow
}

// AppStoreManager manages the application store
type AppStoreManager struct {
	config       MarketplaceConfig
	applications map[string]*MarketplaceApp
	categories   map[string]*AppCategory
	reviews      map[string]*AppReview
	ratings      map[string]*AppRating
	trends       map[string]*AppTrend
	featured     []string
}

// DeveloperPortal manages developer portal functionality
type DeveloperPortal struct {
	config       MarketplaceConfig
	developers   map[string]*Developer
	organizations map[string]*Organization
	apps         map[string]*DeveloperApp
	apiKeys      map[string]*APIKey
	subscriptions map[string]*Subscription
	analytics    map[string]*DeveloperAnalytics
}

// APIGateway manages API gateway functionality
type APIGateway struct {
	config       MarketplaceConfig
	routes       map[string]*APIRoute
	middleware   map[string]*GatewayMiddleware
	policies     map[string]*GatewayPolicy
	monitoring   map[string]*RouteMonitoring
}

// MonitoringService monitors API marketplace
type MonitoringService struct {
	config     MarketplaceConfig
	metrics    map[string]*MarketplaceMetric
	alerts     map[string]*MarketplaceAlert
	dashboards map[string]*MonitoringDashboard
	reports    map[string]*MonitoringReport
}

// BillingService manages billing and payments
type BillingService struct {
	config       MarketplaceConfig
	plans       map[string]*BillingPlan
	subscriptions map[string]*Subscription`
	invoices    map[string]*Invoice
	payments    map[string]*Payment"
	transactions map[string]*Transaction
}

// SecurityService manages marketplace security
type SecurityService struct {
	config      MarketplaceConfig
	policies    map[string]*SecurityPolicy
	vulnerabilities map[string]*Vulnerability
	scans       map[string]*SecurityScan
	compliance  map[string]*ComplianceCheck
	incidents   map[string]*SecurityIncident
}

// APIIntegration represents an API integration
type APIIntegration struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Version         string                 `json:"version"`
	Category        string                 `json:"category"`
	Type            string                 `json:"type"` // "rest", "graphql", "websocket", "stream"
	Provider        string                 `json:"provider"`
	Documentation   string                 `json:"documentation"`
	Authentication  AuthConfig            `json:"authentication"`
	Authorization  AuthzConfig           `json:"authorization"`
	Endpoints       []APIEndpoint          `json:"endpoints"`
	DataModels      []DataModel            `json:"data_models"`
	Events          []APIEvent             `json:"events"`
	Webhooks        []WebhookConfig        `json:"webhooks"`
	RateLimiting    RateLimitConfig       `json:"rate_limiting"`
	Monitoring      MonitoringConfig       `json:"monitoring"`
	Security       SecurityConfig         `json:"security"`
	Testing         TestingConfig          `json:"testing"`
	Deployment      DeploymentConfig       `json:"deployment"`
	Support         SupportConfig          `json:"support"`
	Pricing         PricingConfig          `json:"pricing"`
	Compliance     []ComplianceInfo      `json:"compliance"`
	SDKs           []SDKConfig           `json:"sdks"`
	Templates       []IntegrationTemplate   `json:"templates"`
	Workflows       []IntegrationWorkflow   `json:"workflows"`
	Status          string                 `json:"status"` // "active", "deprecated", "beta", "alpha"
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	LastVerified    time.Time              `json:"last_verified"`
	VerifiedBy      string                 `json:"verified_by"`
	Downloads       int64                  `json:"downloads"`
	Ratings         []AppRating            `json:"ratings"`
	Reviews         []AppReview            `json:"reviews"`
	Issues          []IntegrationIssue     `json:"issues"`
	Dependencies    []Dependency           `json:"dependencies"`
	Tags            []string               `json:"tags"`
	Owner           string                 `json:"owner"`
	Contact         ContactInfo            `json:"contact"`
	License         LicenseInfo            `json:"license"`
}

// MarketplaceApp represents an application in the marketplace
type MarketplaceApp struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Version         string                 `json:"version"`
	Category        string                 `json:"category"`
	Type            string                 `json:"type"` // "integration", "connector", "tool", "service"
	Developer       DeveloperInfo          `json:"developer"`
	Publisher       string                 `json:"publisher"`
	Documentation   string                 `json:"documentation"`
	Repository      string                 `json:"repository"`
	Website         string                 `json:"website"`
	Logo            string                 `json:"logo"`
	Screenshots     []string               `json:"screenshots"`
	Features        []AppFeature           `json:"features"`
	Benefits        []string               `json:"benefits"`
	UseCases        []UseCase              `json:"use_cases"`
	Requirements    []Requirement           `json:"requirements"`
	Compatibility    []CompatibilityInfo     `json:"compatibility"`
	Installation    InstallationConfig       `json:"installation"`
	Configuration   ConfigurationConfig      `json:"configuration"`
	Authentication  AuthConfig            `json:"authentication"`
	Authorization  AuthzConfig           `json:"authorization"`
	Pricing         PricingConfig          `json:"pricing"`
	Support         SupportConfig          `json:"support"`
	Security       SecurityConfig         `json:"security"`
	Compliance     []ComplianceInfo      `json:"compliance"`
	Testing         TestingConfig          `json:"testing"`
	Monitoring      MonitoringConfig       `json:"monitoring"`
	Updates         []UpdateInfo           `json:"updates"`
	Changelog       []ChangelogEntry        `json:"changelog"`
	License         LicenseInfo            `json:"license"`
	TermsOfService  string                 `json:"terms_of_service"`
	PrivacyPolicy   string                 `json:"privacy_policy"`
	Status          string                 `json:"status"` // "published", "draft", "deprecated", "removed"
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	PublishedAt     time.Time              `json:"published_at"`
	Downloads       int64                  `json:"downloads"`
	ActiveUsers     int64                  `json:"active_users"`
	Ratings         []AppRating            `json:"ratings"`
	Reviews         []AppReview            `json:"reviews"`
	Issues          []AppIssue             `json:"issues"`
	Dependencies    []Dependency           `json:"dependencies"`
	Tags            []string               `json:"tags"`
	Featured        bool                   `json:"featured"`
	Trending        bool                   `json:"trending"`
	Recommendations []string               `json:"recommendations"`
}

// Developer represents a developer
type Developer struct {
	ID              string                 `json:"id"`
	Username        string                 `json:"username"`
	Email           string                 `json:"email"`
	FirstName       string                 `json:"first_name"`
	LastName        string                 `json:"last_name"`
	DisplayName     string                 `json:"display_name"`
	Organization    string                 `json:"organization"`
	Role            string                 `json:"role"` // "developer", "admin", "partner"
	Status          string                 `json:"status"` // "active", "suspended", "pending"
	Profile         DeveloperProfile       `json:"profile"`
	Preferences     DeveloperPreferences   `json:"preferences"`
	APIKeys         []APIKey              `json:"api_keys"`
	Applications    []DeveloperApp         `json:"applications"`
	Subscriptions   []Subscription         `json:"subscriptions"`
	Analytics       DeveloperAnalytics     `json:"analytics"`
	Security        DeveloperSecurity      `json:"security"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	LastLogin       time.Time              `json:"last_login"`
	EmailVerified   bool                   `json:"email_verified"`
	PhoneVerified   bool                   `json:"phone_verified"`
	TwoFactorEnabled bool                   `json:"two_factor_enabled"`
}

// Supporting structures

type APIEndpoint struct {
	Path            string                 `json:"path"`
	Method          string                 `json:"method"`
	Description     string                 `json:"description"`
	Parameters      []Parameter            `json:"parameters"`
	RequestBody    RequestBody            `json:"request_body"`
	ResponseBody   ResponseBody           `json:"response_body"`
	Authentication  []string               `json:"authentication"`
	Authorization  []string               `json:"authorization"`
	RateLimiting    RateLimitConfig       `json:"rate_limiting"`
	Examples       []APIExample          `json:"examples"`
	Tags            []string               `json:"tags"`
}

type DataModel struct {
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "object", "array", "string", "number", "boolean"
	Properties      []Property             `json:"properties"`
	Required        []string               `json:"required"`
	Example         interface{}            `json:"example"`
}

type APIEvent struct {
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "webhook", "stream", "polling"`
	Trigger         string                 `json:"trigger"`
	Payload         map[string]interface{} `json:"payload"`
	Delivery        []DeliveryMethod       `json:"delivery"`
	Authentication  []string               `json:"authentication"`
	Examples        []EventExample         `json:"examples"`
}

type WebhookConfig struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Events          []string               `json:"events"`
	URL             string                 `json:"url"`
	Method          string                 `json:"method"`
	Headers         map[string]string      `json:"headers"`
	Authentication  AuthConfig            `json:"authentication"`
	RetryPolicy     RetryPolicy            `json:"retry_policy"`
	Enabled         bool                   `json:"enabled"`
}

type RateLimitConfig struct {
	Enabled         bool          `json:"enabled"`
	RequestsPerSecond int           `json:"requests_per_second"`
	BurstSize       int           `json:"burst_size"`
	Window          time.Duration `json:"window"`
	Strategy        string        `json:"strategy"` // "fixed", "sliding", "token_bucket"
}

type MonitoringConfig struct {
	Enabled         bool                   `json:"enabled"`
	Metrics         []string               `json:"metrics"`
	Alerts          []AlertConfig          `json:"alerts"`
	Dashboards      []DashboardConfig      `json:"dashboards"`
	Reporting       []ReportingConfig     `json:"reporting"`
	Logging         LoggingConfig          `json:"logging"`
}

type SecurityConfig struct {
	Authentication  []string               `json:"authentication"`
	Authorization  []string               `json:"authorization"`
	Encryption      EncryptionConfig        `json:"encryption"`
	RateLimiting    RateLimitConfig       `json:"rate_limiting"`
	InputValidation ValidationConfig       `json:"input_validation"`
	OWASP           []string               `json:"owasp"`
	Scanning        []ScanningConfig       `json:"scanning"`
}

type TestingConfig struct {
	Enabled         bool                   `json:"enabled"`
	Environment    []string               `json:"environment"` // "sandbox", "staging", "production"
	TestSuites      []TestSuite            `json:"test_suites"`
	Automation     []AutomationConfig      `json:"automation"`
	Continuous     bool                   `json:"continuous"`
}

type DeploymentConfig struct {
	Methods         []string               `json:"methods"` // "docker", "kubernetes", "vm", "serverless"
	Requirements    []Requirement           `json:"requirements"`
	Configuration   map[string]interface{} `json:"configuration"`
	Scripts        []DeploymentScript      `json:"scripts"`
	Monitoring      MonitoringConfig       `json:"monitoring"`
}

type SupportConfig struct {
	Type            string                 `json:"type"` // "community", "commercial", "enterprise"
	Channels        []SupportChannel       `json:"channels"`
	Availability    string                 `json:"availability"` // "24/7", "business_hours"
	ResponseTime    string                 `json:"response_time"`
	Documentation   string                 `json:"documentation"`
	Contact         ContactInfo            `json:"contact"`
}

type PricingConfig struct {
	Model           string                 `json:"model"` // "free", "freemium", "subscription", "usage_based"
	Tiers           []PricingTier          `json:"tiers"`
	FreeTrial       bool                   `json:"free_trial"`
	TrialDuration   time.Duration          `json:"trial_duration"`
	BillingCycle    string                 `json:"billing_cycle"` // "monthly", "yearly"
	PaymentMethods  []string               `json:"payment_methods"`
	Currency        string                 `json:"currency"`
}

type ComplianceInfo struct {
	Framework       string                 `json:"framework"`
	Version         string                 `json:"version"`
	Status          string                 `json:"status"` // "compliant", "partial", "non_compliant"
	LastAssessed   time.Time              `json:"last_assessed"`
	AssessmentType string                 `json:"assessment_type"`
	Evidence        []string               `json:"evidence"`
	Certifications []Certification        `json:"certifications"`
	Requirements    []Requirement           `json:"requirements"`
	Gaps            []ComplianceGap       `json:"gaps"`
}

type SDKConfig struct {
	Platform        string                 `json:"platform"` // "javascript", "python", "java", "go", "csharp", "php"
	Version         string                 `json:"version"`
	DownloadURL     string                 `json:"download_url"`
	Documentation   string                 `json:"documentation"`
	Examples        []SDKExample           `json:"examples"`
	Dependencies    []Dependency           `json:"dependencies"`
	Installation    InstallationConfig       `json:"installation"`
}

type IntegrationTemplate struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"`
	Type            string                 `json:"type"` // "connector", "workflow", "automation"
	Target          string                 `json:"target"` // "system", "application", "service"
	Configuration   map[string]interface{} `json:"configuration"`
	Steps           []TemplateStep         `json:"steps"`
	Parameters      []TemplateParameter    `json:"parameters"`
	Prerequisites   []string               `json:"prerequisites"`
	EstimatedTime   time.Duration          `json:"estimated_time"`
	Complexity      string                 `json:"complexity"` // "low", "medium", "high"
	Tags            []string               `json:"tags"`
	Enabled         bool                   `json:"enabled"`
}

type IntegrationWorkflow struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Trigger         WorkflowTrigger        `json:"trigger"`
	Steps           []WorkflowStep         `json:"steps"`
	Conditions      []WorkflowCondition    `json:"conditions"`
	Actions         []WorkflowAction       `json:"actions"`
	Notifications   []NotificationConfig   `json:"notifications"`
	Timeout         time.Duration          `json:"timeout"`
	RetryPolicy     RetryPolicy            `json:"retry_policy"`
	Enabled         bool                   `json:"enabled"`
}

type Connector struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Type            string                 `json:"type"` // "database", "messaging", "storage", "analytics"
	Protocol        string                 `json:"protocol"` // "http", "tcp", "udp", "grpc", "websocket"`
	Configuration   map[string]interface{} `json:"configuration"`
	Authentication  AuthConfig            `json:"authentication"`
	Testing         TestingConfig          `json:"testing"`
	Monitoring      MonitoringConfig       `json:"monitoring"`
	Documentation   string                 `json:"documentation"`
	Support         SupportConfig          `json:"support"`
	Status          string                 `json:"status"` // "active", "inactive", "error"
	LastTested      time.Time              `json:"last_tested"`
	TestResults     []TestResult           `json:"test_results"`
}

// NewAPIMarketplaceEngine creates a new API marketplace engine
func NewAPIMarketplaceEngine(config MarketplaceConfig) *APIMarketplaceEngine {
	return &APIMarketplaceEngine{
		config:               config,
		integrationManager:   NewIntegrationManager(config),
		appStoreManager:     NewAppStoreManager(config),
		developerPortal:      NewDeveloperPortal(config),
		apiGateway:          NewAPIGateway(config),
		monitoringService:    NewMonitoringService(config),
		billingService:      NewBillingService(config),
		securityService:     NewSecurityService(config),
		isRunning:           false,
		stopChan:            make(chan bool),
	}
}

// Start starts the API marketplace engine
func (ame *APIMarketplaceEngine) Start() error {
	if ame.isRunning {
		return fmt.Errorf("API marketplace engine is already running")
	}

	if !ame.config.Enabled {
		return fmt.Errorf("API marketplace is disabled")
	}

	ame.isRunning = true

	// Start background processes
	go ame.monitoringLoop()
	go ame.securityLoop()
	go ame.billingLoop()

	return nil
}

// Stop stops the API marketplace engine
func (ame *APIMarketplaceEngine) Stop() {
	if !ame.isRunning {
		return
	}

	ame.isRunning = false
	ame.stopChan <- true
}

// monitoringLoop runs monitoring processes
func (ame *APIMarketplaceEngine) monitoringLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for ame.isRunning {
		select {
		case <-ame.stopChan:
			return
		case <-ticker.C:
			ame.performMonitoring()
		}
	}
}

// securityLoop runs security processes
func (ame *APIMarketplaceEngine) securityLoop() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for ame.isRunning {
		select {
		case <-ame.stopChan:
			return
		case <-ticker.C:
			ame.performSecurityScans()
		}
	}
}

// billingLoop runs billing processes
func (ame *APIMarketplaceEngine) billingLoop() {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	for ame.isRunning {
		select {
		case <-ame.stopChan:
			return
		case <-ticker.C:
			ame.processBilling()
		}
	}
}

// performMonitoring performs marketplace monitoring
func (ame *APIMarketplaceEngine) performMonitoring() {
	// Implementation would collect and analyze marketplace metrics
}

// performSecurityScans performs security scans
func (ame *APIMarketplaceEngine) performSecurityScans() {
	// Implementation would perform security scans on integrations and apps
}

// processBilling processes billing operations
func (ame *APIMarketplaceEngine) processBilling() {
	// Implementation would process billing and subscriptions
}

// Constructor functions

func NewIntegrationManager(config MarketplaceConfig) *IntegrationManager {
	return &IntegrationManager{
		config:       config,
		integrations: make(map[string]*APIIntegration),
		connectors:   make(map[string]*Connector),
		templates:   make(map[string]*IntegrationTemplate),
		workflows:   make(map[string]*IntegrationWorkflow),
	}
}

func NewAppStoreManager(config MarketplaceConfig) *AppStoreManager {
	return &AppStoreManager{
		config:       config,
		applications: make(map[string]*MarketplaceApp),
		categories:   make(map[string]*AppCategory),
		reviews:      make(map[string]*AppReview),
		ratings:      make(map[string]*AppRating),
		trends:       make(map[string]*AppTrend),
		featured:     []string{},
	}
}

func NewDeveloperPortal(config MarketplaceConfig) *DeveloperPortal {
	return &DeveloperPortal{
		config:       config,
		developers:   make(map[string]*Developer),
		organizations: make(map[string]*Organization),
		apps:         make(map[string]*DeveloperApp),
		apiKeys:      make(map[string]*APIKey),
		subscriptions: make(map[string]*Subscription),
		analytics:    make(map[string]*DeveloperAnalytics),
	}
}

func NewAPIGateway(config MarketplaceConfig) *APIGateway {
	return &APIGateway{
		config:     config,
		routes:     make(map[string]*APIRoute),
		middleware: make(map[string]*GatewayMiddleware),
		policies:   make(map[string]*GatewayPolicy),
		monitoring: make(map[string]*RouteMonitoring),
	}
}

func NewMonitoringService(config MarketplaceConfig) *MonitoringService {
	return &MonitoringService{
		config:     config,
		metrics:    make(map[string]*MarketplaceMetric),
		alerts:     make(map[string]*MarketplaceAlert),
		dashboards: make(map[string]*MonitoringDashboard),
		reports:    make(map[string]*MonitoringReport),
	}
}

func NewBillingService(config MarketplaceConfig) *BillingService {
	return &BillingService{
		config:       config,
		plans:       make(map[string]*BillingPlan),
		subscriptions: make(map[string]*Subscription),
		invoices:    make(map[string]*Invoice),
		payments:    make(map[string]*Payment),
		transactions: make(map[string]*Transaction),
	}
}

func NewSecurityService(config MarketplaceConfig) *SecurityService {
	return &SecurityService{
		config:        config,
		policies:      make(map[string]*SecurityPolicy),
		vulnerabilities: make(map[string]*Vulnerability),
		scans:         make(map[string]*SecurityScan),
		compliance:    make(map[string]*ComplianceCheck),
		incidents:      make(map[string]*SecurityIncident),
	}
}

// Placeholder structures for completeness
type AuthConfig struct {
	Type     string                 `json:"type"`
	Settings map[string]interface{} `json:"settings"`
}

type AuthzConfig struct {
	Type     string                 `json:"type"`
	Policies []string               `json:"policies"`
}

type Parameter struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Required    bool        `json:"required"`
	Description string      `json:"description"`
	Validation  Validation  `json:"validation"`
}

type RequestBody struct {
	ContentType string      `json:"content_type"`
	Schema      interface{} `json:"schema"`
	Example     interface{} `json:"example"`
}

type ResponseBody struct {
	ContentType string      `json:"content_type"`
	Schema      interface{} `json:"schema"`
	Example     interface{} `json:"example"`
}

type APIExample struct {
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Request     map[string]interface{} `json:"request"`
	Response    map[string]interface{} `json:"response"`
}

type Property struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Description string      `json:"description"`
	Required    bool        `json:"required"`
	Format      string      `json:"format,omitempty"`
	Pattern     string      `json:"pattern,omitempty"`
	MinLength   *int        `json:"min_length,omitempty"`
	MaxLength   *int        `json:"max_length,omitempty"`
	Minimum     *float64    `json:"minimum,omitempty"`
	Maximum     *float64    `json:"maximum,omitempty"`
	Items       *Property   `json:"items,omitempty"`
}

type DeliveryMethod struct {
	Type     string                 `json:"type"`
	Endpoint string                 `json:"endpoint"`
	Protocol string                 `json:"protocol"`
	Format   string                 `json:"format"`
}

type EventExample struct {
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Trigger     map[string]interface{} `json:"trigger"`
	Payload     map[string]interface{} `json:"payload"`
	Response    map[string]interface{} `json:"response"`
}

type RetryPolicy struct {
	MaxAttempts int           `json:"max_attempts"`
	Delay       time.Duration `json:"delay"`
	Backoff     string        `json:"backoff"` // "fixed", "exponential", "linear"
}

type AlertConfig struct {
	Type        string                 `json:"type"`
	Condition   string                 `json:"condition"`
	Threshold   float64                `json:"threshold"`
	Severity    string                 `json:"severity"`
	Channels    []string               `json:"channels"`
	Message     string                 `json:"message"`
}

type DashboardConfig struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Widgets     []WidgetConfig        `json:"widgets"`
	Layout      string                 `json:"layout"`
	Refresh     time.Duration          `json:"refresh"`
}

type ReportingConfig struct {
	Type        string                 `json:"type"`
	Schedule    string                 `json:"schedule"`
	Format      string                 `json:"format"`
	Recipients  []string               `json:"recipients"`
	Template    string                 `json:"template"`
}

type LoggingConfig struct {
	Level       string                 `json:"level"`
	Format      string                 `json:"format"`
	Destination []string               `json:"destination"`
	Retention   time.Duration          `json:"retention"`
}

type ValidationConfig struct {
	Rules       []ValidationRule     `json:"rules"`
	Strict      bool                   `json:"strict"`
	Sanitize    bool                   `json:"sanitize"`
}

type ScanningConfig struct {
	Tools       []string               `json:"tools"`
	Frequency   string                 `json:"frequency"`
	Depth       string                 `json:"depth"`
	Automated   bool                   `json:"automated"`
}

type AutomationConfig struct {
	Tools       []string               `json:"tools"`
	Frameworks []string               `json:"frameworks"`
	Schedule    string                 `json:"schedule"`
	Triggers   []string               `json:"triggers"`
}

type Requirement struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Priority    string                 `json:"priority"`
	Category    string                 `json:"category"`
	Source      string                 `json:"source"`
}

type Dependency struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Version     string                 `json:"version"`
	Type        string                 `json:"type"`
	Required    bool                   `json:"required"`
	Description string                 `json:"description"`
	URL         string                 `json:"url"`
}

type IntegrationIssue struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Status      string                 `json:"status"` // "open", "investigating", "resolved", "closed"
	ReportedBy  string                 `json:"reported_by"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	ResolvedAt  time.Time              `json:"resolved_at"`
	ResolvedBy  string                 `json:"resolved_by"`
	Resolution  string                 `json:"resolution"`
	Tags        []string               `json:"tags"`
}

type ContactInfo struct {
	Email       string `json:"email"`
	Phone       string `json:"phone"`
	Website     string `json:"website"`
	Address     string `json:"address"`
	Social      map[string]string `json:"social"`
}

type LicenseInfo struct {
	Type        string    `json:"type"` // "mit", "apache", "gpl", "commercial"
	Version     string    `json:"version"`
	URL         string    `json:"url"`
	Permissions []string `json:"permissions"`
	Restrictions []string `json:"restrictions"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type UpdateInfo struct {
	Version     string    `json:"version"`
	ReleaseDate time.Time `json:"release_date"`
	Type        string    `json:"type"` // "major", "minor", "patch", "security"`
	Description string    `json:"description"`
	Changes     []string   `json:"changes"`
	DownloadURL  string    `json:"download_url"`
	Mandatory   bool      `json:"mandatory"`
}

type ChangelogEntry struct {
	Version     string    `json:"version"`
	Date        time.Time `json:"date"`
	Type        string    `json:"type"`
	Description string    `json:"description"`
	Changes     []Change   `json:"changes"`
	Author      string    `json:"author"`
}

type Change struct {
	Type        string    `json:"type"` // "added", "removed", "fixed", "improved", "deprecated"
	Description string    `json:"description"`
	Impact      string    `json:"impact"`
}

type AppFeature struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Category   string                 `json:"category"`
	Enabled    bool                   `json:"enabled"`
	Icon       string                 `json:"icon"`
	Screenshots []string               `json:"screenshots"`
}

type UseCase struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Industry    string                 `json:"industry"`
	Scenario   string                 `json:"scenario"`
	Benefits   []string               `json:"benefits"`
	Steps       []string               `json:"steps"`
	Tools       []string               `json:"tools"`
}

type CompatibilityInfo struct {
	Platform    string                 `json:"platform"`
	Version     string                 `json:"version"`
	Compatible  bool                   `json:"compatible"`
	Notes       string                 `json:"notes"`
}

type InstallationConfig struct {
	Type        string                 `json:"type"` // "manual", "automated", "guided"
	Steps       []InstallationStep     `json:"steps"`
	Prerequisites []string               `json:"prerequisites"`
	Requirements []Requirement       `json:"requirements"`
	EstimatedTime time.Duration          `json:"estimated_time"`
	Difficulty  string                 `json:"difficulty"` // "easy", "medium", "hard"
}

type ConfigurationConfig struct {
	Type        string                 `json:"type"` // "file", "environment", "api"
	Format      string                 `json:"format"`
	Schema      map[string]interface{} `json:"schema"`
	Defaults    map[string]interface{} `json:"defaults"`
	Validation  ValidationConfig       `json:"validation"`
}

type AppIssue struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Status      string                 `json:"status"`
	ReportedBy  string                 `json:"reported_by"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	ResolvedAt  time.Time              `json:"resolved_at"`
	ResolvedBy  string                 `json:"resolved_by"`
	Resolution  string                 `json:"resolution"`
	Tags        []string               `json:"tags"`
}

type AppReview struct {
	ID          string                 `json:"id"`
	AppID       string                 `json:"app_id"`
	Version     string                 `json:"version"`
	Rating      int                    `json:"rating"`
	Title       string                 `json:"title"`
	Content     string                 `json:"content"`
	Pros        []string               `json:"pros"`
	Cons        []string               `json:"cons"`
	Verified    bool                   `json:"verified"`
	Helpful     bool                   `json:"helpful"`
	Reviewer    string                 `json:"reviewer"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type AppRating struct {
	ID          string                 `json:"id"`
	AppID       string                 `json:"app_id"`
	Version     string                 `json:"version"`
	Rating      int                    `json:"rating"`
	Dimensions  []RatingDimension      `json:"dimensions"`
	ReviewCount int                    `json:"review_count"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type RatingDimension struct {
	Name        string  `json:"name"`
	Rating      int     `json:"rating"`
	Weight      float64 `json:"weight"`
	Description string  `json:"description"`
}

type AppTrend struct {
	Period      string    `json:"period"`
	Downloads   int64     `json:"downloads"`
	Ratings     int       `json:"ratings"`
	AverageRating float64   `json:"average_rating"`
	ActiveUsers int64     `json:"active_users"`
	Revenue     float64   `json:"revenue"`
}

type AppCategory struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Icon        string                 `json:"icon"`
	ParentID    string                 `json:"parent_id"`
	Apps        []string               `json:"apps"`
	Subcategories []string               `json:"subcategories"`
}

type DeveloperProfile struct {
	Bio         string                 `json:"bio"`
	Experience  []Experience           `json:"experience"`
	Skills      []Skill               `json:"skills"`
	Certifications []Certification     `json:"certifications"`
	Portfolio   []Portfolio           `json:"portfolio"`
	Social      map[string]string      `json:"social"`
	Preferences map[string]interface{} `json:"preferences"`
}

type DeveloperPreferences struct {
	Notifications NotificationPreferences `json:"notifications"`
	Privacy      PrivacySettings        `json:"privacy"`
	Appearance  AppearanceSettings     `json:"appearance"`
	Language     string                 `json:"language"`
	Timezone     string                 `json:"timezone"`
}

type NotificationPreferences struct {
	Email        bool                   `json:"email"`
	SMS          bool                   `json:"sms"`
	Push         bool                   `json:"push"`
	InApp        bool                   `json:"in_app"`
	Channels    []string               `json:"channels"`
	Frequency    string                 `json:"frequency"`
}

type PrivacySettings struct {
	ProfileVisibility string             `json:"profile_visibility"`
	ActivityTracking bool                 `json:"activity_tracking"`
	AnalyticsEnabled bool                 `json:"analytics_enabled"`
	DataSharing     bool                   `json:"data_sharing"`
}

type AppearanceSettings struct {
	Theme        string                 `json:"theme"`
	Language     string                 `json:"language"`
	Layout       string                 `json:"layout"`
	Customization map[string]interface{} `json:"customization"`
}

type Experience struct {
	Company     string    `json:"company"`
	Role        string    `json:"role"`
	StartDate   time.Time `json:"start_date"`
	EndDate     time.Time `json:"end_date"`
	Duration   string    `json:"duration"`
	Description string    `json:"description"`
	Technologies []string `json:"technologies"`
}

type Skill struct {
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Level       string    `json:"level"` // "beginner", "intermediate", "advanced", "expert"
	Experience  int       `json:"experience"`
	Endorsed    bool      `json:"endorsed"`
}

type Certification struct {
	Name        string    `json:"name"`
	Issuer      string    `json:"issuer"`
	Date        time.Time `json:"date"`
	Expires     time.Time `json:"expires"`
	Verified    bool       `json:"verified"`
	Credential  string    `json:"credential"`
}

type Portfolio struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"` // "app", "integration", "tool", "service"`
	URL         string                 `json:"url"`
	Repository  string                 `json:"repository"`
	Screenshots []string               `json:"screenshots"`
	Technologies []string               `json:"technologies"`
	Features    []string               `json:"features"`
	Status      string                 `json:"status"` // "published", "draft", "archived"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type DeveloperSecurity struct {
	TwoFactorEnabled bool                   `json:"two_factor_enabled"`
	APIKeyRotation  bool                   `json:"api_key_rotation"`
	SessionTimeout  time.Duration          `json:"session_timeout"`
	LoginAttempts  int                    `json:"login_attempts"`
	LastLogin      time.Time              `json:"last_login"`
	SecurityEvents []SecurityEvent        `json:"security_events"`
}

type DeveloperAnalytics struct {
	AppViews      map[string]int64        `json:"app_views"`
	APIUsage      map[string]int64        `json:"api_usage"`
	Downloads     map[string]int64        `json:"downloads"`
	Ratings       map[string]int64        `json:"ratings"`
	Revenue       map[string]float64      `json:"revenue"`
	ActiveUsers   map[string]int64        `json:"active_users"`
	Metrics       []MetricData           `json:"metrics"`
	Reports       []ReportData           `json:"reports"`
}

type APIKey struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Key         string                 `json:"key"`
	Secret      string                 `json:"secret"`
	Permissions []string               `json:"permissions"`
	RateLimit   RateLimitConfig       `json:"rate_limit"`
	ExpiresAt   time.Time              `json:"expires_at"`
	CreatedAt   time.Time              `json:"created_at"`
	LastUsed    time.Time              `json:"last_used"`
	Status      string                 `json:"status"` // "active", "expired", "revoked"
}

type Subscription struct {
	ID              string                 `json:"id"`
	UserID          string                 `json:"user_id"`
	PlanID          string                 `json:"plan_id"`
	Status          string                 `json:"status"` // "active", "cancelled", "expired", "suspended"`
	StartDate       time.Time              `json:"start_date"`
	EndDate         time.Time              `json:"end_date"`
	BillingCycle    string                 `json:"billing_cycle"`
	Amount          float64                `json:"amount"`
	Currency        string                 `json:"currency"`
	PaymentMethod   string                 `json:"payment_method"`
	NextBillingDate time.Time              `json:"next_billing_date"`
	Features        []string               `json:"features"`
	Usage           map[string]interface{} `json:"usage"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

type Organization struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "company", "individual", "non_profit"
	Industry        string                 `json:"industry"`
	Size            string                 `json:"size"` // "startup", "small", "medium", "large", "enterprise"`
	Website         string                 `json:"website"`
	Contact         ContactInfo            `json:"contact"`
	Address         string                 `json:"address"`
	Verification    VerificationInfo       `json:"verification"`
	Members         []string               `json:"members"`
	Subscriptions   []Subscription         `json:"subscriptions"`
	Billing         BillingInfo            `json:"billing"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

type DeveloperApp struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Version         string                 `json:"version"`
	Status          string                 `json:"status"` // "draft", "published", "deprecated", "removed"`
	Category        string                 `json:"category"`
	Platform        []string               `json:"platform"`
	Repository      string                 `json:"repository"`
	Documentation   string                 `json:"documentation"`
	Downloads       int64                  `json:"downloads"`
	ActiveUsers     int64                  `json:"active_users"`
	Ratings         []AppRating            `json:"ratings"`
	Reviews         []AppReview            `json:"reviews"`
	Issues          []AppIssue             `json:"issues"`
	Revenue         float64                `json:"revenue"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	PublishedAt     time.Time              `json:"published_at"`
}

type VerificationInfo struct {
	Status      string    `json:"status"` // "verified", "pending", "rejected"
	Method      string    `json:"method"` // "email", "phone", "document"
	VerifiedBy  string    `json:"verified_by"`
	VerifiedAt  time.Time `json:"verified_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Documents   []string  `json:"documents"`
}

type BillingInfo struct {
	Method      string    `json:"method"` // "credit_card", "bank_transfer", "invoice"
	Address     string    `json:"address"`
	CardType    string    `json:"card_type"`
	LastFour    string    `json:"last_four"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Placeholder structures for completeness
type APIRoute struct {
	ID          string `json:"id"`
	Path        string `json:"path"`
	Method      string `json:"method"`
	Description string `json:"description"`
	Handler     string `json:"handler"`
	Middleware  []string `json:"middleware"`
	Policies    []string `json:"policies"`
}

type GatewayMiddleware struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Configuration map[string]interface{} `json:"configuration"`
	Enabled     bool                   `json:"enabled"`
}

type GatewayPolicy struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Rules       []PolicyRule           `json:"rules"`
	Action      string                 `json:"action"`
	Enabled     bool                   `json:"enabled"`
}

type RouteMonitoring struct {
	RouteID     string    `json:"route_id"`
	Metrics     []Metric `json:"metrics"`
	Alerts      []Alert   `json:"alerts"`
	Status      string    `json:"status"`
	LastChecked time.Time `json:"last_checked"`
}

type MarketplaceMetric struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Value       float64                `json:"value"`
	Unit        string                 `json:"unit"`
	Timestamp   time.Time              `json:"timestamp"`
	Tags        []string               `json:"tags"`
	Dimensions  map[string]string     `json:"dimensions"`
}

type MarketplaceAlert struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Source      string                 `json:"source"`
	Target      string                 `json:"target"`
	TriggeredAt time.Time              `json:"triggered_at"`
	Status      string                 `json:"status"`
	Context     map[string]interface{} `json:"context"`
	Actions     []string               `json:"actions"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type MonitoringDashboard struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Widgets     []WidgetConfig        `json:"widgets"`
	Layout      string                 `json:"layout"`
	Refresh     time.Duration          `json:"refresh"`
	Owner       string                 `json:"owner"`
	Shared      bool                   `json:"shared"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type MonitoringReport struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Period      string                 `json:"period"`
	GeneratedAt time.Time              `json:"generated_at"`
	GeneratedBy string                 `json:"generated_by"`
	Format      string                 `json:"format"`
	Content     map[string]interface{} `json:"content"`
	Sections    []ReportSection       `json:"sections"`
	Data        []ReportData           `json:"data"`
	Status      string                 `json:"status"`
}

type BillingPlan struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"` // "free", "freemium", "premium", "enterprise"
	Price       float64                `json:"price"`
	Currency    string                 `json:"currency"`
	BillingCycle string                 `json:"billing_cycle"`
	Features    []string               `json:"features"`
	Limits      map[string]interface{} `json:"limits"`
	Trial       bool                   `json:"trial"`
	TrialDays   int                    `json:"trial_days"`
	Active      bool                   `json:"active"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type Invoice struct {
	ID              string                 `json:"id"`
	SubscriptionID  string                 `json:"subscription_id"`
	UserID          string                 `json:"user_id"`
	Number          string                 `json:"number"`
	Status          string                 `json:"status"` // "draft", "sent", "paid", "overdue", "cancelled"
	IssueDate       time.Time              `json:"issue_date"`
	DueDate         time.Time              `json:"due_date"`
	PaidDate        time.Time              `json:"paid_date"`
	Amount          float64                `json:"amount"`
	Currency        string                 `json:"currency"`
	Items           []InvoiceItem          `json:"items"`
	Tax             float64                `json:"tax"`
	Total           float64                `json:"total"`
	PaymentMethod   string                 `json:"payment_method"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

type Payment struct {
	ID              string                 `json:"id"`
	InvoiceID       string                 `json:"invoice_id"`
	SubscriptionID  string                 `json:"subscription_id"`
	UserID          string                 `json:"user_id"`
	Amount          float64                `json:"amount"`
	Currency        string                 `json:"currency"`
	Method          string                 `json:"method"`
	Status          string                 `json:"status"` // "pending", "processing", "completed", "failed", "refunded"`
	TransactionID   string                 `json:"transaction_id"`
	ProcessedAt     time.Time              `json:"processed_at"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

type Transaction struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "payment", "refund", "adjustment"`
	Amount          float64                `json:"amount"`
	Currency        string                 `json:"currency"`
	Status          string                 `json:"status"`
	Method          string                 `json:"method"`
	Gateway         string                 `json:"gateway"`
	TransactionID   string                 `json:"transaction_id"`
	Description     string                 `json:"description"`
	Metadata        map[string]interface{} `json:"metadata"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

type InvoiceItem struct {
	Description string                 `json:"description"`
	Quantity    int                    `json:"quantity"`
	UnitPrice   float64                `json:"unit_price"`
	Amount     float64                `json:"amount"`
	Tax         float64                `json:"tax"`
	Total       float64                `json:"total"`
}

type SecurityPolicy struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"` // "authentication", "authorization", "data_protection", "api_security"
	Rules       []SecurityRule       `json:"rules"`
	Enforcement string                 `json:"enforcement"` // "strict", "lenient", "disabled"`
	Enabled     bool                   `json:"enabled"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type SecurityRule struct {
	ID          string                 `json:"id"`
	Condition   string                 `json:"condition"`
	Action      string                 `json:"action"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type Vulnerability struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	CVSScore    float64                `json:"cvss_score"`
	CVE         string                 `json:"cve"`
	Affected    []string               `json:"affected"`
	Remediation string                 `json:"remediation"`
	Patch       string                 `json:"patch"`
	Discovered  time.Time              `json:"discovered"`
	Published   time.Time              `json:"published"`
	Reporter   string                 `json:"reporter"`
	Status      string                 `json:"status"` // "open", "investigating", "resolved", "false_positive"
}

type SecurityScan struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "vulnerability", "malware", "compliance", "performance"`
	Target      string                 `json:"target"`
	Tool        string                 `json:"tool"`
	Results     []ScanResult          `json:"results"`
	Status      string                 `json:"status"` // "running", "completed", "failed"`
	StartedAt   time.Time              `json:"started_at"`
	CompletedAt time.Time              `json:"completed_at"`
	Duration   time.Duration          `json:"duration"`
}

type ScanResult struct {
	Type        string                 `json:"type"`
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Location    string                 `json:"location"`
	Remediation string                 `json:"remediation"`
	References []string               `json:"references"`
}

type ComplianceCheck struct {
	ID          string                 `json:"id"`
	Standard    string                 `json:"standard"`
	Requirements []ComplianceRequirement `json:"requirements"`
	Results     []ComplianceResult   `json:"results"`
	Score       float64                `json:"score"`
	Status      string                 `json:"status"` // "compliant", "partial", "non_compliant"`
	CheckedAt   time.Time              `json:"checked_at"`
	NextCheck   time.Time              `json:"next_check"`
}

type ComplianceResult struct {
	Requirement string                 `json:"requirement"`
	Status      string                 `json:"status"`
	Evidence    []string               `json:"evidence"`
	Gaps        []string               `json:"gaps"`
	Recommendations []string           `json:"recommendations"`
}

type SecurityIncident struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "breach", "vulnerability", "malware", "policy_violation"
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Affected    []string               `json:"affected"`
	Impact      string                 `json:"impact"`
	Likelihood  string                 `json:"likelihood"`
	RiskScore   float64                `json:"risk_score"`
	Discovered   time.Time              `json:"discovered"`
	Reported    time.Time              `json:"reported"`
	AssignedTo   string                 `json:"assigned_to"`
	Status      string                 `json:"status"` // "new", "investigating", "resolved", "closed"
	ResolvedAt  time.Time              `json:"resolved_at"`
	ResolvedBy  string                 `json:"resolved_by"`
	Resolution  string                 `json:"resolution"`
	Actions     []IncidentAction      `json:"actions"`
	Timeline    []TimelineEvent       `json:"timeline"`
	Lessons     []IncidentLesson      `json:"lessons"`
	Tags        []string               `json:"tags"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type IncidentAction struct {
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Owner       string                 `json:"owner"`
	Status      string                 `json:"status"`
	CreatedAt   time.Time              `json:"created_at"`
	CompletedAt time.Time              `json:"completed_at"`
	Results     []ActionResult        `json:"results"`
}

type TimelineEvent struct {
	Timestamp   time.Time              `json:"timestamp"`
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Actor       string                 `json:"actor"`
	Target      string                 `json:"target"`
	Details     map[string]interface{} `json:"details"`
}

type IncidentLesson struct {
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Learned     string                 `json:"learned"`
	Recommendations []string           `json:"recommendations"`
	Preventive  bool                   `json:"preventive"`
}

type TemplateStep struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Required    bool                   `json:"required"`
	Order       int                    `json:"order"`
}

type TemplateParameter struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Required    bool        `json:"required"`
	Default     interface{} `json:"default"`
	Description string      `json:"description"`
	Validation  Validation  `json:"validation"`
}

type WorkflowTrigger struct {
	Type        string                 `json:"type"`
	Conditions  map[string]interface{} `json:"conditions"`
	Parameters  map[string]interface{} `json:"parameters"`
}

type WorkflowStep struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
	Required    bool                   `json:"required"`
	Order       int                    `json:"order"`
	Timeout     time.Duration          `json:"timeout"`
	RetryPolicy RetryPolicy            `json:"retry_policy"`
}

type WorkflowCondition struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Attribute   string                 `json:"attribute"`
	Operator    string                 `json:"operator"`
	Value       interface{}            `json:"value"`
	LogicalOp   string                 `json:"logical_op"`
}

type WorkflowAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Target      string                 `json:"target"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type NotificationConfig struct {
	Type        string                 `json:"type"`
	Channel     string                 `json:"channel"`
	Template    string                 `json:"template"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type ValidationRule struct {
	Field       string                 `json:"field"`
	Type        string                 `json:"type"`
	Required    bool                   `json:"required"`
	MinLength   *int                   `json:"min_length,omitempty"`
	MaxLength   *int                   `json:"max_length,omitempty"`
	Min         *float64               `json:"min,omitempty"`
	Max         *float64               `json:"max,omitempty"`
	Pattern     *string               `json:"pattern,omitempty"`
	Enum        []string               `json:"enum,omitempty"`
}

type Validation struct {
	Rules       []ValidationRule     `json:"rules"`
	Strict      bool                   `json:"strict"`
	Sanitize    bool                   `json:"sanitize"`
}

type InstallationStep struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Required    bool                   `json:"required"`
	Order       int                    `json:"order"`
}

type MetricData struct {
	Name        string    `json:"name"`
	Value       float64   `json:"value"`
	Timestamp   time.Time `json:"timestamp"`
	Tags        []string  `json:"tags"`
}

type ReportData struct {
	Type        string    `json:"type"`
	Content     string    `json:"content"`
	Format      string    `json:"format"`
	Size        int64     `json:"size"`
	Hash        string    `json:"hash"`
	CreatedAt   time.Time `json:"created_at"`
}

type ReportSection struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Content     string                 `json:"content"`
	Order       int                    `json:"order"`
	Type        string                 `json:"type"`
}

type WidgetConfig struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Title       string                 `json:"title"`
	Content     string                 `json:"content"`
	Configuration map[string]interface{} `json:"configuration"`
}

type PolicyRule struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Condition   string                 `json:"condition"`
	Action      string                 `json:"action"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type ActionResult struct {
	Type        string                 `json:"type"`
	Status      string                 `json:"status"`
	Message     string                 `json:"message"`
	Data        map[string]interface{} `json:"data"`
	Timestamp   time.Time              `json:"timestamp"`
}

// CreateDefaultMarketplaceConfig creates default marketplace configuration
func CreateDefaultMarketplaceConfig() MarketplaceConfig {
	return MarketplaceConfig{
		Enabled:                 true,
		PublicAccess:            true,
		DeveloperRegistration:  true,
		AppSubmission:          true,
		RevenueSharing:          false,
		APIVersioning:          true,
		RateLimiting:            true,
		Authentication:          "oauth2",
		Authorization:          "rbac",
		APIDocumentation:        true,
		SDKProvisioning:          true,
		TestingEnvironment:       true,
		SandboxEnvironment:        true,
		MarketplaceURL:           "https://marketplace.cyberhandsome.local",
		DeveloperPortalURL:       "https://developer.cyberhandsome.local",
		APIDocumentationURL:     "https://docs.cyberhandsome.local",
		IntegrationAPIs:          map[string]string{},
		NotificationChannels:      []string{"email", "slack", "webhook"},
		ComplianceFrameworks:    []string{"GDPR", "HIPAA", "SOX", "PCI-DSS", "ISO 27001"},
		SupportedPlatforms:        []string{"javascript", "python", "java", "go", "csharp", "php"},
	}
}
