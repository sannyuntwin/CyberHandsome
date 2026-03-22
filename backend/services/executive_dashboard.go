package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ExecutiveDashboardEngine provides executive dashboards and advanced reporting
type ExecutiveDashboardEngine struct {
	config           DashboardConfig
	dashboardManager *DashboardManager
	reportingEngine  *AdvancedReportingEngine
	analyticsEngine  *ExecutiveAnalyticsEngine
	visualizationEngine *VisualizationEngine
	alertEngine      *ExecutiveAlertEngine
	aiEngine        *AIInsightsEngine
	threatIntelEngine *ThreatIntelligenceEngine
	financialEngine  *FinancialIntelligenceEngine
	mobileEngine    *MobileDashboardEngine
	businessEngine   *BusinessIntelligenceEngine
	isRunning        bool
	stopChan         chan bool
}

// DashboardConfig represents dashboard configuration
type DashboardConfig struct {
	Enabled               bool          `json:"enabled"`
	RealTimeUpdates       bool          `json:"real_time_updates"`
	AutoRefresh           bool          `json:"auto_refresh"`
	RefreshInterval       time.Duration `json:"refresh_interval"`
	DataRetentionDays     int           `json:"data_retention_days"`
	ExportEnabled         bool          `json:"export_enabled"`
	NotificationChannels  []string      `json:"notification_channels"`
	IntegrationAPIs      map[string]string `json:"integration_apis"`
	MLRecommendations    bool          `json:"ml_recommendations"`
	PredictionEnabled    bool          `json:"prediction_enabled"`
	DrillDownEnabled     bool          `json:"drill_down_enabled"`
	CustomDashboards     bool          `json:"custom_dashboards"`
	RoleBasedAccess      bool          `json:"role_based_access"`
	AuditLogging         bool          `json:"audit_logging"`
	PerformanceMonitoring bool          `json:"performance_monitoring"`
	// Additional Features
	AIInsightsEnabled     bool          `json:"ai_insights_enabled"`
	NaturalLanguageQuery  bool          `json:"natural_language_query"`
	ThreatMapEnabled     bool          `json:"threat_map_enabled"`
	FinancialMetrics      bool          `json:"financial_metrics_enabled"`
	MobileDashboard      bool          `json:"mobile_dashboard_enabled"`
	BusinessIntelligence bool          `json:"business_intelligence_enabled"`
	RiskSimulation      bool          `json:"risk_simulation_enabled"`
	ExecutiveBriefing   bool          `json:"executive_briefing_enabled"`
	ArchiveAnalysis     bool          `json:"archive_analysis_enabled"`
	APIDataAccess       bool          `json:"api_data_access_enabled"`
	CustomThemes         bool          `json:"custom_themes_enabled"`
	MultiLanguage        bool          `json:"multi_language_enabled"`
}

// DashboardManager manages executive dashboards
type DashboardManager struct {
	config     DashboardConfig
	dashboards map[string]*ExecutiveDashboard
	templates  map[string]*DashboardTemplate
	widgets    map[string]*DashboardWidget
	layouts    map[string]*DashboardLayout
}

// AdvancedReportingEngine generates advanced reports
type AdvancedReportingEngine struct {
	config     DashboardConfig
	templates  map[string]*ReportTemplate
	generators map[string]*ReportGenerator
	schedules  map[string]*ReportSchedule
}

// ExecutiveAnalyticsEngine provides executive analytics
type ExecutiveAnalyticsEngine struct {
	config     DashboardConfig
	metrics    map[string]*ExecutiveMetric
	kpis       map[string]*KPI
	models     map[string]*PredictiveModel
	insights   map[string]*ExecutiveInsight
}

// VisualizationEngine handles data visualization
type VisualizationEngine struct {
	config     DashboardConfig
	charts     map[string]*Chart
	graphs     map[string]*Graph
	heatmaps   map[string]*Heatmap
	timelines  map[string]*Timeline
}

// ExecutiveAlertEngine manages executive alerts
type ExecutiveAlertEngine struct {
	config     DashboardConfig
	alerts     map[string]*ExecutiveAlert
	policies   map[string]*AlertPolicy
	channels   map[string]*AlertChannel
}

// AIInsightsEngine provides AI-powered insights and natural language processing
type AIInsightsEngine struct {
	config     DashboardConfig
	queries    map[string]*NaturalLanguageQuery
	insights   map[string]*AIInsight
	insightModels map[string]*InsightModel
	automation map[string]*InsightAutomation
}

// ThreatIntelligenceEngine provides advanced threat intelligence visualization
type ThreatIntelligenceEngine struct {
	config     DashboardConfig
	threatMaps map[string]*ThreatMap
	correlations map[string]*IOCCorrelation
	attackChains map[string]*AttackChain
	threatLandscape map[string]*ThreatLandscape
}

// FinancialIntelligenceEngine provides financial security metrics and ROI analysis
type FinancialIntelligenceEngine struct {
	config     DashboardConfig
	metrics    map[string]*FinancialMetric
	roiAnalysis map[string]*ROIAnalysis
	budgetPlanning map[string]*BudgetPlan
	vendorManagement map[string]*VendorPerformance
}

// MobileDashboardEngine provides mobile security metrics and BYOD analytics
type MobileDashboardEngine struct {
	config     DashboardConfig
	mobileMetrics map[string]*MobileSecurityMetric
	byodAnalytics map[string]*BYODAnalytics
	remoteWorkforce map[string]*RemoteWorkforceSecurity
}

// BusinessIntelligenceEngine provides business system integration and analytics
type BusinessIntelligenceEngine struct {
	config     DashboardConfig
	erpIntegration map[string]*ERPIntegration
	itsmIntegration map[string]*ITSMDashboard
	crmIntegration map[string]*CRMIntegration
	businessImpact map[string]*BusinessImpactAnalysis
}

// ExecutiveDashboard represents an executive dashboard
type ExecutiveDashboard struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "executive", "operational", "technical", "compliance"
	Category        string                 `json:"category"` // "security", "risk", "compliance", "performance", "financial"
	Owner           string                 `json:"owner"`
	Layout          DashboardLayout         `json:"layout"`
	Widgets         []DashboardWidget      `json:"widgets"`
	Filters         []DashboardFilter      `json:"filters"`
	Parameters      map[string]interface{} `json:"parameters"`
	RefreshRate     time.Duration          `json:"refresh_rate"`
	LastRefresh     time.Time              `json:"last_refresh"`
	AccessControl   AccessControl         `json:"access_control"`
	Permissions     []string               `json:"permissions"`
	Enabled         bool                   `json:"enabled"`
	Version         string                 `json:"version"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	LastAccessed    time.Time              `json:"last_accessed"`
	AccessCount     int64                  `json:"access_count"`
	FavoriteCount   int64                  `json:"favorite_count"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"`
}

// DashboardTemplate represents a dashboard template
type DashboardTemplate struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"`
	Type            string                 `json:"type"`
	Layout          DashboardLayout         `json:"layout"`
	Widgets         []DashboardWidget      `json:"widgets"`
	Parameters      []TemplateParameter    `json:"parameters"`
	RequiredData    []DataRequirement     `json:"required_data"`
	Preview         string                 `json:"preview"`
	Enabled         bool                   `json:"enabled"`
	Version         string                 `json:"version"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// DashboardWidget represents a dashboard widget
type DashboardWidget struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "chart", "metric", "table", "text", "gauge", "map"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Position        WidgetPosition         `json:"position"`
	Size            WidgetSize             `json:"size"`
	DataSource      WidgetDataSource       `json:"data_source"`
	Configuration   WidgetConfiguration    `json:"configuration"`
	Visualization   VisualizationConfig    `json:"visualization"`
	Interactivity   InteractivityConfig    `json:"interactivity"`
	Alerts          []WidgetAlert          `json:"alerts"`
	DrillDown       DrillDownConfig        `json:"drill_down"`
	RefreshRate     time.Duration          `json:"refresh_rate"`
	LastUpdate      time.Time              `json:"last_update"`
	Status          string                 `json:"status"` // "loading", "ready", "error"
	Error           string                 `json:"error,omitempty"`
	Permissions     []string               `json:"permissions"`
	Enabled         bool                   `json:"enabled"`
}

// DashboardLayout represents dashboard layout
type DashboardLayout struct {
	Type        string           `json:"type"` // "grid", "flex", "absolute"
	Columns     int              `json:"columns"`
	Rows        int              `json:"rows"`
	Gutter      int              `json:"gutter"`
	Margin      int              `json:"margin"`
	Responsive  bool             `json:"responsive"`
	Breakpoints []LayoutBreakpoint `json:"breakpoints"`
	Theme       LayoutTheme      `json:"theme"`
}

// DashboardFilter represents a dashboard filter
type DashboardFilter struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "date", "text", "select", "multiselect", "range"
	Field       string                 `json:"field"`
	Options     []FilterOption         `json:"options"`
	DefaultValue interface{}            `json:"default_value"`
	Required    bool                   `json:"required"`
	Visible     bool                   `json:"visible"`
	Position    int                    `json:"position"`
	Validation  FilterValidation       `json:"validation"`
}

// AccessControl represents access control
type AccessControl struct {
	Type        string   `json:"type"` // "role_based", "attribute_based", "hybrid"
	Roles       []string `json:"roles"`
	Attributes  []string `json:"attributes"`
	Policies    []string `json:"policies"`
	DenyByDefault bool    `json:"deny_by_default"`
}

// WidgetPosition represents widget position
type WidgetPosition struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// WidgetSize represents widget size
type WidgetSize struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

// WidgetDataSource represents widget data source
type WidgetDataSource struct {
	Type       string                 `json:"type"` // "api", "database", "file", "stream", "ml"
	Endpoint   string                 `json:"endpoint"`
	Query      string                 `json:"query"`
	Parameters map[string]interface{} `json:"parameters"`
	Cache      CacheConfig            `json:"cache"`
	Refresh    RefreshConfig          `json:"refresh"`
	Transform  TransformConfig        `json:"transform"`
}

// WidgetConfiguration represents widget configuration
type WidgetConfiguration struct {
	Theme       string                 `json:"theme"`
	Colors      []string               `json:"colors"`
	Labels      map[string]string      `json:"labels"`
	Units       string                 `json:"units"`
	Format      string                 `json:"format"`
	Precision   int                    `json:"precision"`
	Range       RangeConfig            `json:"range"`
	Legend      LegendConfig           `json:"legend"`
	Tooltip     TooltipConfig          `json:"tooltip"`
	Animation   AnimationConfig        `json:"animation"`
}

// VisualizationConfig represents visualization configuration
type VisualizationConfig struct {
	ChartType   string                 `json:"chart_type"` // "line", "bar", "pie", "scatter", "heatmap", "gauge"
	Axis       AxisConfig             `json:"axis"`
	Grid       GridConfig             `json:"grid"`
	Series     []SeriesConfig         `json:"series"`
	Markers    []MarkerConfig         `json:"markers"`
	Annotations []AnnotationConfig     `json:"annotations"`
}

// InteractivityConfig represents interactivity configuration
type InteractivityConfig struct {
	Clickable   bool                   `json:"clickable"`
	Hoverable   bool                   `json:"hoverable"`
	Zoomable    bool                   `json:"zoomable"`
	Filterable  bool                   `json:"filterable"`
	Exportable  bool                   `json:"exportable"`
	Actions     []WidgetAction         `json:"actions"`
}

// WidgetAlert represents widget alerts
type WidgetAlert struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "threshold", "anomaly", "trend", "data_quality"`
	Condition   AlertCondition         `json:"condition"`
	Severity    string                 `json:"severity"`
	Message     string                 `json:"message"`
	Actions     []AlertAction          `json:"actions"`
	Enabled     bool                   `json:"enabled"`
}

// DrillDownConfig represents drill-down configuration
type DrillDownConfig struct {
	Enabled     bool                   `json:"enabled"`
	Target      string                 `json:"target"` // "dashboard", "report", "detail"
	Parameters  map[string]interface{} `json:"parameters"`
	Filters     []string               `json:"filters"`
}

// Supporting structures

type FilterOption struct {
	Value string      `json:"value"`
	Label string      `json:"label"`
	Icon  string      `json:"icon,omitempty"`
	Color string      `json:"color,omitempty"`
}

type FilterValidation struct {
	Required bool     `json:"required"`
	Min      *int     `json:"min,omitempty"`
	Max      *int     `json:"max,omitempty"`
	Pattern  *string  `json:"pattern,omitempty"`
	Enum     []string `json:"enum,omitempty"`
}

type LayoutBreakpoint struct {
	Name     string `json:"name"`
	Width    int    `json:"width"`
	Columns  int    `json:"columns"`
	Layout   string `json:"layout"`
}

type LayoutTheme struct {
	Name        string `json:"name"`
	Primary     string `json:"primary"`
	Secondary   string `json:"secondary"`
	Background  string `json:"background"`
	Text        string `json:"text"`
	Border      string `json:"border"`
}

type TemplateParameter struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Required    bool        `json:"required"`
	Default     interface{} `json:"default"`
	Description string      `json:"description"`
	Options     []string    `json:"options,omitempty"`
	Validation  Validation  `json:"validation"`
}

type DataRequirement struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Source      string `json:"source"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

type CacheConfig struct {
	Enabled     bool          `json:"enabled"`
	TTL         time.Duration `json:"ttl"`
	MaxSize     int           `json:"max_size"`
	Strategy    string        `json:"strategy"` // "lru", "fifo", "lfu"
}

type RefreshConfig struct {
	Enabled     bool          `json:"enabled"`
	Interval    time.Duration `json:"interval"`
	Trigger     string        `json:"trigger"` // "time", "event", "manual"
	RealTime    bool          `json:"real_time"`
}

type TransformConfig struct {
	Type        string                 `json:"type"` // "javascript", "sql", "python"
	Script      string                 `json:"script"`
	Parameters  map[string]interface{} `json:"parameters"`
}

type RangeConfig struct {
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	Steps  int     `json:"steps"`
	Format string  `json:"format"`
}

type LegendConfig struct {
	Enabled bool     `json:"enabled"`
	Position string   `json:"position"` // "top", "bottom", "left", "right"
	Format  string   `json:"format"`
}

type TooltipConfig struct {
	Enabled bool     `json:"enabled"`
	Format  string   `json:"format"`
	Shared  bool     `json:"shared"`
}

type AnimationConfig struct {
	Enabled bool     `json:"enabled"`
	Duration int      `json:"duration"`
	Easing  string   `json:"easing"`
}

type AxisConfig struct {
	XAxis Axis `json:"x_axis"`
	YAxis Axis `json:"y_axis"`
}

type Axis struct {
	Enabled     bool     `json:"enabled"`
	Type        string   `json:"type"` // "linear", "logarithmic", "category", "time"
	Title       string   `json:"title"`
	Labels      []string `json:"labels"`
	Range       RangeConfig `json:"range"`
	Grid        bool     `json:"grid"`
	Ticks       int      `json:"ticks"`
	Format      string   `json:"format"`
}

type GridConfig struct {
	Enabled bool   `json:"enabled"`
	Color   string `json:"color"`
	Width   int    `json:"width"`
	Style   string `json:"style"`
}

type SeriesConfig struct {
	Name     string      `json:"name"`
	Type     string      `json:"type"` // "line", "bar", "area", "scatter"
	Data     []float64   `json:"data"`
	Color    string      `json:"color"`
	Style    string      `json:"style"`
	Width    int         `json:"width"`
	Marker   MarkerConfig `json:"marker"`
}

type MarkerConfig struct {
	Enabled bool   `json:"enabled"`
	Type    string `json:"type"` // "circle", "square", "triangle", "diamond"
	Size    int    `json:"size"`
	Color   string `json:"color"`
}

type AnnotationConfig struct {
	Type     string `json:"type"` // "line", "rect", "text", "image"`
	Position string `json:"position"`
	Content  string `json:"content"`
	Style    string `json:"style"`
}

type WidgetAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "drill_down", "export", "filter", "alert"
	Label       string                 `json:"label"`
	Icon        string                 `json:"icon"`
	Parameters  map[string]interface{} `json:"parameters"`
	Target      string                 `json:"target"`
	Enabled     bool                   `json:"enabled"`
}

type AlertCondition struct {
	Field     string      `json:"field"`
	Operator  string      `json:"operator"` // ">", "<", "=", "!=", "contains", "regex"
	Value     interface{} `json:"value"`
	Threshold float64     `json:"threshold,omitempty"`
}

type AlertAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "notify", "execute", "escalate"
	Label       string                 `json:"label"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

// ExecutiveMetric represents an executive metric
type ExecutiveMetric struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "security", "risk", "compliance", "performance", "financial"
	Type            string                 `json:"type"` // "counter", "percentage", "rate", "ratio", "score"
	Unit            string                 `json:"unit"`
	Formula         string                 `json:"formula"`
	DataSource      MetricDataSource       `json:"data_source"`
	Aggregation     string                 `json:"aggregation"` // "sum", "avg", "min", "max", "count"
	TimeRange       TimeRange              `json:"time_range"`
	Comparison      ComparisonConfig        `json:"comparison"`
	Targets         []TargetConfig         `json:"targets"`
	Alerts          []MetricAlert         `json:"alerts"`
	Trends          []TrendData           `json:"trends"`
	Forecast        ForecastData           `json:"forecast"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"` // "calculating", "ready", "error"
	Value           float64                `json:"value"`
	PreviousValue   float64                `json:"previous_value"`
	Change          float64                `json:"change"`
	ChangePercent   float64                `json:"change_percent"`
	Trend           string                 `json:"trend"` // "up", "down", "stable"
	Confidence      float64                `json:"confidence"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// KPI represents a Key Performance Indicator
type KPI struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"`
	StrategicObjective string             `json:"strategic_objective"`
	Type            string                 `json:"type"` // "leading", "lagging"`
	Formula         string                 `json:"formula"`
	DataSource      KPIDataSource        `json:"data_source"`
	Targets         []KPITarget           `json:"targets"`
	Current         KPIValue              `json:"current"`
	Historical      []KPIValue            `json:"historical"`
	Benchmark       KPIBenchmark          `json:"benchmark"`
	Performance     KPIPerformance        `json:"performance"`
	Alerts          []KPIAlert            `json:"alerts"`
	Trends          []KPITrend            `json:"trends"`
	Owner           string                 `json:"owner"`
	Frequency       string                 `json:"frequency"` // "daily", "weekly", "monthly", "quarterly"`
	ReportingPeriod string                 `json:"reporting_period"`
	Weight          float64                `json:"weight"`
	Status          string                 `json:"status"` // "on_track", "at_risk", "critical", "not_measured"`
	LastUpdated     time.Time              `json:"last_updated"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// PredictiveModel represents a predictive model
type PredictiveModel struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "risk", "threat", "compliance", "performance"
	Algorithm       string                 `json:"algorithm"`
	Features        []ModelFeature         `json:"features"`
	TrainingData    TrainingDataConfig     `json:"training_data"`
	Validation      ValidationConfig       `json:"validation"`
	Predictions     []Prediction           `json:"predictions"`
	Performance     ModelPerformance       `json:"performance"`
	Accuracy       float64                `json:"accuracy"`
	Precision       float64                `json:"precision"`
	Recall          float64                `json:"recall"`
	F1Score         float64                `json:"f1_score"`
	LastTrained      time.Time              `json:"last_trained"`
	NextTraining     time.Time              `json:"next_training"`
	Status          string                 `json:"status"` // "training", "ready", "error", "deprecated"`
	Enabled         bool                   `json:"enabled"`
	Version         string                 `json:"version"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// ExecutiveInsight represents an executive insight
type ExecutiveInsight struct {
	ID              string                 `json:"id"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "opportunity", "risk", "trend", "anomaly"
	Severity        string                 `json:"severity"` // "low", "medium", "high", "critical"`
	Confidence      float64                `json:"confidence"`
	Impact          string                 `json:"impact"` // "financial", "operational", "security", "compliance"
	Timeframe       TimeRange              `json:"timeframe"`
	DataSource      []string               `json:"data_source"`
	Analysis        AnalysisResult         `json:"analysis"`
	Recommendations []string               `json:"recommendations"`
	Actions         []InsightAction        `json:"actions"`
	RelatedMetrics  []string               `json:"related_metrics"`
	RelatedKPIs     []string               `json:"related_kpis"`
	Owner           string                 `json:"owner"`
	Status          string                 `json:"status"` // "new", "reviewed", "accepted", "rejected", "implemented"
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	DueDate         time.Time              `json:"due_date"`
	CompletedAt     time.Time              `json:"completed_at"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"`
}

// Chart represents a chart visualization
type Chart struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "line", "bar", "pie", "scatter", "heatmap", "gauge", "funnel"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Data            ChartData             `json:"data"`
	Configuration   ChartConfiguration    `json:"configuration"`
	Interactivity   InteractivityConfig    `json:"interactivity"`
	Annotations     []ChartAnnotation     `json:"annotations"`
	Export          ExportConfig          `json:"export"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"` // "loading", "ready", "error"`
	Error           string                 `json:"error,omitempty"`
}

// Graph represents a graph visualization
type Graph struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "network", "tree", "hierarchy", "flow"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Nodes           []GraphNode           `json:"nodes"`
	Edges           []GraphEdge           `json:"edges"`
	Layout          GraphLayout           `json:"layout"`
	Configuration   GraphConfiguration    `json:"configuration"`
	Interactivity   InteractivityConfig    `json:"interactivity"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"`
}

// Heatmap represents a heatmap visualization
type Heatmap struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "geographic", "activity", "risk", "performance"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Data            HeatmapData           `json:"data"`
	Configuration   HeatmapConfiguration  `json:"configuration"`
	ColorScheme     ColorScheme            `json:"color_scheme"`
	Interactivity   InteractivityConfig    `json:"interactivity"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"`
}

// Timeline represents a timeline visualization
type Timeline struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "events", "gantt", "milestones"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Events          []TimelineEvent       `json:"events"`
	Configuration   TimelineConfiguration  `json:"configuration"`
	Interactivity   InteractivityConfig    `json:"interactivity"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"`
}

// ExecutiveAlert represents an executive alert
type ExecutiveAlert struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "kpi", "metric", "trend", "anomaly", "compliance"
	Severity        string                 `json:"severity"` // "low", "medium", "high", "critical"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Source          string                 `json:"source"`
	Target          string                 `json:"target"`
	TriggeredAt     time.Time              `json:"triggered_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	Status          string                 `json:"status"` // "active", "acknowledged", "resolved", "false_positive"`
	Context         map[string]interface{} `json:"context"`
	Data            map[string]interface{} `json:"data"`
	Recommendations []string               `json:"recommendations"`
	Actions         []ExecutiveAlertAction `json:"actions"`
	AssignedTo      string                 `json:"assigned_to"`
	AcknowledgedAt  time.Time              `json:"acknowledged_at"`
	AcknowledgedBy  string                 `json:"acknowledged_by"`
	ResolvedAt      time.Time              `json:"resolved_at"`
	ResolvedBy      string                 `json:"resolved_by"`
	Resolution      string                 `json:"resolution"`
	Notifications   []Notification         `json:"notifications"`
	Tags            []string               `json:"tags"`
}

// Supporting structures for metrics and data

type MetricDataSource struct {
	Type       string                 `json:"type"` // "database", "api", "stream", "file"
	Endpoint   string                 `json:"endpoint"`
	Query      string                 `json:"query"`
	Parameters map[string]interface{} `json:"parameters"`
	Cache      CacheConfig            `json:"cache"`
	Transform  TransformConfig        `json:"transform"`
}

type ComparisonConfig struct {
	Enabled     bool     `json:"enabled"`
	Period      string   `json:"period"` // "previous_period", "previous_year", "custom"
	Offset      int      `json:"offset"`
	Percentage  bool     `json:"percentage"`
}

type TargetConfig struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Value       float64 `json:"value"`
	Period      string  `json:"period"` // "daily", "weekly", "monthly", "quarterly", "yearly"`
	Deadline    string  `json:"deadline"`
	Owner       string  `json:"owner"`
}

type MetricAlert struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "threshold", "anomaly", "trend"
	Condition   AlertCondition         `json:"condition"`
	Severity    string                 `json:"severity"`
	Message     string                 `json:"message"`
	Actions     []AlertAction          `json:"actions"`
	Enabled     bool                   `json:"enabled"`
}

type TrendData struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Change    float64   `json:"change"`
	Trend     string    `json:"trend"`
}

type ForecastData struct {
	Period     string    `json:"period"`
	Values     []float64 `json:"values"`
	Confidence []float64 `json:"confidence"`
	Accuracy  float64   `json:"accuracy"`
}

// KPI structures

type KPIDataSource struct {
	Type       string                 `json:"type"`
	Endpoint   string                 `json:"endpoint"`
	Query      string                 `json:"query"`
	Parameters map[string]interface{} `json:"parameters"`
}

type KPITarget struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Value       float64 `json:"value"`
	Period      string  `json:"period"`
	Deadline    string  `json:"deadline"`
	Owner       string  `json:"owner"`
	Status      string  `json:"status"` // "not_started", "in_progress", "achieved", "missed"
}

type KPIValue struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Status    string    `json:"status"`
	Notes     string    `json:"notes"`
}

type KPIBenchmark struct {
	Source    string  `json:"source"`
	Industry  string  `json:"industry"`
	Average   float64 `json:"average"`
	Top10     float64 `json:"top_10"`
	Top25     float64 `json:"top_25"`
	Bottom25  float64 `json:"bottom_25"`
	Period    string  `json:"period"`
}

type KPIPerformance struct {
	Score        float64 `json:"score"`
	Rating       string  `json:"rating"` // "excellent", "good", "fair", "poor"
	Trend        string  `json:"trend"`
	Achievement  float64 `json:"achievement"`
	Gap          float64 `json:"gap"`
}

type KPIAlert struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Condition   AlertCondition         `json:"condition"`
	Severity    string                 `json:"severity"`
	Message     string                 `json:"message"`
	Actions     []AlertAction          `json:"actions"`
	Enabled     bool                   `json:"enabled"`
}

type KPITrend struct {
	Period      string    `json:"period"`
	Direction   string    `json:"direction"` // "up", "down", "stable"
	Change      float64   `json:"change"`
	ChangePercent float64 `json:"change_percent"`
	Significance string    `json:"significance"` // "significant", "minor", "none"
}

// Predictive Model structures

type ModelFeature struct {
	Name        string  `json:"name"`
	Type        string  `json:"type"` // "numerical", "categorical", "text", "time"
	Importance  float64 `json:"importance"`
	Enabled     bool    `json:"enabled"`
	Description string  `json:"description"`
}

type TrainingDataConfig struct {
	Source      string    `json:"source"`
	Period      TimeRange `json:"period"`
	Features    []string  `json:"features"`
	Target      string    `json:"target"`
	Validation  float64   `json:"validation_split"`
	Preprocessing []string `json:"preprocessing"`
}

type ValidationConfig struct {
	Method      string  `json:"method"` // "cross_validation", "hold_out", "bootstrap"`
	Folds       int     `json:"folds"`
	Metrics     []string `json:"metrics"`
	Threshold   float64 `json:"threshold"`
}

type Prediction struct {
	ID          string                 `json:"id"`
	Timestamp   time.Time              `json:"timestamp"`
	Input       map[string]interface{} `json:"input"`
	Output      map[string]interface{} `json:"output"`
	Confidence  float64                `json:"confidence"`
	Probability map[string]float64     `json:"probability"`
	Explanation string                 `json:"explanation"`
	ValidUntil  time.Time              `json:"valid_until"`
}

type ModelPerformance struct {
	Accuracy    float64 `json:"accuracy"`
	Precision   float64 `json:"precision"`
	Recall      float64 `json:"recall"`
	F1Score     float64 `json:"f1_score"`
	ROCAUC      float64 `json:"roc_auc"`
	MAE         float64 `json:"mae"` // Mean Absolute Error
	RMSE        float64 `json:"rmse"` // Root Mean Square Error
	MAPE        float64 `json:"mape"` // Mean Absolute Percentage Error
	TrainingTime time.Duration `json:"training_time"`
}

// Insight structures

type AnalysisResult struct {
	Method      string                 `json:"method"`
	Algorithm   string                 `json:"algorithm"`
	Parameters  map[string]interface{} `json:"parameters"`
	Confidence  float64                `json:"confidence"`
	Findings    []string               `json:"findings"`
	Summary     string                 `json:"summary"`
	Details     map[string]interface{} `json:"details"`
}

type InsightAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "investigate", "implement", "monitor", "communicate"`
	Description string                 `json:"description"`
	Priority    int                    `json:"priority"`
	Owner       string                 `json:"owner"`
	DueDate     time.Time              `json:"due_date"`
	Status      string                 `json:"status"` // "pending", "in_progress", "completed", "cancelled"`
	CompletedAt time.Time              `json:"completed_at"`
	CompletedBy string                 `json:"completed_by"`
	Cost        float64                `json:"cost"`
	Impact      string                 `json:"impact"`
}

// Visualization structures

type ChartData struct {
	Labels []string      `json:"labels"`
	Datasets []Dataset     `json:"datasets"`
}

type Dataset struct {
	Label           string           `json:"label"`
	Data            []float64       `json:"data"`
	BackgroundColor string         `json:"background_color"`
	BorderColor     string         `json:"border_color"`
	BorderWidth     int              `json:"border_width"`
}

type ChartConfiguration struct {
	Responsive   bool             `json:"responsive"`
	MaintainAspectRatio bool        `json:"maintain_aspect_ratio"`
	Plugins     []string         `json:"plugins"`
	Options     map[string]interface{} `json:"options"`
}

type ChartAnnotation struct {
	Type        string    `json:"type"` // "line", "box", "label", "point"
	XValue      float64   `json:"x_value"`
	YValue      float64   `json:"y_value"`
	XAxis      string    `json:"x_axis"`
	YAxis      string    `json:"y_axis"`
	Label       string    `json:"label"`
	Content     string    `json:"content"`
	Style       string    `json:"style"`
	BackgroundColor string `json:"background_color"`
	BorderColor string     `json:"border_color"`
}

type ExportConfig struct {
	Enabled     bool     `json:"enabled"`
	Formats     []string `json:"formats"` // "png", "jpg", "svg", "pdf", "csv", "json"
	Quality    int      `json:"quality"`
	Filename    string    `json:"filename"`
}

type GraphNode struct {
	ID          string                 `json:"id"`
	Label       string                 `json:"label"`
	Type        string                 `json:"type"` // "entity", "event", "metric", "alert"
	Size        float64                `json:"size"`
	Color       string                 `json:"color"`
	Shape       string                 `json:"shape"`
	Position    Position               `json:"position"`
	Data        map[string]interface{} `json:"data"`
	Attributes  map[string]interface{} `json:"attributes"`
}

type GraphEdge struct {
	ID          string                 `json:"id"`
	Source      string                 `json:"source"`
	Target      string                 `json:"target"`
	Type        string                 `json:"type"` // "relationship", "influence", "dependency"
	Weight      float64                `json:"weight"`
	Color       string                 `json:"color"`
	Style       string                 `json:"style"`
	Arrows      []string               `json:"arrows"`
	Labels      []string               `json:"labels"`
	Data        map[string]interface{} `json:"data"`
}

type GraphLayout struct {
	Type        string                 `json:"type"` // "force", "hierarchical", "circular", "grid"
	Algorithm   string                 `json:"algorithm"`
	Parameters  map[string]interface{} `json:"parameters"`
	Iterations  int                    `json:"iterations"`
}

type GraphConfiguration struct {
	Interactive  bool                   `json:"interactive"`
	Navigation  NavigationConfig       `json:"navigation"`
	Styling     StylingConfig         `json:"styling"`
	Physics     PhysicsConfig          `json:"physics"`
}

type NavigationConfig struct {
	ZoomEnabled bool   `json:"zoom_enabled"`
	PanEnabled bool   `json:"pan_enabled"`
	Controls    []string `json:"controls"`
}

type StylingConfig struct {
	Theme       string                 `json:"theme"`
	Colors      map[string]string      `json:"colors"`
	Fonts       map[string]string      `json:"fonts"`
	Sizes       map[string]int         `json:"sizes"`
}

type PhysicsConfig struct {
	Enabled     bool     `json:"enabled"`
	Repulsion   float64   `json:"repulsion"`
	Attraction  float64   `json:"attraction"`
	Spring      float64   `json:"spring"`
	Damping     float64   `json:"damping"`
}

type HeatmapData struct {
	XAxis      []string               `json:"x_axis"`
	YAxis      []string               `json:"y_axis"`
	Values     [][]float64            `json:"values"`
	Metadata   map[string]interface{} `json:"metadata"`
	Statistics HeatmapStatistics       `json:"statistics"`
}

type HeatmapConfiguration struct {
	ColorScale  ColorScale             `json:"color_scale"`
	Interpolation string                 `json:"interpolation"`
	Tooltip     TooltipConfig          `json:"tooltip"`
	Legend      LegendConfig           `json:"legend"`
	Thresholds  []ThresholdConfig      `json:"thresholds"`
}

type ColorScale struct {
	Type        string   `json:"type"` // "sequential", "diverging", "categorical"
	Colors      []string `json:"colors"`
	Min         float64  `json:"min"`
	Max         float64  `json:"max"`
	Steps       int      `json:"steps"`
}

type ThresholdConfig struct {
	Value       float64  `json:"value"`
	Color       string   `json:"color"`
	Label       string   `json:"label"`
	Operator    string   `json:"operator"`
}

type HeatmapStatistics struct {
	Min         float64 `json:"min"`
	Max         float64 `json:"max"`
	Mean        float64 `json:"mean"`
	Median      float64 `json:"median"`
	StdDev      float64 `json:"std_dev"`
	Count       int     `json:"count"`
	NullCount   int     `json:"null_count"`
}

type TimelineConfiguration struct {
	Orientation string                 `json:"orientation"` // "horizontal", "vertical"
	Layout      string                 `json:"layout"` // "top", "bottom", "left", "right"
	Grouping    bool                   `json:"grouping"`
	Clustering   bool                   `json:"clustering"`
	Zoom        bool                   `json:"zoom"`
	Filter      FilterConfig           `json:"filter"`
}

type FilterConfig struct {
	Enabled     bool     `json:"enabled"`
	Fields      []string `json:"fields"`
	Operators   []string `json:"operators"`
	Placeholder string   `json:"placeholder"`
}

// Executive Alert structures

type ExecutiveAlertAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "acknowledge", "resolve", "escalate", "assign"
	Label       string                 `json:"label"`
	Icon        string                 `json:"icon"`
	Parameters  map[string]interface{} `json:"parameters"`
	Target      string                 `json:"target"`
	Enabled     bool                   `json:"enabled"`
}

// NewExecutiveDashboardEngine creates a new executive dashboard engine
func NewExecutiveDashboardEngine(config DashboardConfig) *ExecutiveDashboardEngine {
	return &ExecutiveDashboardEngine{
		config:           config,
		dashboardManager: NewDashboardManager(config),
		reportingEngine:  NewAdvancedReportingEngine(config),
		analyticsEngine:  NewExecutiveAnalyticsEngine(config),
		visualizationEngine: NewVisualizationEngine(config),
		alertEngine:      NewExecutiveAlertEngine(config),
		isRunning:        false,
		stopChan:         make(chan bool),
	}
}

// Start starts the executive dashboard engine
func (ede *ExecutiveDashboardEngine) Start() error {
	if ede.isRunning {
		return fmt.Errorf("executive dashboard engine is already running")
	}

	if !ede.config.Enabled {
		return fmt.Errorf("executive dashboard is disabled")
	}

	ede.isRunning = true

	// Start background processes
	if ede.config.RealTimeUpdates {
		go ede.realTimeUpdateLoop()
	}

	if ede.config.AutoRefresh {
		go ede.autoRefreshLoop()
	}

	return nil
}

// Stop stops the executive dashboard engine
func (ede *ExecutiveDashboardEngine) Stop() {
	if !ede.isRunning {
		return
	}

	ede.isRunning = false
	ede.stopChan <- true
}

// realTimeUpdateLoop runs real-time updates
func (ede *ExecutiveDashboardEngine) realTimeUpdateLoop() {
	ticker := time.NewTicker(ede.config.RefreshInterval)
	defer ticker.Stop()

	for ede.isRunning {
		select {
		case <-ede.stopChan:
			return
		case <-ticker.C:
			ede.updateDashboards()
		}
	}
}

// autoRefreshLoop runs auto-refresh
func (ede *ExecutiveDashboardEngine) autoRefreshLoop() {
	// Implementation would handle auto-refresh logic
}

// updateDashboards updates all dashboards
func (ede *ExecutiveDashboardEngine) updateDashboards() {
	// Implementation would update all dashboards with latest data
}

// Constructor functions

func NewDashboardManager(config DashboardConfig) *DashboardManager {
	return &DashboardManager{
		config:     config,
		dashboards: make(map[string]*ExecutiveDashboard),
		templates:  make(map[string]*DashboardTemplate),
		widgets:    make(map[string]*DashboardWidget),
		layouts:    make(map[string]*DashboardLayout),
	}
}

func NewAdvancedReportingEngine(config DashboardConfig) *AdvancedReportingEngine {
	return &AdvancedReportingEngine{
		config:     config,
		templates:  make(map[string]*ReportTemplate),
		generators: make(map[string]*ReportGenerator),
		schedules:  make(map[string]*ReportSchedule),
	}
}

func NewExecutiveAnalyticsEngine(config DashboardConfig) *ExecutiveAnalyticsEngine {
	return &ExecutiveAnalyticsEngine{
		config:   config,
		metrics:  make(map[string]*ExecutiveMetric),
		kpis:     make(map[string]*KPI),
		models:   make(map[string]*PredictiveModel),
		insights: make(map[string]*ExecutiveInsight),
	}
}

func NewVisualizationEngine(config DashboardConfig) *VisualizationEngine {
	return &VisualizationEngine{
		config:   config,
		charts:   make(map[string]*Chart),
		graphs:   make(map[string]*Graph),
		heatmaps: make(map[string]*Heatmap),
		timelines: make(map[string]*Timeline),
	}
}

func NewExecutiveAlertEngine(config DashboardConfig) *ExecutiveAlertEngine {
	return &ExecutiveAlertEngine{
		config:   config,
		alerts:   make(map[string]*ExecutiveAlert),
		policies: make(map[string]*AlertPolicy),
		channels: make(map[string]*AlertChannel),
	}
}

// AI Insights and Natural Language Processing structures

// NaturalLanguageQuery represents a natural language query to the dashboard
type NaturalLanguageQuery struct {
	ID          string                 `json:"id"`
	Query       string                 `json:"query"`
	Interpretation QueryInterpretation   `json:"interpretation"`
	Results     []QueryResult          `json:"results"`
	Confidence  float64                `json:"confidence"`
	ExecutedAt  time.Time              `json:"executed_at"`
	ExecutedBy  string                 `json:"executed_by"`
	Context     map[string]interface{} `json:"context"`
}

// QueryInterpretation represents the interpretation of a natural language query
type QueryInterpretation struct {
	Intent      string                 `json:"intent"` // "show", "compare", "analyze", "predict"
	Entities    []QueryEntity         `json:"entities"`
	TimeRange   TimeRange              `json:"time_range"`
	Filters     []QueryFilter          `json:"filters"`
	Aggregation string                 `json:"aggregation"`
	Metrics     []string               `json:"metrics"`
}

// QueryEntity represents an entity extracted from a natural language query
type QueryEntity struct {
	Type        string `json:"type"` // "metric", "time", "filter", "aggregation"
	Value       string `json:"value"`
	Confidence  float64 `json:"confidence"`
	StartPosition int    `json:"start_position"`
	EndPosition   int    `json:"end_position"`
}

// QueryFilter represents a filter extracted from a natural language query
type QueryFilter struct {
	Field       string      `json:"field"`
	Operator    string      `json:"operator"`
	Value       interface{} `json:"value"`
	Negate      bool        `json:"negate"`
}

// QueryResult represents the result of a natural language query
type QueryResult struct {
	Type        string                 `json:"type"` // "chart", "metric", "table", "insight"
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Data        map[string]interface{} `json:"data"`
	Visualization VisualizationConfig    `json:"visualization"`
	Insights    []string               `json:"insights"`
	Confidence  float64                `json:"confidence"`
}

// AIInsight represents an AI-generated insight
type AIInsight struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "anomaly", "trend", "prediction", "recommendation"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Severity        string                 `json:"severity"`
	Confidence      float64                `json:"confidence"`
	DataSources     []string               `json:"data_sources"`
	Analysis        InsightAnalysis        `json:"analysis"`
	Recommendations []string               `json:"recommendations"`
	Actions         []InsightAction        `json:"actions"`
	GeneratedAt     time.Time              `json:"generated_at"`
	GeneratedBy     string                 `json:"generated_by"`
	ExpiresAt       time.Time              `json:"expires_at"`
	Status          string                 `json:"status"` // "active", "acknowledged", "resolved", "false_positive"`
	Tags            []string               `json:"tags"`
	Context         map[string]interface{} `json:"context"`
}

// InsightAnalysis represents the analysis behind an insight
type InsightAnalysis struct {
	Method        string                 `json:"method"`
	Algorithm     string                 `json:"algorithm"`
	Parameters    map[string]interface{} `json:"parameters"`
	DataPoints    []DataPoint            `json:"data_points"`
	Statistical   StatisticalAnalysis     `json:"statistical"`
	Confidence    float64                `json:"confidence"`
	Explainability map[string]interface{} `json:"explainability"`
}

// DataPoint represents a data point in analysis
type DataPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Metadata  map[string]interface{} `json:"metadata"`
}

// StatisticalAnalysis represents statistical analysis results
type StatisticalAnalysis struct {
	Mean       float64 `json:"mean"`
	Median     float64 `json:"median"`
	Mode       float64 `json:"mode"`
	StdDev     float64 `json:"std_dev"`
	Variance   float64 `json:"variance"`
	Skewness   float64 `json:"skewness"`
	Kurtosis   float64 `json:"kurtosis"`
	Min        float64 `json:"min"`
	Max        float64 `json:"max"`
	Range      float64 `json:"range"`
	Percentiles map[string]float64 `json:"percentiles"`
}

// InsightAction represents an action recommended by AI insights
type InsightAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "investigate", "remediate", "escalate", "monitor"`
	Description string                 `json:"description"`
	Priority    int                    `json:"priority"`
	Target      string                 `json:"target"`
	Parameters  map[string]interface{} `json:"parameters"`
	Automated   bool                   `json:"automated"`
	EstimatedTime time.Duration          `json:"estimated_time"`
}

// InsightModel represents an AI insight generation model
type InsightModel struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "anomaly_detection", "trend_analysis", "prediction", "clustering"`
	Algorithm   string                 `json:"algorithm"`
	Features    []ModelFeature         `json:"features"`
	Parameters  map[string]interface{} `json:"parameters"`
	Performance ModelPerformance       `json:"performance"`
	Training    ModelTraining          `json:"training"`
	Enabled     bool                   `json:"enabled"`
	Version     string                 `json:"version"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// InsightAutomation represents automated insight processing
type InsightAutomation struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "generation", "validation", "distribution"`
	Trigger     AutomationTrigger       `json:"trigger"`
	Actions     []AutomationAction      `json:"actions"`
	Schedule    AutomationSchedule      `json:"schedule"`
	Enabled     bool                   `json:"enabled"`
	LastRun     time.Time              `json:"last_run"`
	Status      string                 `json:"status"` // "idle", "running", "completed", "failed"`
}

// AutomationTrigger represents a trigger for automation
type AutomationTrigger struct {
	Type        string                 `json:"type"` // "time", "event", "condition", "data_change"`
	Conditions  map[string]interface{} `json:"conditions"`
	Parameters  map[string]interface{} `json:"parameters"`
}

// AutomationAction represents an automation action
type AutomationAction struct {
	Type        string                 `json:"type"` // "generate_insight", "send_alert", "update_dashboard", "execute_query"`
	Target      string                 `json:"target"`
	Parameters  map[string]interface{} `json:"parameters"`
	Conditions  []string               `json:"conditions"`
	Enabled     bool                   `json:"enabled"`
}

// AutomationSchedule represents an automation schedule
type AutomationSchedule struct {
	Type     string    `json:"type"` // "cron", "interval", "once"
	Interval time.Duration `json:"interval,omitempty"`
	CronExpr string    `json:"cron_expr,omitempty"`
	StartTime time.Time `json:"start_time"`
	EndTime   time.Time `json:"end_time,omitempty"`
}

// Threat Intelligence Visualization structures

// ThreatMap represents a global threat landscape map
type ThreatMap struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Type            string                 `json:"type"` // "global", "regional", "industry_specific"
	Regions         []ThreatRegion        `json:"regions"`
	ThreatActors    []ThreatActor         `json:"threat_actors"`
	AttackVectors   []AttackVector        `json:"attack_vectors"`
	IOCs           []ThreatIOC           `json:"iocs"`
	HeatmapData     HeatmapData           `json:"heatmap_data"`
	LastUpdated     time.Time              `json:"last_updated"`
	GeneratedBy     string                 `json:"generated_by"`
	Confidence      float64                `json:"confidence"`
}

// ThreatRegion represents a threat region
type ThreatRegion struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Country     string    `json:"country"`
	Region      string    `json:"region"`
	City        string    `json:"city"`
	Latitude    float64   `json:"latitude"`
	Longitude   float64   `json:"longitude"`
	ThreatLevel string    `json:"threat_level"`
	RiskScore   float64   `json:"risk_score"`
	Threats    []string  `json:"threats"`
	LastUpdated time.Time `json:"last_updated"`
}

// ThreatActor represents a threat actor
type ThreatActor struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Alias           []string               `json:"alias"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "apt", "cybercrime", "hacktivist", "state_sponsored"`
	Origin          string                 `json:"origin"`
	Motivation     string                 `json:"motivation"` // "financial", "political", "espionage", "destruction"`
	Capabilities    []string               `json:"capabilities"`
	Targets         []string               `json:"targets"`
	AttackPatterns  []string               `json:"attack_patterns"`
	Tools           []string               `json:"tools"`
	Infrastructure  []string               `json:"infrastructure"`
	FirstSeen       time.Time              `json:"first_seen"`
	LastSeen        time.Time              `json:"last_seen"`
	ThreatLevel     string                 `json:"threat_level"`
	Confidence      float64                `json:"confidence"`
	References      []string               `json:"references"`
	Tags            []string               `json:"tags"`
}

// AttackVector represents an attack vector
type AttackVector struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "network", "local", "social_engineering", "physical"
	Techniques      []string               `json:"techniques"`
	Platforms       []string               `json:"platforms"`
	Complexity     string                 `json:"complexity"` // "low", "medium", "high"
	RequiredAccess  string                 `json:"required_access"`
	Impact         string                 `json:"impact"` // "confidentiality", "integrity", "availability"`
	Remediation    string                 `json:"remediation"`
	References      []string               `json:"references"`
	Confidence      float64                `json:"confidence"`
}

// ThreatIOC represents a threat indicator of compromise
type ThreatIOC struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "ip", "domain", "url", "hash", "email", "certificate"
	Value           string                 `json:"value"`
	Description     string                 `json:"description"`
	Source          string                 `json:"source"`
	FirstSeen       time.Time              `json:"first_seen"`
	LastSeen        time.Time              `json:"last_seen"`
	Confidence      float64                `json:"confidence"`
	ThreatLevel     string                 `json:"threat_level"`
	Tags            []string               `json:"tags"`
	Context         map[string]interface{} `json:"context"`
	RelatedIOCs     []string               `json:"related_iocs"`
	AttackPatterns  []string               `json:"attack_patterns"`
	MITRETechniques []string             `json:"mitre_techniques"`
}

// IOCCorrelation represents correlation between IOCs
type IOCCorrelation struct {
	ID              string                 `json:"id"`
	IOCs            []string               `json:"iocs"`
	CorrelationType string                 `json:"correlation_type"` // "temporal", "network", "attribution", "behavioral"`
	Confidence      float64                `json:"confidence"`
	Relationship    string                 `json:"relationship"`
	Description     string                 `json:"description"`
	Evidence        []CorrelationEvidence   `json:"evidence"`
	GeneratedAt     time.Time              `json:"generated_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
}

// CorrelationEvidence represents evidence for IOC correlation
type CorrelationEvidence struct {
	Type        string                 `json:"type"` // "network", "temporal", "attribution", "behavioral"
	Description string                 `json:"description"`
	Data        map[string]interface{} `json:"data"`
	Confidence  float64                `json:"confidence"`
	Source      string                 `json:"source"`
	Timestamp   time.Time              `json:"timestamp"`
}

// AttackChain represents a cyber attack chain
type AttackChain struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	ThreatActor     string                 `json:"threat_actor"`
	Stages          []AttackStage         `json:"stages"`
	Techniques      []string               `json:"techniques"`
	Tactics         []string               `json:"tactics"`
	Tools           []string               `json:"tools"`
	Infrastructure  []string               `json:"infrastructure"`
	Targets         []string               `json:"targets"`
	FirstSeen       time.Time              `json:"first_seen"`
	LastSeen        time.Time              `json:"last_seen"`
	Confidence      float64                `json:"confidence"`
	References      []string               `json:"references"`
	Status          string                 `json:"status"` // "active", "completed", "disrupted"`
}

// AttackStage represents a stage in an attack chain
type AttackStage struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	MITREPhase      string                 `json:"mitre_phase"` // "reconnaissance", "weaponization", "delivery", "exploitation", "installation", "command_control", "actions_on_objectives"`
	Techniques      []string               `json:"techniques"`
	Procedures      []string               `json:"procedures"`
	Tools           []string               `json:"tools"`
	IOCs            []string               `json:"iocs"`
	Success         bool                   `json:"success"`
	StartTime       time.Time              `json:"start_time"`
	EndTime         time.Time              `json:"end_time"`
	Duration        time.Duration          `json:"duration"`
	Indicators      []string               `json:"indicators"`
}

// ThreatLandscape represents overall threat landscape analysis
type ThreatLandscape struct {
	ID              string                 `json:"id"`
	Period          TimeRange              `json:"period"`
	ThreatActors    []ThreatActorSummary  `json:"threat_actors"`
	AttackVectors   []AttackVectorSummary  `json:"attack_vectors"`
	Vulnerabilities  []VulnerabilitySummary `json:"vulnerabilities"`
	Trends          []ThreatTrend         `json:"trends"`
	RiskAssessment  RiskAssessment         `json:"risk_assessment"`
	Recommendations []string               `json:"recommendations"`
	GeneratedAt     time.Time              `json:"generated_at"`
	NextUpdate      time.Time              `json:"next_update"`
}

// ThreatActorSummary represents a summary of threat actor activity
type ThreatActorSummary struct {
	ActorID         string    `json:"actor_id"`
	Name            string    `json:"name"`
	ActivityLevel   string    `json:"activity_level"` // "low", "medium", "high", "critical"`
	TargetSectors   []string  `json:"target_sectors"`
	GeographicFocus []string  `json:"geographic_focus"`
	RecentActivity  []string  `json:"recent_activity"`
	ThreatLevel     string    `json:"threat_level"`
	RiskScore       float64   `json:"risk_score"`
}

// AttackVectorSummary represents a summary of attack vector activity
type AttackVectorSummary struct {
	VectorID       string    `json:"vector_id"`
	Name           string    `json:"name"`
	Category       string    `json:"category"`
	ActivityLevel  string    `json:"activity_level"`
	SuccessRate    float64   `json:"success_rate"`
	TargetSystems  []string  `json:"target_systems"`
	RecentAttacks []string  `json:"recent_attacks"`
	RiskScore      float64   `json:"risk_score"`
}

// VulnerabilitySummary represents a summary of vulnerability activity
type VulnerabilitySummary struct {
	VulnID         string    `json:"vuln_id"`
	Name            string    `json:"name"`
	Severity        string    `json:"severity"`
	CVSScore        float64   `json:"cvss_score"`
	AffectedSystems []string  `json:"affected_systems"`
	ExploitStatus   string    `json:"exploit_status"` // "none", "poc", "weaponized"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	RiskScore       float64   `json:"risk_score"`
}

// ThreatTrend represents a threat trend
type ThreatTrend struct {
	TrendID        string    `json:"trend_id"`
	Type           string    `json:"type"` // "increasing", "decreasing", "stable", "emerging"`
	ThreatType     string    `json:"threat_type"`
	Description     string    `json:"description"`
	Timeline       []TrendPoint `json:"timeline"`
	Prediction     []TrendPoint `json:"prediction"`
	Confidence     float64   `json:"confidence"`
	Impact         string    `json:"impact"`
	Recommendations []string  `json:"recommendations"`
}

// TrendPoint represents a point in a trend
type TrendPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Label     string    `json:"label"`
	Metadata  map[string]interface{} `json:"metadata"`
}

// RiskAssessment represents a risk assessment
type RiskAssessment struct {
	OverallRisk      string    `json:"overall_risk"` // "low", "medium", "high", "critical"`
	RiskScore        float64   `json:"risk_score"`
	RiskFactors      []string  `json:"risk_factors"`
	HighRiskAreas    []string  `json:"high_risk_areas"`
	MitigationStatus string    `json:"mitigation_status"`
	Recommendations []string  `json:"recommendations"`
	NextAssessment  time.Time `json:"next_assessment"`
}

// Financial Intelligence structures

// FinancialMetric represents a financial security metric
type FinancialMetric struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "cost", "savings", "roi", "budget", "risk_value"`
	Type            string                 `json:"type"` // "absolute", "percentage", "ratio", "trend"`
	Unit            string                 `json:"unit"`
	Formula         string                 `json:"formula"`
	DataSource      FinancialDataSource      `json:"data_source"`
	Current         FinancialValue          `json:"current"`
	Previous        FinancialValue          `json:"previous"`
	Change          FinancialChange         `json:"change"`
	Target          FinancialTarget          `json:"target"`
	Benchmark       FinancialBenchmark       `json:"benchmark"`
	Trends          []FinancialTrend        `json:"trends"`
	Forecast        FinancialForecast        `json:"forecast"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"` // "calculating", "ready", "error"`
}

// FinancialValue represents a financial value
type FinancialValue struct {
	Value       float64   `json:"value"`
	Currency    string    `json:"currency"`
	Period      string    `json:"period"`
	Confidence  float64   `json:"confidence"`
	Notes       string    `json:"notes"`
}

// FinancialChange represents a financial change
type FinancialChange struct {
	Amount       float64   `json:"amount"`
	Percentage   float64   `json:"percentage"`
	Direction    string    `json:"direction"` // "increase", "decrease", "stable"`
	Period       string    `json:"period"`
	Significance string    `json:"significance"` // "minor", "moderate", "major", "critical"`
}

// FinancialTarget represents a financial target
type FinancialTarget struct {
	Value       float64   `json:"value"`
	Currency    string    `json:"currency"`
	Period      string    `json:"period"`
	Deadline    time.Time `json:"deadline"`
	Owner       string    `json:"owner"`
	Status      string    `json:"status"` // "on_track", "at_risk", "missed", "exceeded"`
	Achievement float64   `json:"achievement"`
}

// FinancialBenchmark represents a financial benchmark
type FinancialBenchmark struct {
	Source      string  `json:"source"`
	Industry    string  `json:"industry"`
	Average     float64 `json:"average"`
	Median      float64 `json:"median"`
	TopQuartile float64 `json:"top_quartile"`
	BottomQuartile float64 `json:"bottom_quartile"`
	Period      string  `json:"period"`
}

// FinancialTrend represents a financial trend
type FinancialTrend struct {
	Period      string      `json:"period"`
	Value       float64     `json:"value"`
	Change      float64     `json:"change"`
	ChangeRate  float64     `json:"change_rate"`
	Direction   string      `json:"direction"`
	Significance string      `json:"significance"`
}

// FinancialForecast represents a financial forecast
type FinancialForecast struct {
	Period      string      `json:"period"`
	Values      []float64   `json:"values"`
	Confidence  []float64   `json:"confidence"`
	Method       string      `json:"method"`
	Accuracy    float64     `json:"accuracy"`
	GeneratedAt time.Time    `json:"generated_at"`
}

// FinancialDataSource represents a financial data source
type FinancialDataSource struct {
	Type       string                 `json:"type"` // "incident_cost", "security_spending", "vendor_cost", "risk_value"
	Source     string                 `json:"source"`
	Endpoint   string                 `json:"endpoint"`
	Query      string                 `json:"query"`
	Parameters map[string]interface{} `json:"parameters"`
	Refresh    RefreshConfig          `json:"refresh"`
	Transform  TransformConfig        `json:"transform"`
}

// ROIAnalysis represents return on investment analysis
type ROIAnalysis struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Period          TimeRange              `json:"period"`
	Investment      FinancialValue          `json:"investment"`
	Returns         FinancialValue          `json:"returns"`
	ROI             float64                `json:"roi"`
	ROIPeriod      string                 `json:"roi_period"`
	PaybackPeriod   time.Duration          `json:"payback_period"`
	NetPresentValue  float64                `json:"net_present_value"`
	InternalRate    float64                `json:"internal_rate"`
	Benefits        []ROIBenefit           `json:"benefits"`
	Costs           []ROICost             `json:"costs"`
	Assumptions     []string               `json:"assumptions"`
	Confidence      float64                `json:"confidence"`
	GeneratedAt     time.Time              `json:"generated_at"`
	NextReview      time.Time              `json:"next_review"`
}

// ROIBenefit represents a benefit in ROI analysis
type ROIBenefit struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Category        string         `json:"category"` // "cost_savings", "revenue_protection", "risk_reduction", "efficiency_gain"`
	Amount          float64        `json:"amount"`
	Currency        string         `json:"currency"`
	Period          string         `json:"period"`
	Quantification   string         `json:"quantification"`
	Confidence      float64        `json:"confidence"`
	Description     string         `json:"description"`
}

// ROICost represents a cost in ROI analysis
type ROICost struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Category        string         `json:"category"` // "capital", "operational", "maintenance", "training"`
	Amount          float64        `json:"amount"`
	Currency        string         `json:"currency"`
	Period          string         `json:"period"`
	Amortization   string         `json:"amortization"`
	Description     string         `json:"description"`
}

// BudgetPlan represents a budget planning analysis
type BudgetPlan struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Period          TimeRange              `json:"period"`
	TotalBudget     FinancialValue          `json:"total_budget"`
	Allocations     []BudgetAllocation      `json:"allocations"`
	Forecast        BudgetForecast          `json:"forecast"`
	Recommendations []BudgetRecommendation  `json:"recommendations"`
	Constraints     []BudgetConstraint      `json:"constraints"`
	Scenarios       []BudgetScenario        `json:"scenarios"`
	ApprovalStatus  string                 `json:"approval_status"` // "draft", "submitted", "approved", "rejected"
	ApprovedBy      string                 `json:"approved_by"`
	ApprovedAt      time.Time              `json:"approved_at"`
	LastUpdated     time.Time              `json:"last_updated"`
	CreatedBy       string                 `json:"created_by"`
	CreatedAt       time.Time              `json:"created_at"`
}

// BudgetAllocation represents a budget allocation
type BudgetAllocation struct {
	Category        string         `json:"category"`
	Subcategory     string         `json:"subcategory"`
	AllocatedAmount FinancialValue `json:"allocated_amount"`
	SpentAmount    FinancialValue `json:"spent_amount"`
	RemainingAmount FinancialValue `json:"remaining_amount"`
	Percentage      float64        `json:"percentage"`
	Justification   string         `json:"justification"`
	Owner           string         `json:"owner"`
	ApprovalRequired bool           `json:"approval_required"`
}

// BudgetForecast represents a budget forecast
type BudgetForecast struct {
	Period          string              `json:"period"`
	TotalForecast   FinancialValue      `json:"total_forecast"`
	CategoryForecast []CategoryForecast `json:"category_forecast"`
	Confidence      float64             `json:"confidence"`
	Method          string              `json:"method"`
	Assumptions     []string            `json:"assumptions"`
	LastUpdated     time.Time           `json:"last_updated"`
}

// CategoryForecast represents a category forecast
type CategoryForecast struct {
	Category        string         `json:"category"`
	ForecastAmount  FinancialValue `json:"forecast_amount"`
	Confidence      float64        `json:"confidence"`
	Trend           string         `json:"trend"`
	Drivers         []string       `json:"drivers"`
}

// BudgetRecommendation represents a budget recommendation
type BudgetRecommendation struct {
	Type            string         `json:"type"` // "increase", "decrease", "reallocate", "optimize"`
	Category        string         `json:"category"`
	CurrentAmount   FinancialValue `json:"current_amount"`
	RecommendedAmount FinancialValue `json:"recommended_amount"`
	Reasoning       string         `json:"reasoning"`
	Impact          string         `json:"impact"`
	Priority        int            `json:"priority"`
	EstimatedSavings FinancialValue `json:"estimated_savings"`
	Timeline        string         `json:"timeline"`
}

// BudgetConstraint represents a budget constraint
type BudgetConstraint struct {
	Type        string  `json:"type"` // "maximum", "minimum", "ratio", "percentage"`
	Category    string  `json:"category"`
	Value       float64 `json:"value"`
	Description string  `json:"description"`
	Source      string  `json:"source"`
}

// BudgetScenario represents a budget scenario
type BudgetScenario struct {
	Name            string              `json:"name"`
	Description     string              `json:"description"`
	Assumptions     []string            `json:"assumptions"`
	TotalBudget     FinancialValue      `json:"total_budget"`
	Allocations     []BudgetAllocation  `json:"allocations"`
	Forecast        BudgetForecast      `json:"forecast"`
	ROI             float64             `json:"roi"`
	RiskLevel       string              `json:"risk_level"`
	Probability     float64             `json:"probability"`
}

// VendorPerformance represents vendor performance metrics
type VendorPerformance struct {
	ID              string                 `json:"id"`
	VendorID        string                 `json:"vendor_id"`
	VendorName      string                 `json:"vendor_name"`
	Category        string                 `json:"category"` // "security", "compliance", "infrastructure", "consulting"`
	Period          TimeRange              `json:"period"`
	Metrics         []VendorMetric         `json:"metrics"`
	Performance     VendorPerformanceScore  `json:"performance"`
	CostEffectiveness VendorCostEffectiveness `json:"cost_effectiveness"`
	Quality         VendorQualityScore     `json:"quality"`
	Reliability     VendorReliabilityScore `json:"reliability"`
	Satisfaction    VendorSatisfactionScore `json:"satisfaction"`
	Comparison      []VendorComparison     `json:"comparison"`
	Recommendations []VendorRecommendation  `json:"recommendations"`
	RenewalStatus   string                 `json:"renewal_status"` // "renew", "replace", "terminate", "under_review"`
	ContractEnd     time.Time              `json:"contract_end"`
	NextReview      time.Time              `json:"next_review"`
}

// VendorMetric represents a vendor performance metric
type VendorMetric struct {
	Name        string  `json:"name"`
	Value       float64 `json:"value"`
	Unit        string  `json:"unit"`
	Target      float64 `json:"target"`
	Achievement float64 `json:"achievement"`
	Trend       string  `json:"trend"`
}

// VendorPerformanceScore represents vendor performance scoring
type VendorPerformanceScore struct {
	OverallScore   float64 `json:"overall_score"`
	CategoryScores map[string]float64 `json:"category_scores"`
	Weights       map[string]float64 `json:"weights"`
	LastCalculated time.Time       `json:"last_calculated"`
}

// VendorCostEffectiveness represents vendor cost effectiveness
type VendorCostEffectiveness struct {
	CostPerUnit    float64 `json:"cost_per_unit"`
	ValuePerDollar  float64 `json:"value_per_dollar"`
	ROI            float64 `json:"roi"`
	PaybackPeriod  time.Duration `json:"payback_period"`
	TCO            float64 `json:"tco"`
}

// VendorQualityScore represents vendor quality scoring
type VendorQualityScore struct {
	OverallQuality  float64 `json:"overall_quality"`
	Dimensions     map[string]float64 `json:"dimensions"`
	Criteria       []QualityCriteria    `json:"criteria"`
	LastAssessed   time.Time          `json:"last_assessed"`
}

// QualityCriteria represents quality assessment criteria
type QualityCriteria struct {
	Name        string  `json:"name"`
	Weight      float64 `json:"weight"`
	Score       float64 `json:"score"`
	Description string  `json:"description"`
}

// VendorReliabilityScore represents vendor reliability scoring
type VendorReliabilityScore struct {
	ReliabilityScore float64 `json:"reliability_score"`
	Uptime          float64 `json:"uptime"`
	ResponseTime    time.Duration `json:"response_time"`
	ResolutionTime  time.Duration `json:"resolution_time"`
	IncidentCount   int       `json:"incident_count"`
	SLACompliance  float64   `json:"sla_compliance"`
}

// VendorSatisfactionScore represents vendor satisfaction scoring
type VendorSatisfactionScore struct {
	SatisfactionScore float64   `json:"satisfaction_score"`
	SurveyResults    []SurveyResult `json:"survey_results"`
	Feedback         []Feedback     `json:"feedback"`
	LastSurvey       time.Time      `json:"last_survey"`
	ResponseRate     float64        `json:"response_rate"`
}

// SurveyResult represents a survey result
type SurveyResult struct {
	SurveyID      string  `json:"survey_id"`
	Question       string  `json:"question"`
	Response       float64 `json:"response"`
	Weight        float64 `json:"weight"`
	ResponseDate   time.Time `json:"response_date"`
}

// Feedback represents customer feedback
type Feedback struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"` // "complaint", "praise", "suggestion", "issue"`
	Content     string    `json:"content"`
	Rating      int       `json:"rating"`
	Source      string    `json:"source"`
	Date        time.Time `json:"date"`
	Status      string    `json:"status"` // "new", "investigating", "resolved", "closed"`
	Response    string    `json:"response"`
}

// VendorComparison represents vendor comparison data
type VendorComparison struct {
	MetricName     string                 `json:"metric_name"`
	CurrentVendor  VendorMetricValue      `json:"current_vendor"`
	Alternatives   []VendorMetricValue   `json:"alternatives"`
	Benchmark      VendorMetricValue      `json:"benchmark"`
	Recommendation string                 `json:"recommendation"`
}

// VendorMetricValue represents a vendor metric value
type VendorMetricValue struct {
	VendorName string  `json:"vendor_name"`
	Value      float64 `json:"value"`
	Unit       string  `json:"unit"`
	Rank       int     `json:"rank"`
}

// VendorRecommendation represents a vendor recommendation
type VendorRecommendation struct {
	Type            string                 `json:"type"` // "renew", "replace", "negotiate", "add_service"`
	VendorName      string                 `json:"vendor_name"`
	Reasoning       string                 `json:"reasoning"`
	ExpectedSavings FinancialValue        `json:"expected_savings"`
	ImplementationTime time.Duration          `json:"implementation_time"`
	RiskLevel       string                 `json:"risk_level"`
	Priority        int                    `json:"priority"`
}

// Mobile Security structures

// MobileSecurityMetric represents a mobile security metric
type MobileSecurityMetric struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Category        string                 `json:"category"` // "device_security", "app_security", "network_security", "data_protection"
	Type            string                 `json:"type"` // "count", "percentage", "score", "trend"`
	Unit            string                 `json:"unit"`
	CurrentValue    MobileMetricValue      `json:"current_value"`
	PreviousValue   MobileMetricValue      `json:"previous_value"`
	Change          MobileMetricChange      `json:"change"`
	Target          MobileMetricTarget      `json:"target"`
	Trends          []MobileTrend          `json:"trends"`
	Alerts          []MobileAlert          `json:"alerts"`
	LastUpdated     time.Time              `json:"last_updated"`
	Status          string                 `json:"status"` // "calculating", "ready", "error"`
}

// MobileMetricValue represents a mobile metric value
type MobileMetricValue struct {
	Value       float64   `json:"value"`
	Count       int64     `json:"count"`
	Percentage  float64   `json:"percentage"`
	Score       float64   `json:"score"`
	RiskLevel   string    `json:"risk_level"`
	Notes       string    `json:"notes"`
}

// MobileMetricChange represents a mobile metric change
type MobileMetricChange struct {
	Amount       float64   `json:"amount"`
	Percentage   float64   `json:"percentage"`
	Direction    string    `json:"direction"` // "increase", "decrease", "stable"`
	Period       string    `json:"period"`
	Significance string    `json:"significance"`
}

// MobileMetricTarget represents a mobile metric target
type MobileMetricTarget struct {
	Value       float64   `json:"value"`
	Unit        string    `json:"unit"`
	Period      string    `json:"period"`
	Deadline    time.Time `json:"deadline"`
	Status      string    `json:"status"` // "on_track", "at_risk", "missed", "exceeded"`
	Achievement float64   `json:"achievement"`
}

// MobileTrend represents a mobile security trend
type MobileTrend struct {
	Period      string      `json:"period"`
	Value       float64     `json:"value"`
	Change      float64     `json:"change"`
	ChangeRate  float64     `json:"change_rate"`
	Direction   string      `json:"direction"`
	Significance string      `json:"significance"`
}

// MobileAlert represents a mobile security alert
type MobileAlert struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // "jailbreak", "malware", "data_leak", "policy_violation"
	Severity        string                 `json:"severity"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	DeviceID        string                 `json:"device_id"`
	UserID          string                 `json:"user_id"`
	AppID           string                 `json:"app_id"`
	TriggeredAt     time.Time              `json:"triggered_at"`
	LastSeen        time.Time              `json:"last_seen"`
	Status          string                 `json:"status"` // "active", "investigating", "resolved", "false_positive"`
	Actions         []MobileAlertAction    `json:"actions"`
	Recommendations []string               `json:"recommendations"`
	Evidence        []MobileEvidence       `json:"evidence"`
	AssignedTo      string                 `json:"assigned_to"`
	ResolvedAt      time.Time              `json:"resolved_at"`
	ResolvedBy      string                 `json:"resolved_by"`
	Resolution      string                 `json:"resolution"`
	Tags            []string               `json:"tags"`
}

// MobileAlertAction represents a mobile alert action
type MobileAlertAction struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "quarantine", "wipe", "block", "notify"
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
	Automated   bool                   `json:"automated"`
	ExecutedAt  time.Time              `json:"executed_at"`
	ExecutedBy  string                 `json:"executed_by"`
	Status      string                 `json:"status"` // "pending", "running", "completed", "failed"`
	Result      string                 `json:"result"`
}

// MobileEvidence represents mobile security evidence
type MobileEvidence struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"` // "screenshot", "log", "network_capture", "app_data"
	Description string                 `json:"description"`
	Source      string                 `json:"source"`
	CollectedAt time.Time              `json:"collected_at"`
	Data        map[string]interface{} `json:"data"`
	Hash        string                 `json:"hash"`
	Size        int64                  `json:"size"`
	Format      string                 `json:"format"`
}

// BYODAnalytics represents bring your own device analytics
type BYODAnalytics struct {
	ID              string                 `json:"id"`
	Period          TimeRange              `json:"period"`
	DeviceMetrics   []BYODDeviceMetric     `json:"device_metrics"`
	AppMetrics      []BYODAppMetric        `json:"app_metrics"`
	NetworkMetrics  []BYODNetworkMetric    `json:"network_metrics"`
	Compliance     []BYODComplianceMetric `json:"compliance_metrics"`
	RiskAssessment BYODRiskAssessment     `json:"risk_assessment"`
	Recommendations []BYODRecommendation    `json:"recommendations"`
	GeneratedAt     time.Time              `json:"generated_at"`
	NextUpdate      time.Time              `json:"next_update"`
}

// BYODDeviceMetric represents BYOD device metrics
type BYODDeviceMetric struct {
	DeviceType      string  `json:"device_type"` // "ios", "android", "windows", "macos"`
	TotalDevices    int64   `json:"total_devices"`
	CompliantDevices int64   `json:"compliant_devices"`
	JailbrokenDevices int64   `json:"jailbroken_devices"`
	RootedDevices   int64   `json:"rooted_devices"`
	EncryptedDevices int64   `json:"encrypted_devices"`
	OutdatedDevices  int64   `json:"outdated_devices"`
	HighRiskDevices int64   `json:"high_risk_devices"`
	ComplianceRate float64 `json:"compliance_rate"`
	SecurityScore   float64 `json:"security_score"`
}

// BYODAppMetric represents BYOD app metrics
type BYODAppMetric struct {
	AppCategory     string  `json:"app_category"` // "productivity", "social", "gaming", "security", "communication"`
	TotalApps       int64   `json:"total_apps"`
	ApprovedApps    int64   `json:"approved_apps"`
	BlockedApps     int64   `json:"blocked_apps"`
	HighRiskApps    int64   `json:"high_risk_apps"`
	OutdatedApps    int64   `json:"outdated_apps"`
	ComplianceRate float64 `json:"compliance_rate"`
	SecurityScore   float64 `json:"security_score"`
}

// BYODNetworkMetric represents BYOD network metrics
type BYODNetworkMetric struct {
	NetworkType     string  `json:"network_type"` // "corporate_wifi", "public_wifi", "cellular", "vpn"`
	TotalConnections int64   `json:"total_connections"`
	SecureConnections int64   `json:"secure_connections"`
	HighRiskConnections int64 `json:"high_risk_connections"`
	DataUsage       int64   `json:"data_usage"`
	ThreatConnections int64   `json:"threat_connections"`
	ComplianceRate float64 `json:"compliance_rate"`
	SecurityScore   float64 `json:"security_score"`
}

// BYODComplianceMetric represents BYOD compliance metrics
type BYODComplianceMetric struct {
	ComplianceFramework string  `json:"compliance_framework"` // "gdpr", "hipaa", "sox", "pci_dss"`
	ComplianceScore   float64 `json:"compliance_score"`
	TotalControls     int     `json:"total_controls"`
	CompliantControls int     `json:"compliant_controls"`
	NonCompliantControls int  `json:"non_compliant_controls"`
	HighRiskControls int     `json:"high_risk_controls"`
	LastAssessment   time.Time `json:"last_assessment"`
	NextAssessment   time.Time `json:"next_assessment"`
}

// BYODRiskAssessment represents BYOD risk assessment
type BYODRiskAssessment struct {
	OverallRisk      string  `json:"overall_risk"` // "low", "medium", "high", "critical"`
	RiskScore        float64 `json:"risk_score"`
	RiskFactors      []string `json:"risk_factors"`
	HighRiskDevices  int64    `json:"high_risk_devices"`
	Vulnerabilities   []string `json:"vulnerabilities"`
	Threats          []string `json:"threats"`
	Recommendations []string `json:"recommendations"`
	MitigationStatus string  `json:"mitigation_status"`
}

// BYODRecommendation represents a BYOD recommendation
type BYODRecommendation struct {
	Type            string                 `json:"type"` // "policy_update", "device_configuration", "app_management", "user_training"`
	Category        string                 `json:"category"`
	Description     string                 `json:"description"`
	Priority        int                    `json:"priority"`
	Impact          string                 `json:"impact"`
	EstimatedEffort string                 `json:"estimated_effort"`
	Actions         []BYODAction           `json:"actions"`
	TargetDevices   []string               `json:"target_devices"`
	TargetUsers     []string               `json:"target_users"`
	Timeline        string                 `json:"timeline"`
	ExpectedBenefit string                 `json:"expected_benefit"`
}

// BYODAction represents a BYOD action
type BYODAction struct {
	Type        string                 `json:"type"` // "enforce_policy", "update_configuration", "block_app", "notify_user"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
	Automated   bool                   `json:"automated"`
	Required    bool                   `json:"required"`
}

// RemoteWorkforceSecurity represents remote workforce security analytics
type RemoteWorkforceSecurity struct {
	ID              string                         `json:"id"`
	Period          TimeRange                      `json:"period"`
	ConnectionMetrics []RemoteConnectionMetric        `json:"connection_metrics"`
	DeviceMetrics   []RemoteDeviceMetric           `json:"device_metrics"`
	SecurityMetrics []RemoteSecurityMetric          `json:"security_metrics"`
	Compliance     []RemoteComplianceMetric       `json:"compliance"`
	ThreatAnalysis  []RemoteThreatAnalysis         `json:"threat_analysis"`
	RiskAssessment RemoteWorkforceRiskAssessment `json:"risk_assessment"`
	Recommendations []RemoteWorkforceRecommendation `json:"recommendations"`
	GeneratedAt     time.Time                      `json:"generated_at"`
	NextUpdate      time.Time                      `json:"next_update"`
}

// RemoteConnectionMetric represents remote connection metrics
type RemoteConnectionMetric struct {
	ConnectionType   string  `json:"connection_type"` // "vpn", "direct", "rdp", "citrix"`
	TotalConnections int64   `json:"total_connections"`
	SecureConnections int64   `json:"secure_connections"`
	AverageDuration  time.Duration `json:"average_duration"`
	DataUsage       int64   `json:"data_usage"`
	FailedConnections int64   `json:"failed_connections"`
	HighRiskConnections int64 `json:"high_risk_connections"`
	ComplianceRate float64 `json:"compliance_rate"`
	SecurityScore   float64 `json:"security_score"`
}

// RemoteDeviceMetric represents remote device metrics
type RemoteDeviceMetric struct {
	DeviceType      string  `json:"device_type"` // "corporate", "personal", "shared"`
	TotalDevices    int64   `json:"total_devices"`
	CompliantDevices int64   `json:"compliant_devices"`
	PatchLevel      string  `json:"patch_level"` // "current", "outdated", "vulnerable"`
	SecurityLevel   string  `json:"security_level"` // "high", "medium", "low"
	HighRiskDevices int64   `json:"high_risk_devices"`
	IsolatedDevices int64   `json:"isolated_devices"`
	ComplianceRate float64 `json:"compliance_rate"`
	SecurityScore   float64 `json:"security_score"`
}

// RemoteSecurityMetric represents remote security metrics
type RemoteSecurityMetric struct {
	SecurityControl  string  `json:"security_control"` // "mfa", "encryption", "access_control", "monitoring"`
	ComplianceRate  float64 `json:"compliance_rate"`
	EnabledDevices  int64   `json:"enabled_devices"`
	Violations      int64   `json:"violations"`
	HighRiskUsers   int64   `json:"high_risk_users"`
	LastAssessment time.Time `json:"last_assessment"`
	SecurityScore   float64 `json:"security_score"`
}

// RemoteComplianceMetric represents remote compliance metrics
type RemoteComplianceMetric struct {
	ComplianceFramework string  `json:"compliance_framework"`
	ComplianceScore   float64 `json:"compliance_score"`
	TotalControls     int     `json:"total_controls"`
	CompliantControls int     `json:"compliant_controls"`
	NonCompliantControls int  `json:"non_compliant_controls"`
	HighRiskControls int     `json:"high_risk_controls"`
	LastAssessment   time.Time `json:"last_assessment"`
	NextAssessment   time.Time `json:"next_assessment"`
}

// RemoteThreatAnalysis represents remote threat analysis
type RemoteThreatAnalysis struct {
	ThreatType      string    `json:"threat_type"` // "phishing", "malware", "data_exfiltration", "account_compromise"`
	ThreatLevel     string    `json:"threat_level"` // "low", "medium", "high", "critical"`
	IncidentCount    int64     `json:"incident_count"`
	AffectedUsers    int64     `json:"affected_users"`
	DataLossAmount   int64     `json:"data_loss_amount"`
	BlockingEffectiveness float64 `json:"blocking_effectiveness"`
	DetectionRate    float64   `json:"detection_rate"`
	PreventionRate  float64   `json:"prevention_rate"`
	Recommendations []string  `json:"recommendations"`
}

// RemoteWorkforceRiskAssessment represents remote workforce risk assessment
type RemoteWorkforceRiskAssessment struct {
	OverallRisk      string  `json:"overall_risk"`
	RiskScore        float64 `json:"risk_score"`
	RiskFactors      []string `json:"risk_factors"`
	HighRiskUsers    int64    `json:"high_risk_users"`
	Vulnerabilities   []string `json:"vulnerabilities"`
	Threats          []string `json:"threats"`
	Recommendations []string `json:"recommendations"`
	MitigationStatus string  `json:"mitigation_status"`
}

// RemoteWorkforceRecommendation represents a remote workforce recommendation
type RemoteWorkforceRecommendation struct {
	Type            string                 `json:"type"` // "policy_update", "technology_upgrade", "user_training", "process_improvement"`
	Category        string                 `json:"category"`
	Description     string                 `json:"description"`
	Priority        int                    `json:"priority"`
	Impact          string                 `json:"impact"`
	EstimatedEffort string                 `json:"estimated_effort"`
	Actions         []RemoteWorkforceAction `json:"actions"`
	TargetUsers     []string               `json:"target_users"`
	TargetDevices   []string               `json:"target_devices"`
	Timeline        string                 `json:"timeline"`
	ExpectedBenefit string                 `json:"expected_benefit"`
}

// RemoteWorkforceAction represents a remote workforce action
type RemoteWorkforceAction struct {
	Type        string                 `json:"type"` // "enforce_policy", "upgrade_software", "provide_training", "isolate_device"
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
	Automated   bool                   `json:"automated"`
	Required    bool                   `json:"required"`
}

// Business Intelligence structures

// ERPIntegration represents ERP system integration
type ERPIntegration struct {
	ID              string                 `json:"id"`
	ERPSystem       string                 `json:"erp_system"` // "sap", "oracle", "microsoft_dynamics", "netsuite"
	Connection      ERPConnection          `json:"connection"`
	Modules         []ERPModule            `json:"modules"`
	SecurityMetrics []ERPSecurityMetric    `json:"security_metrics"`
	Compliance     []ERPComplianceMetric  `json:"compliance"`
	Integration     []ERPIntegrationData   `json:"integration"`
	LastSync        time.Time              `json:"last_sync"`
	Status          string                 `json:"status"` // "connected", "disconnected", "error", "syncing"`
}

// ERPConnection represents ERP connection configuration
type ERPConnection struct {
	Type        string                 `json:"type"` // "api", "database", "file", "web_service"`
	Endpoint   string                 `json:"endpoint"`
	AuthType   string                 `json:"auth_type"` // "oauth2", "api_key", "certificate", "basic"
	Credentials map[string]string      `json:"credentials"`
	Parameters  map[string]interface{} `json:"parameters"`
	Secure     bool                   `json:"secure"`
	Timeout    time.Duration          `json:"timeout"`
}

// ERPModule represents an ERP module
type ERPModule struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Enabled     bool                   `json:"enabled"`
	LastSync    time.Time              `json:"last_sync"`
	DataVolume  int64                  `json:"data_volume"`
	Security    ERPModuleSecurity      `json:"security"`
}

// ERPSecurityMetric represents ERP security metrics
type ERPSecurityMetric struct {
	ModuleName       string  `json:"module_name"`
	SecurityControl string  `json:"security_control"` // "access_control", "data_encryption", "audit_logging", "segregation_of_duties"`
	ComplianceRate  float64 `json:"compliance_rate"`
	Violations      int64   `json:"violations"`
	HighRiskAccess  int64   `json:"high_risk_access"`
	LastAssessment  time.Time `json:"last_assessment"`
	SecurityScore   float64 `json:"security_score"`
}

// ERPComplianceMetric represents ERP compliance metrics
type ERPComplianceMetric struct {
	ComplianceFramework string  `json:"compliance_framework"`
	ComplianceScore   float64 `json:"compliance_score"`
	TotalControls     int     `json:"total_controls"`
	CompliantControls int     `json:"compliant_controls"`
	NonCompliantControls int  `json:"non_compliant_controls"`
	HighRiskControls int     `json:"high_risk_controls"`
	LastAssessment   time.Time `json:"last_assessment"`
	NextAssessment   time.Time `json:"next_assessment"`
}

// ERPModuleSecurity represents ERP module security
type ERPModuleSecurity struct {
	AccessControl   bool     `json:"access_control"`
	DataEncryption  bool     `json:"data_encryption"`
	AuditLogging   bool     `json:"audit_logging"`
	Authentication bool     `json:"authentication"`
	Authorization  bool     `json:"authorization"`
	SecurityScore  float64  `json:"security_score"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

// ERPIntegrationData represents ERP integration data
type ERPIntegrationData struct {
	DataType        string    `json:"data_type"` // "user", "transaction", "inventory", "financial"
	SourceTable     string    `json:"source_table"`
	TargetTable     string    `json:"target_table"`
	RecordsSynced   int64     `json:"records_synced"`
	LastSync        time.Time `json:"last_sync"`
	SyncStatus      string    `json:"sync_status"` // "success", "error", "partial"
	ErrorCount      int       `json:"error_count"`
	DataQuality     float64   `json:"data_quality"`
}

// ITSMDashboard represents ITSM integration dashboard
type ITSMDashboard struct {
	ID              string                 `json:"id"`
	ITSMSystem      string                 `json:"itsm_system"` // "servicenow", "jira_service_management", "freshservice", "zendesk"
	Connection      ITSMConnection          `json:"connection"`
	Metrics         []ITSMMetric           `json:"metrics"`
	SecurityIncidents []ITSMIncident         `json:"security_incidents"`
	Integration     []ITSMIntegrationData   `json:"integration"`
	Performance     ITSMPerformance         `json:"performance"`
	LastSync        time.Time              `json:"last_sync"`
	Status          string                 `json:"status"`
}

// ITSMConnection represents ITSM connection configuration
type ITSMConnection struct {
	Type        string                 `json:"type"` // "api", "webhook", "email", "database"`
	Endpoint   string                 `json:"endpoint"`
	AuthType   string                 `json:"auth_type"`
	Credentials map[string]string      `json:"credentials"`
	Parameters  map[string]interface{} `json:"parameters"`
	Secure     bool                   `json:"secure"`
	Timeout    time.Duration          `json:"timeout"`
}

// ITSMMetric represents ITSM metrics
type ITSMMetric struct {
	Category        string  `json:"category"` // "incident", "request", "change", "problem"`
	MetricName     string  `json:"metric_name"`
	CurrentValue   float64 `json:"current_value"`
	TargetValue    float64 `json:"target_value"`
	Unit           string  `json:"unit"`
	Trend          string  `json:"trend"`
	Performance    float64 `json:"performance"`
	LastUpdated    time.Time `json:"last_updated"`
}

// ITSMIncident represents ITSM security incidents
type ITSMIncident struct {
	IncidentID      string                 `json:"incident_id"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	SecurityCategory string                 `json:"security_category"` // "malware", "phishing", "data_breach", "unauthorized_access"`
	Severity        string                 `json:"severity"`
	Priority        string                 `json:"priority"`
	Status          string                 `json:"status"` // "new", "in_progress", "resolved", "closed"`
	AssignedTo       string                 `json:"assigned_to"`
	CreatedAt       time.Time              `json:"created_at"`
	ResolvedAt      time.Time              `json:"resolved_at"`
	ResolutionTime  time.Duration          `json:"resolution_time"`
	Impact          string                 `json:"impact"`
	Urgency         string                 `json:"urgency"`
	SecurityContext map[string]interface{} `json:"security_context"`
}

// ITSMIntegrationData represents ITSM integration data
type ITSMIntegrationData struct {
	DataType        string    `json:"data_type"` // "incident", "request", "change", "user", "asset"`
	SourceSystem    string    `json:"source_system"`
	TargetSystem    string    `json:"target_system"`
	RecordsSynced   int64     `json:"records_synced"`
	LastSync        time.Time `json:"last_sync"`
	SyncStatus      string    `json:"sync_status"`
	QualityScore    float64   `json:"quality_score"`
}

// ITSMPerformance represents ITSM performance metrics
type ITSMPerformance struct {
	OverallScore        float64 `json:"overall_score"`
	ResponseTime       time.Duration `json:"response_time"`
	ResolutionTime     time.Duration `json:"resolution_time"`
	FirstCallResolution float64 `json:"first_call_resolution"`
	CustomerSatisfaction float64 `json:"customer_satisfaction"`
	SLACompliance     float64 `json:"sla_compliance"`
	AgentUtilization   float64 `json:"agent_utilization"`
	LastCalculated     time.Time `json:"last_calculated"`
}

// CRMIntegration represents CRM integration
type CRMIntegration struct {
	ID              string                 `json:"id"`
	CRMSystem       string                 `json:"crm_system"` // "salesforce", "microsoft_dynamics_365", "hubspot", "zendesk_sell"
	Connection      CRMConnection          `json:"connection"`
	SecurityMetrics []CRMSecurityMetric    `json:"security_metrics"`
	Compliance     []CRMComplianceMetric  `json:"compliance"`
	Integration     []CRMIntegrationData   `json:"integration"`
	LastSync        time.Time              `json:"last_sync"`
	Status          string                 `json:"status"`
}

// CRMConnection represents CRM connection configuration
type CRMConnection struct {
	Type        string                 `json:"type"` // "api", "oauth2", "webhook", "database"`
	Endpoint   string                 `json:"endpoint"`
	AuthType   string                 `json:"auth_type"`
	Credentials map[string]string      `json:"credentials"`
	Parameters  map[string]interface{} `json:"parameters"`
	Secure     bool                   `json:"secure"`
	Timeout    time.Duration          `json:"timeout"`
}

// CRMSecurityMetric represents CRM security metrics
type CRMSecurityMetric struct {
	Module          string  `json:"module"` // "sales", "marketing", "service", "analytics"
	SecurityControl string  `json:"security_control"` // "access_control", "data_encryption", "audit_logging", "privacy"
	ComplianceRate  float64 `json:"compliance_rate"`
	Violations      int64   `json:"violations"`
	HighRiskAccess  int64   `json:"high_risk_access"`
	LastAssessment  time.Time `json:"last_assessment"`
	SecurityScore   float64 `json:"security_score"`
}

// CRMComplianceMetric represents CRM compliance metrics
type CRMComplianceMetric struct {
	ComplianceFramework string  `json:"compliance_framework"` // "gdpr", "ccpa", "lgpd", "pipeda"
	ComplianceScore   float64 `json:"compliance_score"`
	TotalControls     int     `json:"total_controls"`
	CompliantControls int     `json:"compliant_controls"`
	NonCompliantControls int  `json:"non_compliant_controls"`
	HighRiskControls int     `json:"high_risk_controls"`
	LastAssessment   time.Time `json:"last_assessment"`
	NextAssessment   time.Time `json:"next_assessment"`
}

// CRMIntegrationData represents CRM integration data
type CRMIntegrationData struct {
	DataType        string    `json:"data_type"` // "customer", "contact", "opportunity", "case", "lead"`
	SourceSystem    string    `json:"source_system"`
	TargetSystem    string    `json:"target_system"`
	RecordsSynced   int64     `json:"records_synced"`
	LastSync        time.Time `json:"last_sync"`
	SyncStatus      string    `json:"sync_status"`
	QualityScore    float64   `json:"quality_score"`
}

// BusinessImpactAnalysis represents business impact analysis
type BusinessImpactAnalysis struct {
	ID              string                 `json:"id"`
	IncidentID       string                 `json:"incident_id"`
	BusinessUnit     string                 `json:"business_unit"`
	Process          string                 `json:"process"`
	ImpactType       string                 `json:"impact_type"` // "financial", "operational", "reputational", "regulatory"`
	Severity         string                 `json:"severity"`
	FinancialImpact  FinancialImpact        `json:"financial_impact"`
	OperationalImpact OperationalImpact    `json:"operational_impact"`
	ReputationalImpact ReputationalImpact   `json:"reputational_impact"`
	RegulatoryImpact RegulatoryImpact     `json:"regulatory_impact"`
	OverallImpact   BusinessImpactScore     `json:"overall_impact"`
	Timeline        []ImpactTimeline       `json:"timeline"`
	Stakeholders     []Stakeholder          `json:"stakeholders"`
	Recommendations []ImpactRecommendation  `json:"recommendations"`
	AssessedAt      time.Time              `json:"assessed_at"`
	AssessedBy      string                 `json:"assessed_by"`
	NextReview      time.Time              `json:"next_review"`
}

// FinancialImpact represents financial impact
type FinancialImpact struct {
	DirectCosts     FinancialValue `json:"direct_costs"`
	IndirectCosts    FinancialValue `json:"indirect_costs"`
	RevenueLoss      FinancialValue `json:"revenue_loss"`
	RecoveryCosts   FinancialValue `json:"recovery_costs"`
	TotalImpact     FinancialValue `json:"total_impact"`
	Currency        string         `json:"currency"`
	Confidence      float64        `json:"confidence"`
	Assumptions     []string       `json:"assumptions"`
}

// OperationalImpact represents operational impact
type OperationalImpact struct {
	ServiceDisruption bool          `json:"service_disruption"`
	AffectedServices  []string      `json:"affected_services"`
	DisruptionDuration time.Duration `json:"disruption_duration"`
	ProductivityLoss   float64       `json:"productivity_loss"`
	CustomerImpact    string        `json:"customer_impact"`
	SLAImpact        string        `json:"sla_impact"`
	OperationalScore  float64       `json:"operational_score"`
}

// ReputationalImpact represents reputational impact
type ReputationalImpact struct {
	PublicAttention    bool     `json:"public_attention"`
	MediaCoverage     []string `json:"media_coverage"`
	SocialMediaImpact float64   `json:"social_media_impact"`
	CustomerSentiment string    `json:"customer_sentiment"`
	BrandDamage      string    `json:"brand_damage"`
	ReputationScore  float64   `json:"reputation_score"`
	LongTermImpact   string    `json:"long_term_impact"`
}

// RegulatoryImpact represents regulatory impact
type RegulatoryImpact struct {
	ComplianceFrameworks []string `json:"compliance_frameworks"`
	RegulatoryViolations []string `json:"regulatory_violations"`
	PotentialFines    FinancialValue `json:"potential_fines"`
	ReportingRequirements []string `json:"reporting_requirements"`
	RemediationRequirements []string `json:"remediation_requirements"`
	RegulatoryScore   float64 `json:"regulatory_score"`
	LegalReviewRequired bool     `json:"legal_review_required"`
}

// BusinessImpactScore represents overall business impact scoring
type BusinessImpactScore struct {
	OverallScore    float64 `json:"overall_score"`
	FinancialScore  float64 `json:"financial_score"`
	OperationalScore float64 `json:"operational_score"`
	ReputationalScore float64 `json:"reputational_score"`
	RegulatoryScore float64 `json:"regulatory_score"`
	RiskLevel      string  `json:"risk_level"` // "low", "medium", "high", "critical"`
	ImpactDuration time.Duration `json:"impact_duration"`
	RecoveryTime   time.Duration `json:"recovery_time"`
}

// ImpactTimeline represents impact timeline
type ImpactTimeline struct {
	Timestamp   time.Time              `json:"timestamp"`
	EventType   string                 `json:"event_type"` // "detection", "containment", "investigation", "recovery", "resolution"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Actions     []string               `json:"actions"`
	Impact      float64                `json:"impact"`
	Stakeholders []string               `json:"stakeholders"`
}

// Stakeholder represents a stakeholder
type Stakeholder struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"` // "executive", "manager", "technical", "customer", "regulator"`
	Department  string    `json:"department"`
	Contact     ContactInfo `json:"contact"`
	Level       string    `json:"level"` // "primary", "secondary", "tertiary"`
	Notify      bool      `json:"notify"`
}

// ImpactRecommendation represents an impact recommendation
type ImpactRecommendation struct {
	Type            string                 `json:"type"` // "immediate", "short_term", "long_term", "strategic"`
	Category        string                 `json:"category"` // "technical", "process", "communication", "financial"`
	Description     string                 `json:"description"`
	Priority        int                    `json:"priority"`
	Impact          string                 `json:"impact"`
	EstimatedCost   FinancialValue          `json:"estimated_cost"`
	EstimatedTime   time.Duration          `json:"estimated_time"`
	RequiredResources []string               `json:"required_resources"`
	Actions         []ImpactAction          `json:"actions"`
	Stakeholders    []string               `json:"stakeholders"`
	Timeline        string                 `json:"timeline"`
	ExpectedBenefit string                 `json:"expected_benefit"`
}

// ImpactAction represents an impact action
type ImpactAction struct {
	Type        string                 `json:"type"` // "technical", "process", "communication", "financial"
	Description string                 `json:"description"`
	Owner       string                 `json:"owner"`
	Status      string                 `json:"status"` // "planned", "in_progress", "completed", "cancelled"`
	StartDate   time.Time              `json:"start_date"`
	EndDate     time.Time              `json:"end_date"`
	Cost        FinancialValue          `json:"cost"`
	Resources  []string               `json:"resources"`
	Dependencies []string               `json:"dependencies"`
	Results     []ActionResult         `json:"results"`
}

// CreateDefaultDashboardConfig creates default dashboard configuration
func CreateDefaultDashboardConfig() DashboardConfig {
	return DashboardConfig{
		Enabled:               true,
		RealTimeUpdates:       true,
		AutoRefresh:           true,
		RefreshInterval:       5 * time.Minute,
		DataRetentionDays:     90,
		ExportEnabled:         true,
		NotificationChannels:  []string{"email", "slack", "webhook"},
		IntegrationAPIs:      map[string]string{},
		MLRecommendations:    true,
		PredictionEnabled:    true,
		DrillDownEnabled:     true,
		CustomDashboards:     true,
		RoleBasedAccess:      true,
		AuditLogging:         true,
		PerformanceMonitoring: true,
		// Additional Features
		AIInsightsEnabled:     true,
		NaturalLanguageQuery:  true,
		ThreatMapEnabled:     true,
		FinancialMetrics:      true,
		MobileDashboard:      true,
		BusinessIntelligence: true,
		RiskSimulation:      true,
		ExecutiveBriefing:   true,
		ArchiveAnalysis:     true,
		APIDataAccess:       true,
		CustomThemes:         true,
		MultiLanguage:        true,
	}
}
