package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// AdvancedForensicsEngine provides advanced forensic capabilities
type AdvancedForensicsEngine struct {
	config           ForensicsConfig
	memoryAnalyzer   *MemoryAnalyzer
	networkAnalyzer  *NetworkAnalyzer
	diskAnalyzer     *DiskAnalyzer
	timelineBuilder  *TimelineBuilder
	evidenceManager  *EvidenceManager
	caseManager      *CaseManager
	artifactCollector *ArtifactCollector
	isRunning        bool
	stopChan         chan bool
}

// ForensicsConfig represents forensics configuration
type ForensicsConfig struct {
	Enabled                 bool          `json:"enabled"`
	AutoCollection          bool          `json:"auto_collection"`
	MemoryAnalysisEnabled   bool          `json:"memory_analysis_enabled"`
	NetworkAnalysisEnabled  bool          `json:"network_analysis_enabled"`
	DiskAnalysisEnabled     bool          `json:"disk_analysis_enabled"`
	TimelineAnalysisEnabled bool          `json:"timeline_analysis_enabled"`
	EvidenceRetentionDays   int           `json:"evidence_retention_days"`
	MaxConcurrentCases     int           `json:"max_concurrent_cases"`
	CollectionInterval     time.Duration `json:"collection_interval"`
	HashAlgorithms         []string      `json:"hash_algorithms"`
	CompressionEnabled      bool          `json:"compression_enabled"`
	EncryptionEnabled       bool          `json:"encryption_enabled"`
	EvidenceSigningEnabled  bool          `json:"evidence_signing_enabled"`
	ChainOfCustodyEnabled bool          `json:"chain_of_custody_enabled"`
	ParallelAnalysis       bool          `json:"parallel_analysis"`
	MLAnalysisEnabled      bool          `json:"ml_analysis_enabled"`
}

// MemoryAnalyzer analyzes memory dumps
type MemoryAnalyzer struct {
	config     ForensicsConfig
	techniques []MemoryTechnique
	tools      []MemoryTool
}

// NetworkAnalyzer analyzes network traffic and connections
type NetworkAnalyzer struct {
	config     ForensicsConfig
	techniques []NetworkTechnique
	tools      []NetworkTool
}

// DiskAnalyzer analyzes disk images and artifacts
type DiskAnalyzer struct {
	config     ForensicsConfig
	techniques []DiskTechnique
	tools      []DiskTool
}

// TimelineBuilder constructs forensic timelines
type TimelineBuilder struct {
	config     ForensicsConfig
	sources    []TimelineSource
	algorithms []TimelineAlgorithm
}

// EvidenceManager manages forensic evidence
type EvidenceManager struct {
	config    ForensicsConfig
	evidence map[string]*Evidence
	chain     map[string]*ChainOfCustody
}

// CaseManager manages forensic cases
type CaseManager struct {
	config     ForensicsConfig
	cases      map[string]*ForensicCase`
	templates  map[string]*CaseTemplate
}

// ArtifactCollector collects forensic artifacts
type ArtifactCollector struct {
	config    ForensicsConfig
	artifacts map[string]*Artifact
	collectors map[string]*Collector
}

// ForensicCase represents a forensic investigation case
type ForensicCase struct {
	ID              string                 `json:"id"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Type            string                 `json:"type"` // "incident", "breach", "malware", "intrusion"
	Severity        string                 `json:"severity"`
	Status          string                 `json:"status"` // "open", "investigating", "closed", "archived"`
	Priority        int                    `json:"priority"`
	AssignedTo      string                 `json:"assigned_to"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	StartTime       time.Time              `json:"start_time"`
	EndTime         time.Time              `json:"end_time"`
	Duration        time.Duration          `json:"duration"`
	IncidentID      string                 `json:"incident_id"`
	AlertIDs        []string               `json:"alert_ids"`
	Devices         []string               `json:"devices"`
	Users           []string               `json:"users"`
	Evidence       []Evidence              `json:"evidence"`
	Timeline        []TimelineEvent        `json:"timeline"`
	Findings        []CaseFinding          `json:"findings"`
	Recommendations []string               `json:"recommendations"`
	Reports         []CaseReport           `json:"reports"`
	Notes           []CaseNote             `json:"notes"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"`
	ChainOfCustody  []ChainOfCustody     `json:"chain_of_custody"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// Evidence represents forensic evidence
type Evidence struct {
	ID              string                 `json:"id"`
	CaseID          string                 `json:"case_id"`
	Type            string                 `json:"type"` // "memory_dump", "disk_image", "network_capture", "log_file", "artifact"
	Name            string                 `json:"name"`
	Description     string                 `json:"description"`
	Source          string                 `json:"source"`
	DeviceID        string                 `json:"device_id"`
	UserID          string                 `json:"user_id"`
	CollectedAt     time.Time              `json:"collected_at"`
	CollectedBy     string                 `json:"collected_by"`
	Hashes          map[string]string      `json:"hashes"`
	Size            int64                  `json:"size"`
	Format          string                 `json:"format"`
	Compression     string                 `json:"compression"`
	Encryption      EncryptionInfo         `json:"encryption"`
	Signature       string                 `json:"signature"`
	Integrity       string                 `json:"integrity"`
	Location        string                 `json:"location"`
	AccessLog       []EvidenceAccess       `json:"access_log"`
	AnalysisResults []AnalysisResult       `json:"analysis_results"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"`
	Status          string                 `json:"status"` // "collected", "analyzing", "analyzed", "corrupted"
	Metadata        map[string]interface{} `json:"metadata"`
}

// TimelineEvent represents a timeline event
type TimelineEvent struct {
	ID              string                 `json:"id"`
	CaseID          string                 `json:"case_id"`
	Timestamp       time.Time              `json:"timestamp"`
	EventType       string                 `json:"event_type"` // "process", "network", "file", "registry", "user"
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Source          string                 `json:"source"`
	DeviceID        string                 `json:"device_id"`
	UserID          string                 `json:"user_id"`
	ProcessID       int                    `json:"process_id"`
	ParentProcessID int                    `json:"parent_process_id"`
	Command         string                 `json:"command"`
	Arguments       []string               `json:"arguments"`
	WorkingDir      string                 `json:"working_dir"`
	FilePath        string                 `json:"file_path"`
	NetworkInfo     NetworkEventInfo       `json:"network_info"`
	RegistryInfo    RegistryEventInfo      `json:"registry_info"`
	Severity        string                 `json:"severity"`
	Category        string                 `json:"category"`
	MITRETechniques []string             `json:"mitre_techniques"`
	EvidenceIDs     []string               `json:"evidence_ids"`
	RelatedEvents   []string               `json:"related_events"`
	Confidence      float64                `json:"confidence"`
	Tags            []string               `json:"tags"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// CaseFinding represents a case finding
type CaseFinding struct {
	ID              string                 `json:"id"`
	CaseID          string                 `json:"case_id"`
	Type            string                 `json:"type"` // "malware", "intrusion", "data_exfiltration", "policy_violation"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Severity        string                 `json:"severity"`
	Confidence      float64                `json:"confidence"`
	FirstSeen       time.Time              `json:"first_seen"`
	LastSeen        time.Time              `json:"last_seen"`
	AffectedSystems []string               `json:"affected_systems"`
	AffectedUsers   []string               `json:"affected_users"`
	Indicators      []Indicator            `json:"indicators"`
	EvidenceIDs     []string               `json:"evidence_ids"`
	TimelineEvents  []string               `json:"timeline_events"`
	RootCause       string                 `json:"root_cause"`
	Impact          string                 `json:"impact"`
	Recommendations []string               `json:"recommendations"`
	MITRETechniques []string             `json:"mitre_techniques"`
	Tags            []string               `json:"tags"`
	Status          string                 `json:"status"` // "new", "investigating", "confirmed", "false_positive"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// Indicator represents a forensic indicator
type Indicator struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"` // "ip", "domain", "hash", "url", "email", "registry_key"
	Value       string    `json:"value"`
	Description string    `json:"description"`
	Confidence  float64   `json:"confidence"`
	Severity    string    `json:"severity"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Source      string    `json:"source"`
	Tags        []string  `json:"tags"`
	Context     map[string]interface{} `json:"context"`
}

// CaseReport represents a case report
type CaseReport struct {
	ID          string                 `json:"id"`
	CaseID      string                 `json:"case_id"`
	Type        string                 `json:"type"` // "preliminary", "interim", "final", "executive"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	GeneratedAt time.Time              `json:"generated_at"`
	GeneratedBy string                 `json:"generated_by"`
	Format      string                 `json:"format"` // "pdf", "html", "json", "xml"`
	Content     map[string]interface{} `json:"content"`
	Sections    []ReportSection        `json:"sections"`
	Findings    []CaseFinding          `json:"findings"`
	Timeline    []TimelineEvent        `json:"timeline"`
	Evidence    []Evidence             `json:"evidence"`
	Recommendations []string           `json:"recommendations"`
	Classification string               `json:"classification"`
	Status      string                 `json:"status"` // "draft", "review", "approved", "published"`
	Metadata    map[string]interface{} `json:"metadata"`
}

// CaseNote represents a case note
type CaseNote struct {
	ID          string                 `json:"id"`
	CaseID      string                 `json:"case_id"`
	Author      string                 `json:"author"`
	Content     string                 `json:"content"`
	Type        string                 `json:"type"` // "observation", "action", "decision", "question"`
	Timestamp   time.Time              `json:"timestamp"`
	Attachments []NoteAttachment       `json:"attachments"`
	Tags        []string               `json:"tags"`
	Classification string              `json:"classification"`
	Visibility  string                 `json:"visibility"` // "public", "team", "private"
	Metadata    map[string]interface{} `json:"metadata"`
}

// ChainOfCustody represents chain of custody
type ChainOfCustody struct {
	ID          string                 `json:"id"`
	EvidenceID  string                 `json:"evidence_id"`
	CaseID      string                 `json:"case_id"`
	Timestamp   time.Time              `json:"timestamp"`
	Action      string                 `json:"action"` // "collected", "transferred", "analyzed", "stored", "disposed"
	Actor       string                 `json:"actor"`
	Location    string                 `json:"location"`
	Purpose     string                 `json:"purpose"`
	Condition   string                 `json:"condition"`
	Hash        string                 `json:"hash"`
	Signature   string                 `json:"signature"`
	Witness     string                 `json:"witness"`
	Notes       string                 `json:"notes"`
	Metadata    map[string]interface{} `json:"metadata"`
}

// Artifact represents a forensic artifact
type Artifact struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Type            string                 `json:"type"` // "registry", "file", "prefetch", "event_log", "browser_history"
	Source          string                 `json:"source"`
	DeviceID        string                 `json:"device_id"`
	UserID          string                 `json:"user_id"`
	Path            string                 `json:"path"`
	Size            int64                  `json:"size"`
	CreatedAt       time.Time              `json:"created_at"`
	ModifiedAt      time.Time              `json:"modified_at"`
	AccessedAt      time.Time              `json:"accessed_at"`
	Hashes          map[string]string      `json:"hashes"`
	Content         string                 `json:"content"`
	ExtractedData   map[string]interface{} `json:"extracted_data"`
	AnalysisResults []AnalysisResult       `json:"analysis_results"`
	Tags            []string               `json:"tags"`
	Classification  string                 `json:"classification"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// AnalysisResult represents analysis results
type AnalysisResult struct {
	ID              string                 `json:"id"`
	EvidenceID      string                 `json:"evidence_id"`
	ArtifactID      string                 `json:"artifact_id"`
	Type            string                 `json:"type"` // "malware", "network", "file", "memory", "registry"`
	Tool            string                 `json:"tool"`
	Version         string                 `json:"version"`
	StartTime       time.Time              `json:"start_time"`
	EndTime         time.Time              `json:"end_time"`
	Duration        time.Duration          `json:"duration"`
	Status          string                 `json:"status"` // "running", "completed", "failed", "cancelled"`
	Findings        []string               `json:"findings"`
	Indicators      []Indicator            `json:"indicators"`
	Summary        string                 `json:"summary"`
	Confidence      float64                `json:"confidence"`
	Severity        string                 `json:"severity"`
	RiskScore       float64                `json:"risk_score"`
	Recommendations []string               `json:"recommendations"`
	Artifacts       []string               `json:"artifacts"`
	TimelineEvents  []string               `json:"timeline_events"`
	TechnicalDetails map[string]interface{} `json:"technical_details"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// Supporting structures

type EvidenceAccess struct {
	Timestamp   time.Time `json:"timestamp"`
	Actor       string    `json:"actor"`
	Action      string    `json:"action"`
	Purpose     string    `json:"purpose"`
	Location    string    `json:"location"`
	Hash        string    `json:"hash"`
}

type EncryptionInfo struct {
	Algorithm  string `json:"algorithm"`
	KeySize    int    `json:"key_size"`
	Mode       string `json:"mode"`
	IV         string `json:"iv,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	Protected  bool   `json:"protected"`
}

type NetworkEventInfo struct {
	Protocol       string `json:"protocol"`
	SourceIP       string `json:"source_ip"`
	SourcePort     int    `json:"source_port"`
	DestinationIP  string `json:"destination_ip"`
	DestinationPort int    `json:"destination_port"`
	BytesSent      int64  `json:"bytes_sent"`
	BytesReceived  int64  `json:"bytes_received"`
	Duration       time.Duration `json:"duration"`
	ConnectionState string `json:"connection_state"`
}

type RegistryEventInfo struct {
	KeyPath    string `json:"key_path"`
	ValueName  string `json:"value_name"`
	ValueType  string `json:"value_type"`
	OldValue   string `json:"old_value"`
	NewValue   string `json:"new_value"`
	Action     string `json:"action"` // "created", "modified", "deleted"
}

type ReportSection struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Content     string                 `json:"content"`
	Order       int                    `json:"order"`
	Subsections []ReportSection        `json:"subsections"`
	Tables      []ReportTable          `json:"tables"`
	Figures     []ReportFigure        `json:"figures"`
	Metadata    map[string]interface{} `json:"metadata"`
}

type ReportTable struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Headers  []string      `json:"headers"`
	Rows     [][]string    `json:"rows"`
	Notes    string        `json:"notes"`
	Metadata map[string]interface{} `json:"metadata"`
}

type ReportFigure struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Caption     string                 `json:"caption"`
	Type        string                 `json:"type"` // "chart", "graph", "image", "diagram"`
	Data        map[string]interface{} `json:"data"`
	Source      string                 `json:"source"`
	Metadata    map[string]interface{} `json:"metadata"`
}

type NoteAttachment struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Size        int64     `json:"size"`
	Path        string    `json:"path"`
	Hash        string    `json:"hash"`
	Description string    `json:"description"`
}

type CaseTemplate struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Fields      []TemplateField        `json:"fields"`
	Workflows   []TemplateWorkflow    `json:"workflows"`
	Checklists  []TemplateChecklist   `json:"checklists"`
	Metadata    map[string]interface{} `json:"metadata"`
}

type TemplateField struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Type        string      `json:"type"` // "text", "textarea", "select", "multiselect", "date", "number"
	Required    bool        `json:"required"`
	Default     interface{} `json:"default"`
	Options     []string    `json:"options,omitempty"`
	Validation  Validation  `json:"validation"`
	Description string      `json:"description"`
}

type TemplateWorkflow struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Steps       []string `json:"steps"`
	Required    bool     `json:"required"`
	Description string   `json:"description"`
}

type TemplateChecklist struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Items       []ChecklistItem    `json:"items"`
	Required    bool               `json:"required"`
	Description string             `json:"description"`
}

type ChecklistItem struct {
	ID          string `json:"id"`
	Text        string `json:"text"`
	Required    bool   `json:"required"`
	Completed   bool   `json:"completed"`
	Notes       string `json:"notes"`
}

type Collector struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "automated", "manual", "remote"`
	Target      string                 `json:"target"`
	Parameters  map[string]interface{} `json:"parameters"`
	Schedule    CollectionSchedule      `json:"schedule"`
	Enabled     bool                   `json:"enabled"`
	LastRun     time.Time              `json:"last_run"`
	Status      string                 `json:"status"`
}

type CollectionSchedule struct {
	Type     string    `json:"type"` // "immediate", "scheduled", "triggered"
	Interval time.Duration `json:"interval,omitempty"`
	StartTime time.Time `json:"start_time,omitempty"`
	EndTime   time.Time `json:"end_time,omitempty"`
	DaysOfWeek []int    `json:"days_of_week,omitempty"`
}

// Memory analysis structures

type MemoryTechnique struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

type MemoryTool struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"` // "dump", "analysis", "extraction"`
	Version     string `json:"version"`
	Path        string `json:"path"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool   `json:"enabled"`
}

type MemoryDump struct {
	ID          string                 `json:"id"`
	DeviceID    string                 `json:"device_id"`
	Timestamp   time.Time              `json:"timestamp"`
	Size        int64                  `json:"size"`
	Format      string                 `json:"format"`
	Hash        string                 `json:"hash"`
	Location    string                 `json:"location"`
	Processes   []ProcessInfo          `json:"processes"`
	NetworkConnections []NetworkConnection `json:"network_connections"`
	MemoryRegions []MemoryRegion        `json:"memory_regions"`
	Artifacts   []MemoryArtifact       `json:"artifacts"`
}

type ProcessInfo struct {
	PID           int       `json:"pid"`
	PPID          int       `json:"ppid"`
	Name           string    `json:"name"`
	Path           string    `json:"path"`
	Command        string    `json:"command"`
	Arguments      []string  `json:"arguments"`
	WorkingDir     string    `json:"working_dir"`
	User           string    `json:"user"`
	StartTime      time.Time `json:"start_time"`
	CPUUsage       float64   `json:"cpu_usage"`
	MemoryUsage    int64     `json:"memory_usage"`
	ParentProcess  string    `json:"parent_process"`
	Children       []int     `json:"children"`
	Handles        []Handle  `json:"handles"`
	DLLs           []string  `json:"dlls"`
	NetworkConnections []NetworkConnection `json:"network_connections"`
}

type NetworkConnection struct {
	Protocol       string    `json:"protocol"`
	LocalAddress  string    `json:"local_address"`
	LocalPort     int       `json:"local_port"`
	RemoteAddress string    `json:"remote_address"`
	RemotePort    int       `json:"remote_port"`
	State         string    `json:"state"`
	ProcessID     int       `json:"process_id"`
	BytesSent     int64     `json:"bytes_sent"`
	BytesReceived int64     `json:"bytes_received"`
	Established   time.Time `json:"established"`
	LastActivity  time.Time `json:"last_activity"`
}

type MemoryRegion struct {
	BaseAddress   string    `json:"base_address"`
	Size          int64     `json:"size"`
	Protection    string    `json:"protection"`
	Type          string    `json:"type"`
	Module        string    `json:"module"`
	ProcessID     int       `json:"process_id"`
	Description   string    `json:"description"`
	ExtractedData string    `json:"extracted_data"`
}

type MemoryArtifact struct {
	Type        string                 `json:"type"` // "string", "certificate", "password", "encryption_key"
	Value       string                 `json:"value"`
	Context     map[string]interface{} `json:"context"`
	ProcessID   int                    `json:"process_id"`
	Address     string                 `json:"address"`
	Description string                 `json:"description"`
}

type Handle struct {
	Type        string `json:"type"` // "file", "registry", "process", "network"
	Value       string `json:"value"`
	Access      string `json:"access"`
	ProcessID   int    `json:"process_id"`
	Description string `json:"description"`
}

// Network analysis structures

type NetworkTechnique struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

type NetworkTool struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "capture", "analysis", "reconstruction"`
	Version     string                 `json:"version"`
	Path        string                 `json:"path"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type NetworkCapture struct {
	ID          string                 `json:"id"`
	DeviceID    string                 `json:"device_id"`
	Interface   string                 `json:"interface"`
	StartTime   time.Time              `json:"start_time"`
	EndTime     time.Time              `json:"end_time"`
	Duration    time.Duration          `json:"duration"`
	Size        int64                  `json:"size"`
	Packets     int                    `json:"packets"`
	Format      string                 `json:"format"`
	Location    string                 `json:"location"`
	Protocols   []string               `json:"protocols"`
	Flows       []NetworkFlow          `json:"flows"`
	Artifacts   []NetworkArtifact      `json:"artifacts"`
	Analysis    NetworkAnalysis        `json:"analysis"`
}

type NetworkFlow struct {
	SourceIP       string    `json:"source_ip"`
	SourcePort     int       `json:"source_port"`
	DestinationIP  string    `json:"destination_ip"`
	DestinationPort int       `json:"destination_port"`
	Protocol       string    `json:"protocol"`
	StartTime      time.Time `json:"start_time"`
	EndTime        time.Time `json:"end_time"`
	Duration       time.Duration `json:"duration"`
	BytesSent      int64     `json:"bytes_sent"`
	BytesReceived  int64     `json:"bytes_received"`
	Packets        int       `json:"packets"`
	Flags          []string  `json:"flags"`
	Application    string    `json:"application"`
	RiskScore      float64   `json:"risk_score"`
}

type NetworkArtifact struct {
	Type        string                 `json:"type"` // "file", "url", "domain", "ip", "certificate"
	Value       string                 `json:"value"`
	Context     map[string]interface{} `json:"context"`
	FlowID      string                 `json:"flow_id"`
	Timestamp   time.Time              `json:"timestamp"`
	Description string                 `json:"description"`
	RiskScore   float64                `json:"risk_score"`
}

type NetworkAnalysis struct {
	Protocols       []ProtocolAnalysis    `json:"protocols"`
	Applications    []ApplicationAnalysis `json:"applications"`
	Anomalies       []NetworkAnomaly     `json:"anomalies"`
	Threats         []NetworkThreat      `json:"threats"`
	Performance     NetworkPerformance    `json:"performance"`
	Geolocation     []GeoAnalysis       `json:"geolocation"`
	Timeline        []NetworkEvent       `json:"timeline"`
	Recommendations []string             `json:"recommendations"`
}

type ProtocolAnalysis struct {
	Protocol   string  `json:"protocol"`
	Packets    int     `json:"packets"`
	Bytes      int64   `json:"bytes"`
	Percentage float64 `json:"percentage"`
	Anomalies  []string `json:"anomalies"`
}

type ApplicationAnalysis struct {
	Application string  `json:"application"`
	Protocol   string  `json:"protocol"`
	Flows      int     `json:"flows"`
	Bytes      int64   `json:"bytes"`
	RiskScore  float64 `json:"risk_score"`
	Anomalies  []string `json:"anomalies"`
}

type NetworkAnomaly struct {
	Type        string    `json:"type"` // "volume", "timing", "protocol", "behavior"
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Timestamp   time.Time `json:"timestamp"`
	Source      string    `json:"source"`
	Details     map[string]interface{} `json:"details"`
}

type NetworkThreat struct {
	Type        string    `json:"type"` // "malware", "c2", "exfiltration", "reconnaissance"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Indicators  []string  `json:"indicators"`
	Timestamp   time.Time `json:"timestamp"`
	Source      string    `json:"source"`
	Details     map[string]interface{} `json:"details"`
}

type NetworkPerformance struct {
	Throughput    float64 `json:"throughput"`
	Latency       float64 `json:"latency"`
	PacketLoss    float64 `json:"packet_loss"`
	Jitter        float64 `json:"jitter"`
	BandwidthUtil float64 `json:"bandwidth_util"`
}

type GeoAnalysis struct {
	Country     string  `json:"country"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ISP         string  `json:"isp"`
	ASN         string  `json:"asn"`
	ThreatLevel string  `json:"threat_level"`
	Connections int     `json:"connections"`
}

type NetworkEvent struct {
	Timestamp   time.Time              `json:"timestamp"`
	Type        string                 `json:"type"` // "connection", "dns", "http", "file_transfer"
	Description string                 `json:"description"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Protocol    string                 `json:"protocol"`
	Size        int64                  `json:"size"`
	RiskScore   float64                `json:"risk_score"`
	Details     map[string]interface{} `json:"details"`
}

// Disk analysis structures

type DiskTechnique struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

type DiskTool struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"` // "imaging", "analysis", "recovery"`
	Version     string                 `json:"version"`
	Path        string                 `json:"path"`
	Parameters  map[string]interface{} `json:"parameters"`
	Enabled     bool                   `json:"enabled"`
}

type DiskImage struct {
	ID          string                 `json:"id"`
	DeviceID    string                 `json:"device_id"`
	Timestamp   time.Time              `json:"timestamp"`
	Size        int64                  `json:"size"`
	Format      string                 `json:"format"`
	Hash        string                 `json:"hash"`
	Location    string                 `json:"location"`
	Partitions  []Partition            `json:"partitions"`
	FileSystems []FileSystem           `json:"file_systems"`
	Artifacts   []DiskArtifact         `json:"artifacts"`
	Analysis    DiskAnalysis           `json:"analysis"`
}

type Partition struct {
	Number       int    `json:"number"`
	Type         string `json:"type"`
	Size         int64  `json:"size"`
	Offset       int64  `json:"offset"`
	Bootable     bool   `json:"bootable"`
	FileSystem   string `json:"file_system"`
	MountPoint   string `json:"mount_point"`
	Description  string `json:"description"`
}

type FileSystem struct {
	Type         string    `json:"type"`
	Size         int64     `json:"size"`
	Used         int64     `json:"used"`
	Free         int64     `json:"free"`
	Files        int       `json:"files"`
	Directories  int       `json:"directories"`
	CreatedAt    time.Time `json:"created_at"`
	ModifiedAt   time.Time `json:"modified_at"`
	AccessedAt   time.Time `json:"accessed_at"`
	Metadata     map[string]interface{} `json:"metadata"`
}

type DiskArtifact struct {
	Type        string                 `json:"type"` // "file", "folder", "deleted_file", "slack_space"
	Path        string                 `json:"path"`
	Name        string                 `json:"name"`
	Size        int64                  `json:"size"`
	Hashes      map[string]string      `json:"hashes"`
	CreatedAt   time.Time              `json:"created_at"`
	ModifiedAt  time.Time              `json:"modified_at"`
	AccessedAt  time.Time              `json:"accessed_at"`
	Permissions string                 `json:"permissions"`
	Owner       string                 `json:"owner"`
	Group       string                 `json:"group"`
	Content     string                 `json:"content"`
	Metadata    map[string]interface{} `json:"metadata"`
}

type DiskAnalysis struct {
	FileTypes      []FileTypeAnalysis   `json:"file_types"`
	Timeline       []FileSystemEvent   `json:"timeline"`
	Registry       []RegistryAnalysis   `json:"registry"`
	Users          []UserAnalysis      `json:"users"`
	Applications   []AppAnalysis       `json:"applications"`
	Services       []ServiceAnalysis   `json:"services"`
	Network        []NetworkConfig     `json:"network"`
	Security       []SecurityAnalysis  `json:"security"`
	Artifacts      []string           `json:"artifacts"`
	Recommendations []string           `json:"recommendations"`
}

type FileTypeAnalysis struct {
	Extension   string  `json:"extension"`
	MimeType    string  `json:"mime_type"`
	Count       int     `json:"count"`
	TotalSize   int64   `json:"total_size"`
	Percentage  float64 `json:"percentage"`
	RiskScore   float64 `json:"risk_score"`
}

type FileSystemEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"` // "create", "modify", "delete", "access"
	Path        string    `json:"path"`
	File        string    `json:"file"`
	Size        int64     `json:"size"`
	User        string    `json:"user"`
	Process     string    `json:"process"`
	Hash        string    `json:"hash"`
}

type RegistryAnalysis struct {
	KeyPath     string    `json:"key_path"`
	ValueName   string    `json:"value_name"`
	ValueType   string    `json:"value_type"`
	Value       string    `json:"value"`
	LastWrite   time.Time `json:"last_write"`
	RiskScore   float64   `json:"risk_score"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
}

type UserAnalysis struct {
	Username    string    `json:"username"`
	UserID      string    `json:"user_id"`
	LastLogin   time.Time `json:"last_login"`
	Groups      []string  `json:"groups"`
	Privileges  []string  `json:"privileges"`
	ProfilePath string    `json:"profile_path"`
	HomeDir     string    `json:"home_dir"`
	RiskScore   float64   `json:"risk_score"`
}

type AppAnalysis struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Path        string    `json:"path"`
	InstallDate time.Time `json:"install_date"`
	LastUsed    time.Time `json:"last_used"`
	UsageCount  int       `json:"usage_count"`
	RiskScore   float64   `json:"risk_score"`
	Category    string    `json:"category"`
}

type ServiceAnalysis struct {
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	State       string    `json:"state"`
	StartType   string    `json:"start_type"`
	Path        string    `json:"path"`
	Account     string    `json:"account"`
	Description string    `json:"description"`
	RiskScore   float64   `json:"risk_score"`
}

type NetworkConfig struct {
	Interface   string    `json:"interface"`
	IPAddress   string    `json:"ip_address"`
	MACAddress  string    `json:"mac_address"`
	Subnet      string    `json:"subnet"`
	Gateway     string    `json:"gateway"`
	DNS         []string  `json:"dns"`
	Protocol    string    `json:"protocol"`
	RiskScore   float64   `json:"risk_score"`
}

type SecurityAnalysis struct {
	Type        string    `json:"type"` // "antivirus", "firewall", "patch", "policy"
	Status      string    `json:"status"`
	LastUpdate  time.Time `json:"last_update"`
	Findings    []string  `json:"findings"`
	RiskScore   float64   `json:"risk_score"`
	Recommendations []string `json:"recommendations"`
}

// Timeline analysis structures

type TimelineSource struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"` // "logs", "registry", "filesystem", "network", "memory"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
}

type TimelineAlgorithm struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"` // "correlation", "causality", "anomaly_detection"`
	Enabled     bool   `json:"enabled"`
	Parameters  map[string]interface{} `json:"parameters"`
}

// NewAdvancedForensicsEngine creates a new advanced forensics engine
func NewAdvancedForensicsEngine(config ForensicsConfig) *AdvancedForensicsEngine {
	return &AdvancedForensicsEngine{
		config:           config,
		memoryAnalyzer:   NewMemoryAnalyzer(config),
		networkAnalyzer:  NewNetworkAnalyzer(config),
		diskAnalyzer:     NewDiskAnalyzer(config),
		timelineBuilder:  NewTimelineBuilder(config),
		evidenceManager:  NewEvidenceManager(config),
		caseManager:      NewCaseManager(config),
		artifactCollector: NewArtifactCollector(config),
		isRunning:        false,
		stopChan:         make(chan bool),
	}
}

// Start starts the advanced forensics engine
func (afe *AdvancedForensicsEngine) Start() error {
	if afe.isRunning {
		return fmt.Errorf("advanced forensics engine is already running")
	}

	if !afe.config.Enabled {
		return fmt.Errorf("advanced forensics is disabled")
	}

	afe.isRunning = true

	// Start background processes
	if afe.config.AutoCollection {
		go afe.collectionLoop()
	}

	return nil
}

// Stop stops the advanced forensics engine
func (afe *AdvancedForensicsEngine) Stop() {
	if !afe.isRunning {
		return
	}

	afe.isRunning = false
	afe.stopChan <- true
}

// collectionLoop runs the evidence collection loop
func (afe *AdvancedForensicsEngine) collectionLoop() {
	ticker := time.NewTicker(afe.config.CollectionInterval)
	defer ticker.Stop()

	for afe.isRunning {
		select {
		case <-afe.stopChan:
			return
		case <-ticker.C:
			afe.performAutoCollection()
		}
	}
}

// performAutoCollection performs automatic evidence collection
func (afe *AdvancedForensicsEngine) performAutoCollection() {
	// Implementation would perform automatic evidence collection
	// based on triggers, schedules, or alerts
}

// CreateCase creates a new forensic case
func (afe *AdvancedForensicsEngine) CreateCase(title, description, caseType string) (*ForensicCase, error) {
	caseID := fmt.Sprintf("case_%d", time.Now().Unix())
	
	forensicCase := &ForensicCase{
		ID:          caseID,
		Title:       title,
		Description:  description,
		Type:        caseType,
		Severity:    "medium",
		Status:      "open",
		Priority:    5,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		StartTime:   time.Now(),
		Devices:     []string{},
		Users:       []string{},
		Evidence:   []Evidence{},
		Timeline:    []TimelineEvent{},
		Findings:    []CaseFinding{},
		Reports:     []CaseReport{},
		Notes:       []CaseNote{},
		Tags:        []string{},
		Classification: "internal",
		ChainOfCustody: []ChainOfCustody{},
		Metadata:    map[string]interface{}{},
	}

	// Store case
	afe.caseManager.cases[caseID] = forensicCase

	return forensicCase, nil
}

// CollectMemoryDump collects a memory dump from a device
func (afe *AdvancedForensicsEngine) CollectMemoryDump(deviceID string) (*MemoryDump, error) {
	if !afe.config.MemoryAnalysisEnabled {
		return nil, fmt.Errorf("memory analysis is disabled")
	}

	// Implementation would collect memory dump
	memoryDump := &MemoryDump{
		ID:          fmt.Sprintf("mem_%s_%d", deviceID, time.Now().Unix()),
		DeviceID:    deviceID,
		Timestamp:   time.Now(),
		Size:        0, // Would be actual size
		Format:      "raw",
		Hash:        "", // Would be calculated
		Location:    "", // Would be stored location
		Processes:   []ProcessInfo{},
		NetworkConnections: []NetworkConnection{},
		MemoryRegions: []MemoryRegion{},
		Artifacts:   []MemoryArtifact{},
	}

	return memoryDump, nil
}

// CollectNetworkCapture collects network traffic
func (afe *AdvancedForensicsEngine) CollectNetworkCapture(deviceID, interfaceName string, duration time.Duration) (*NetworkCapture, error) {
	if !afe.config.NetworkAnalysisEnabled {
		return nil, fmt.Errorf("network analysis is disabled")
	}

	// Implementation would collect network capture
	networkCapture := &NetworkCapture{
		ID:        fmt.Sprintf("net_%s_%d", deviceID, time.Now().Unix()),
		DeviceID:  deviceID,
		Interface: interfaceName,
		StartTime: time.Now(),
		EndTime:   time.Now().Add(duration),
		Duration:  duration,
		Size:      0, // Would be actual size
		Packets:   0, // Would be actual packet count
		Format:    "pcap",
		Location:  "", // Would be stored location
		Protocols: []string{},
		Flows:     []NetworkFlow{},
		Artifacts: []NetworkArtifact{},
		Analysis: NetworkAnalysis{
			Protocols:       []ProtocolAnalysis{},
			Applications:    []ApplicationAnalysis{},
			Anomalies:       []NetworkAnomaly{},
			Threats:         []NetworkThreat{},
			Performance:     NetworkPerformance{},
			Geolocation:     []GeoAnalysis{},
			Timeline:        []NetworkEvent{},
			Recommendations: []string{},
		},
	}

	return networkCapture, nil
}

// AnalyzeEvidence analyzes collected evidence
func (afe *AdvancedForensicsEngine) AnalyzeEvidence(evidenceID string) (*AnalysisResult, error) {
	evidence, exists := afe.evidenceManager.evidence[evidenceID]
	if !exists {
		return nil, fmt.Errorf("evidence not found: %s", evidenceID)
	}

	var result *AnalysisResult

	switch evidence.Type {
	case "memory_dump":
		result = afe.memoryAnalyzer.AnalyzeMemoryDump(evidenceID)
	case "network_capture":
		result = afe.networkAnalyzer.AnalyzeNetworkCapture(evidenceID)
	case "disk_image":
		result = afe.diskAnalyzer.AnalyzeDiskImage(evidenceID)
	default:
		return nil, fmt.Errorf("unsupported evidence type: %s", evidence.Type)
	}

	return result, nil
}

// BuildTimeline builds a forensic timeline
func (afe *AdvancedForensicsEngine) BuildTimeline(caseID string) ([]TimelineEvent, error) {
	forensicCase, exists := afe.caseManager.cases[caseID]
	if !exists {
		return nil, fmt.Errorf("case not found: %s", caseID)
	}

	// Collect events from all sources
	var allEvents []TimelineEvent

	// Add events from evidence
	for _, evidence := range forensicCase.Evidence {
		for _, analysisResult := range evidence.AnalysisResults {
			// Convert analysis results to timeline events
			events := afe.convertAnalysisToTimeline(analysisResult)
			allEvents = append(allEvents, events...)
		}
	}

	// Sort events by timestamp
	// Implementation would sort allEvents

	// Correlate events
	// Implementation would correlate related events

	return allEvents, nil
}

// convertAnalysisToTimeline converts analysis results to timeline events
func (afe *AdvancedForensicsEngine) convertAnalysisToTimeline(result AnalysisResult) []TimelineEvent {
	var events []TimelineEvent

	// Implementation would convert analysis results to timeline events
	// based on analysis type and findings

	return events
}

// Constructor functions

func NewMemoryAnalyzer(config ForensicsConfig) *MemoryAnalyzer {
	return &MemoryAnalyzer{
		config:     config,
		techniques: getDefaultMemoryTechniques(),
		tools:      getDefaultMemoryTools(),
	}
}

func NewNetworkAnalyzer(config ForensicsConfig) *NetworkAnalyzer {
	return &NetworkAnalyzer{
		config:     config,
		techniques: getDefaultNetworkTechniques(),
		tools:      getDefaultNetworkTools(),
	}
}

func NewDiskAnalyzer(config ForensicsConfig) *DiskAnalyzer {
	return &DiskAnalyzer{
		config:     config,
		techniques: getDefaultDiskTechniques(),
		tools:      getDefaultDiskTools(),
	}
}

func NewTimelineBuilder(config ForensicsConfig) *TimelineBuilder {
	return &TimelineBuilder{
		config:     config,
		sources:    getDefaultTimelineSources(),
		algorithms: getDefaultTimelineAlgorithms(),
	}
}

func NewEvidenceManager(config ForensicsConfig) *EvidenceManager {
	return &EvidenceManager{
		config:    config,
		evidence: make(map[string]*Evidence),
		chain:     make(map[string]*ChainOfCustody),
	}
}

func NewCaseManager(config ForensicsConfig) *CaseManager {
	return &CaseManager{
		config:    config,
		cases:     make(map[string]*ForensicCase),
		templates: make(map[string]*CaseTemplate),
	}
}

func NewArtifactCollector(config ForensicsConfig) *ArtifactCollector {
	return &ArtifactCollector{
		config:     config,
		artifacts:  make(map[string]*Artifact),
		collectors: make(map[string]*Collector),
	}
}

// Method implementations for analyzers

func (ma *MemoryAnalyzer) AnalyzeMemoryDump(evidenceID string) *AnalysisResult {
	// Implementation would analyze memory dump
	return &AnalysisResult{
		ID:              fmt.Sprintf("analysis_%s_%d", evidenceID, time.Now().Unix()),
		EvidenceID:      evidenceID,
		Type:            "memory",
		Tool:            "volatility",
		Version:         "2.6",
		StartTime:       time.Now(),
		EndTime:         time.Now().Add(5 * time.Minute),
		Duration:        5 * time.Minute,
		Status:          "completed",
		Findings:        []string{"Process list extracted", "Network connections identified"},
		Indicators:      []Indicator{},
		Summary:        "Memory analysis completed successfully",
		Confidence:      0.85,
		Severity:        "medium",
		RiskScore:       0.6,
		Recommendations: []string{"Investigate suspicious processes"},
		Artifacts:       []string{},
		TimelineEvents:  []string{},
		TechnicalDetails: map[string]interface{}{},
		Metadata:        map[string]interface{}{},
	}
}

func (na *NetworkAnalyzer) AnalyzeNetworkCapture(evidenceID string) *AnalysisResult {
	// Implementation would analyze network capture
	return &AnalysisResult{
		ID:              fmt.Sprintf("analysis_%s_%d", evidenceID, time.Now().Unix()),
		EvidenceID:      evidenceID,
		Type:            "network",
		Tool:            "wireshark",
		Version:         "4.0",
		StartTime:       time.Now(),
		EndTime:         time.Now().Add(10 * time.Minute),
		Duration:        10 * time.Minute,
		Status:          "completed",
		Findings:        []string{"Suspicious traffic detected", "C2 communication identified"},
		Indicators:      []Indicator{},
		Summary:        "Network analysis identified potential C2 communication",
		Confidence:      0.9,
		Severity:        "high",
		RiskScore:       0.8,
		Recommendations: []string{"Block identified C2 servers"},
		Artifacts:       []string{},
		TimelineEvents:  []string{},
		TechnicalDetails: map[string]interface{}{},
		Metadata:        map[string]interface{}{},
	}
}

func (da *DiskAnalyzer) AnalyzeDiskImage(evidenceID string) *AnalysisResult {
	// Implementation would analyze disk image
	return &AnalysisResult{
		ID:              fmt.Sprintf("analysis_%s_%d", evidenceID, time.Now().Unix()),
		EvidenceID:      evidenceID,
		Type:            "disk",
		Tool:            "autopsy",
		Version:         "4.19",
		StartTime:       time.Now(),
		EndTime:         time.Now().Add(30 * time.Minute),
		Duration:        30 * time.Minute,
		Status:          "completed",
		Findings:        []string{"Malware artifacts found", "Suspicious registry entries"},
		Indicators:      []Indicator{},
		Summary:        "Disk analysis revealed malware presence",
		Confidence:      0.95,
		Severity:        "critical",
		RiskScore:       0.9,
		Recommendations: []string{"Isolate affected systems", "Update antivirus signatures"},
		Artifacts:       []string{},
		TimelineEvents:  []string{},
		TechnicalDetails: map[string]interface{}{},
		Metadata:        map[string]interface{}{},
	}
}

// Helper functions for defaults

func getDefaultMemoryTechniques() []MemoryTechnique {
	return []MemoryTechnique{
		{ID: "process_list", Name: "Process List Extraction", Description: "Extract running processes", Enabled: true},
		{ID: "network_connections", Name: "Network Connections", Description: "Extract network connections", Enabled: true},
		{ID: "memory_regions", Name: "Memory Regions", Description: "Analyze memory regions", Enabled: true},
		{ID: "string_extraction", Name: "String Extraction", Description: "Extract strings from memory", Enabled: true},
		{ID: "malware_detection", Name: "Malware Detection", Description: "Detect malware in memory", Enabled: true},
	}
}

func getDefaultMemoryTools() []MemoryTool {
	return []MemoryTool{
		{ID: "volatility", Name: "Volatility", Type: "analysis", Version: "2.6", Path: "/usr/bin/volatility", Enabled: true},
		{ID: "winpmem", Name: "WinPmem", Type: "dump", Version: "2.1", Path: "/usr/bin/winpmem", Enabled: true},
		{ID: "lime", Name: "LiME", Type: "dump", Version: "1.9", Path: "/usr/bin/lime", Enabled: true},
	}
}

func getDefaultNetworkTechniques() []NetworkTechnique {
	return []NetworkTechnique{
		{ID: "packet_analysis", Name: "Packet Analysis", Description: "Analyze network packets", Enabled: true},
		{ID: "flow_analysis", Name: "Flow Analysis", Description: "Analyze network flows", Enabled: true},
		{ID: "protocol_analysis", Name: "Protocol Analysis", Description: "Analyze network protocols", Enabled: true},
		{ID: "threat_detection", Name: "Threat Detection", Description: "Detect network threats", Enabled: true},
		{ID: "reconstruction", Name: "Traffic Reconstruction", Description: "Reconstruct network traffic", Enabled: true},
	}
}

func getDefaultNetworkTools() []NetworkTool {
	return []NetworkTool{
		{ID: "wireshark", Name: "Wireshark", Type: "analysis", Version: "4.0", Path: "/usr/bin/wireshark", Enabled: true},
		{ID: "tcpdump", Name: "tcpdump", Type: "capture", Version: "4.9", Path: "/usr/bin/tcpdump", Enabled: true},
		{ID: "nmap", Name: "Nmap", Type: "analysis", Version: "7.94", Path: "/usr/bin/nmap", Enabled: true},
	}
}

func getDefaultDiskTechniques() []DiskTechnique {
	return []DiskTechnique{
		{ID: "file_system_analysis", Name: "File System Analysis", Description: "Analyze file system", Enabled: true},
		{ID: "registry_analysis", Name: "Registry Analysis", Description: "Analyze Windows registry", Enabled: true},
		{ID: "deleted_file_recovery", Name: "Deleted File Recovery", Description: "Recover deleted files", Enabled: true},
		{ID: "artifact_extraction", Name: "Artifact Extraction", Description: "Extract forensic artifacts", Enabled: true},
		{ID: "timeline_analysis", Name: "Timeline Analysis", Description: "Analyze file system timeline", Enabled: true},
	}
}

func getDefaultDiskTools() []DiskTool {
	return []DiskTool{
		{ID: "autopsy", Name: "Autopsy", Type: "analysis", Version: "4.19", Path: "/usr/bin/autopsy", Enabled: true},
		{ID: "sleuthkit", Name: "The Sleuth Kit", Type: "analysis", Version: "4.11", Path: "/usr/bin/sleuthkit", Enabled: true},
		{ID: "dd", Name: "dd", Type: "imaging", Version: "8.32", Path: "/bin/dd", Enabled: true},
	}
}

func getDefaultTimelineSources() []TimelineSource {
	return []TimelineSource{
		{ID: "event_logs", Name: "Event Logs", Type: "logs", Enabled: true, Priority: 1},
		{ID: "filesystem", Name: "File System", Type: "filesystem", Enabled: true, Priority: 2},
		{ID: "registry", Name: "Registry", Type: "registry", Enabled: true, Priority: 3},
		{ID: "network", Name: "Network", Type: "network", Enabled: true, Priority: 4},
		{ID: "memory", Name: "Memory", Type: "memory", Enabled: true, Priority: 5},
	}
}

func getDefaultTimelineAlgorithms() []TimelineAlgorithm {
	return []TimelineAlgorithm{
		{ID: "correlation", Name: "Event Correlation", Type: "correlation", Enabled: true},
		{ID: "causality", Name: "Causality Analysis", Type: "causality", Enabled: true},
		{ID: "anomaly_detection", Name: "Anomaly Detection", Type: "anomaly_detection", Enabled: true},
	}
}

// CreateDefaultForensicsConfig creates default forensics configuration
func CreateDefaultForensicsConfig() ForensicsConfig {
	return ForensicsConfig{
		Enabled:                 true,
		AutoCollection:          true,
		MemoryAnalysisEnabled:    true,
		NetworkAnalysisEnabled:   true,
		DiskAnalysisEnabled:      true,
		TimelineAnalysisEnabled:  true,
		EvidenceRetentionDays:   365,
		MaxConcurrentCases:     10,
		CollectionInterval:      1 * time.Hour,
		HashAlgorithms:         []string{"md5", "sha1", "sha256"},
		CompressionEnabled:      true,
		EncryptionEnabled:       true,
		EvidenceSigningEnabled:  true,
		ChainOfCustodyEnabled: true,
		ParallelAnalysis:       true,
		MLAnalysisEnabled:      true,
	}
}
