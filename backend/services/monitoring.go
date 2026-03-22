package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics represents application metrics
type Metrics struct {
	// Request metrics
	httpRequestsTotal     *prometheus.CounterVec
	httpRequestDuration  *prometheus.HistogramVec
	httpConnections     prometheus.Gauge

	// EDR metrics
	devicesConnected    prometheus.Gauge
	alertsTotal        *prometheus.CounterVec
	logsTotal          *prometheus.CounterVec
	processesMonitored  prometheus.Gauge

	// Database metrics
	dbConnections      prometheus.Gauge
	dbQueryDuration   *prometheus.HistogramVec
	dbOperationsTotal *prometheus.CounterVec

	// Security metrics
	authAttempts       *prometheus.CounterVec
	rateLimitHits     prometheus.Counter
	ddosBlocked       prometheus.Counter

	// System metrics
	memoryUsage       prometheus.Gauge
	cpuUsage          prometheus.Gauge
	diskUsage         prometheus.Gauge
	uptime            prometheus.Gauge
}

// MonitoringService handles application monitoring
type MonitoringService struct {
	metrics     *Metrics
	startTime   time.Time
	isRunning   bool
	port        string
}

// NewMonitoringService creates a new monitoring service
func NewMonitoringService(port string) *MonitoringService {
	return &MonitoringService{
		startTime: time.Now(),
		port:      port,
		isRunning: false,
	}
}

// InitializeMetrics initializes Prometheus metrics
func (ms *MonitoringService) InitializeMetrics() {
	ms.metrics = &Metrics{
		// Request metrics
		httpRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "edr_http_requests_total",
				Help: "Total number of HTTP requests",
			},
			[]string{"method", "endpoint", "status"},
		),
		httpRequestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "edr_http_request_duration_seconds",
				Help:    "HTTP request duration in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"method", "endpoint"},
		),
		httpConnections: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_http_connections",
				Help: "Current number of HTTP connections",
			},
		),

		// EDR metrics
		devicesConnected: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_devices_connected",
				Help: "Number of connected EDR devices",
			},
		),
		alertsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "edr_alerts_total",
				Help: "Total number of EDR alerts",
			},
			[]string{"severity", "type"},
		),
		logsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "edr_logs_total",
				Help: "Total number of EDR logs",
			},
			[]string{"log_type", "device_id"},
		),
		processesMonitored: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_processes_monitored",
				Help: "Number of processes currently being monitored",
			},
		),

		// Database metrics
		dbConnections: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_db_connections",
				Help: "Number of active database connections",
			},
		),
		dbQueryDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "edr_db_query_duration_seconds",
				Help:    "Database query duration in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"operation", "collection"},
		),
		dbOperationsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "edr_db_operations_total",
				Help: "Total number of database operations",
			},
			[]string{"operation", "collection", "status"},
		),

		// Security metrics
		authAttempts: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "edr_auth_attempts_total",
				Help: "Total number of authentication attempts",
			},
			[]string{"status", "username"},
		),
		rateLimitHits: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "edr_rate_limit_hits_total",
				Help: "Total number of rate limit hits",
			},
		),
		ddosBlocked: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "edr_ddos_blocked_total",
				Help: "Total number of DDoS blocked requests",
			},
		),

		// System metrics
		memoryUsage: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_memory_usage_bytes",
				Help: "Current memory usage in bytes",
			},
		),
		cpuUsage: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_cpu_usage_percent",
				Help: "Current CPU usage percentage",
			},
		),
		diskUsage: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_disk_usage_bytes",
				Help: "Current disk usage in bytes",
			},
		),
		uptime: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "edr_uptime_seconds",
				Help: "Application uptime in seconds",
			},
		),
	}

	// Register metrics with Prometheus
	prometheus.MustRegister(
		ms.metrics.httpRequestsTotal,
		ms.metrics.httpRequestDuration,
		ms.metrics.httpConnections,
		ms.metrics.devicesConnected,
		ms.metrics.alertsTotal,
		ms.metrics.logsTotal,
		ms.metrics.processesMonitored,
		ms.metrics.dbConnections,
		ms.metrics.dbQueryDuration,
		ms.metrics.dbOperationsTotal,
		ms.metrics.authAttempts,
		ms.metrics.rateLimitHits,
		ms.metrics.ddosBlocked,
		ms.metrics.memoryUsage,
		ms.metrics.cpuUsage,
		ms.metrics.diskUsage,
		ms.metrics.uptime,
	)
}

// Start starts the monitoring service
func (ms *MonitoringService) Start() error {
	if ms.isRunning {
		return fmt.Errorf("monitoring service is already running")
	}

	if ms.metrics == nil {
		ms.InitializeMetrics()
	}

	ms.isRunning = true

	// Start metrics collection goroutine
	go ms.collectSystemMetrics()

	// Start Prometheus HTTP server
	go func() {
		http.Handle("/metrics", promhttp.Handler())
		http.HandleFunc("/health", ms.healthCheck)
		http.HandleFunc("/status", ms.statusHandler)
		
		server := &http.Server{
			Addr:    ":" + ms.port,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
		}

		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			// Log error - in production, use proper logging
		}
	}()

	return nil
}

// Stop stops the monitoring service
func (ms *MonitoringService) Stop() {
	ms.isRunning = false
}

// RecordHTTPRequest records an HTTP request
func (ms *MonitoringService) RecordHTTPRequest(method, endpoint, status string, duration time.Duration) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.httpRequestsTotal.WithLabelValues(method, endpoint, status).Inc()
	ms.metrics.httpRequestDuration.WithLabelValues(method, endpoint).Observe(duration.Seconds())
}

// RecordAlert records an EDR alert
func (ms *MonitoringService) RecordAlert(severity, alertType string) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.alertsTotal.WithLabelValues(severity, alertType).Inc()
}

// RecordLog records an EDR log
func (ms *MonitoringService) RecordLog(logType, deviceID string) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.logsTotal.WithLabelValues(logType, deviceID).Inc()
}

// UpdateDeviceCount updates the connected devices count
func (ms *MonitoringService) UpdateDeviceCount(count float64) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.devicesConnected.Set(count)
}

// UpdateProcessCount updates the monitored processes count
func (ms *MonitoringService) UpdateProcessCount(count float64) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.processesMonitored.Set(count)
}

// RecordAuthAttempt records an authentication attempt
func (ms *MonitoringService) RecordAuthAttempt(status, username string) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.authAttempts.WithLabelValues(status, username).Inc()
}

// RecordRateLimitHit records a rate limit hit
func (ms *MonitoringService) RecordRateLimitHit() {
	if ms.metrics == nil {
		return
	}

	ms.metrics.rateLimitHits.Inc()
}

// RecordDDoSBlocked records a DDoS blocked request
func (ms *MonitoringService) RecordDDoSBlocked() {
	if ms.metrics == nil {
		return
	}

	ms.metrics.ddosBlocked.Inc()
}

// RecordDBOperation records a database operation
func (ms *MonitoringService) RecordDBOperation(operation, collection, status string, duration time.Duration) {
	if ms.metrics == nil {
		return
	}

	ms.metrics.dbOperationsTotal.WithLabelValues(operation, collection, status).Inc()
	ms.metrics.dbQueryDuration.WithLabelValues(operation, collection).Observe(duration.Seconds())
}

// collectSystemMetrics collects system metrics periodically
func (ms *MonitoringService) collectSystemMetrics() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for ms.isRunning {
		select {
		case <-ticker.C:
			ms.updateSystemMetrics()
		}
	}
}

// updateSystemMetrics updates system metrics
func (ms *MonitoringService) updateSystemMetrics() {
	// Update uptime
	uptime := time.Since(ms.startTime).Seconds()
	ms.metrics.uptime.Set(uptime)

	// Collect memory usage (simplified)
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	ms.metrics.memoryUsage.Set(float64(memStats.Alloc))

	// Collect CPU usage (simplified - would use system APIs)
	// This is a placeholder - in production, use proper system monitoring
	ms.metrics.cpuUsage.Set(0)

	// Collect disk usage (simplified)
	// This is a placeholder - in production, use proper disk monitoring
	ms.metrics.diskUsage.Set(0)
}

// healthCheck handles health check requests
func (ms *MonitoringService) healthCheck(w http.ResponseWriter, r *http.Request) {
	if ms.isRunning {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("Service Unavailable"))
	}
}

// statusHandler handles status requests
func (ms *MonitoringService) statusHandler(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"running":     ms.isRunning,
		"start_time":   ms.startTime,
		"uptime":       time.Since(ms.startTime).String(),
		"version":      "2.0.0",
		"port":         ms.port,
		"metrics_path": "/metrics",
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// GetMetrics returns current metrics snapshot
func (ms *MonitoringService) GetMetrics() map[string]interface{} {
	if ms.metrics == nil {
		return map[string]interface{}{"error": "Metrics not initialized"}
	}

	return map[string]interface{}{
		"http_requests_total":     ms.metrics.httpRequestsTotal,
		"http_request_duration":  ms.metrics.httpRequestDuration,
		"http_connections":       ms.metrics.httpConnections,
		"devices_connected":     ms.metrics.devicesConnected,
		"alerts_total":          ms.metrics.alertsTotal,
		"logs_total":            ms.metrics.logsTotal,
		"processes_monitored":   ms.metrics.processesMonitored,
		"db_connections":        ms.metrics.dbConnections,
		"db_query_duration":     ms.metrics.dbQueryDuration,
		"db_operations_total":   ms.metrics.dbOperationsTotal,
		"auth_attempts":         ms.metrics.authAttempts,
		"rate_limit_hits":       ms.metrics.rateLimitHits,
		"ddos_blocked":         ms.metrics.ddosBlocked,
		"memory_usage":         ms.metrics.memoryUsage,
		"cpu_usage":            ms.metrics.cpuUsage,
		"disk_usage":           ms.metrics.diskUsage,
		"uptime":               ms.metrics.uptime,
	}
}
