package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

// HAConfig represents high availability configuration
type HAConfig struct {
	ReplicaSetName   string            `json:"replica_set_name"`
	Members         []ReplicaMember   `json:"members"`
	Arbiter         string            `json:"arbiter,omitempty"`
	HeartbeatTimeout time.Duration     `json:"heartbeat_timeout"`
	ElectionTimeout  time.Duration     `json:"election_timeout"`
	HealthCheck     HealthCheckConfig `json:"health_check"`
}

// ReplicaMember represents a replica set member
type ReplicaMember struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority"`
	Votes    int    `json:"votes"`
	Arbiter  bool   `json:"arbiter"`
}

// HealthCheckConfig represents health check configuration
type HealthCheckConfig struct {
	Enabled         bool          `json:"enabled"`
	Interval        time.Duration `json:"interval"`
	Timeout         time.Duration `json:"timeout"`
	FailureThreshold int           `json:"failure_threshold"`
}

// HAStatus represents high availability status
type HAStatus struct {
	ReplicaSetName string              `json:"replica_set_name"`
	Primary       string              `json:"primary"`
	Secondaries   []string            `json:"secondaries"`
	Arbiters     []string            `json:"arbiters"`
	HealthStatus  map[string]MemberHealth `json:"health_status"`
	IsHealthy     bool                `json:"is_healthy"`
	Uptime        time.Duration        `json:"uptime"`
	LastCheck     time.Time           `json:"last_check"`
}

// MemberHealth represents health status of a replica member
type MemberHealth struct {
	Host         string        `json:"host"`
	Status       string        `json:"status"` // "primary", "secondary", "arbiter", "down"
	PingTime     time.Duration `json:"ping_time"`
	LastSeen     time.Time     `json:"last_seen"`
	ErrorCount   int           `json:"error_count"`
	ErrorMessage string        `json:"error_message,omitempty"`
}

// HAManager manages high availability setup
type HAManager struct {
	config     HAConfig
	db         *Database
	status     HAStatus
	isRunning  bool
	stopChan   chan bool
}

// NewHAManager creates a new HA manager
func NewHAManager(db *Database, config HAConfig) *HAManager {
	return &HAManager{
		config:   config,
		db:       db,
		isRunning: false,
		stopChan: make(chan bool),
	}
}

// InitializeReplicaSet initializes MongoDB replica set
func (ha *HAManager) InitializeReplicaSet() error {
	log.Printf("Initializing MongoDB replica set: %s", ha.config.ReplicaSetName)

	// Create replica set configuration
	replConfig := bson.M{
		"_id": ha.config.ReplicaSetName,
		"members": ha.buildMemberConfig(),
		"settings": bson.M{
			"heartbeatIntervalMillis": ha.config.HeartbeatTimeout.Milliseconds(),
			"electionTimeoutMillis":  ha.config.ElectionTimeout.Milliseconds(),
		},
	}

	// Connect to primary member
	primaryURI := ha.getPrimaryURI()
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(primaryURI))
	if err != nil {
		return fmt.Errorf("failed to connect to primary: %v", err)
	}
	defer client.Disconnect(context.Background())

	// Initialize replica set
	adminDB := client.Database("admin")
	result := adminDB.RunCommand(context.Background(), bson.M{
		"replSetInitiate": replConfig,
	})

	if result.Err() != nil {
		return fmt.Errorf("failed to initialize replica set: %v", result.Err())
	}

	log.Printf("Replica set initialization initiated")
	return nil
}

// AddMember adds a new member to replica set
func (ha *HAManager) AddMember(member ReplicaMember) error {
	log.Printf("Adding member to replica set: %s:%d", member.Host, member.Port)

	// Connect to primary
	primaryURI := ha.getPrimaryURI()
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(primaryURI))
	if err != nil {
		return fmt.Errorf("failed to connect to primary: %v", err)
	}
	defer client.Disconnect(context.Background())

	// Add member
	adminDB := client.Database("admin")
	result := adminDB.RunCommand(context.Background(), bson.M{
		"replSetReconfig": bson.M{
			"_id": ha.config.ReplicaSetName,
			"members": append(ha.buildMemberConfig(), bson.M{
				"_id":     len(ha.config.Members),
				"host":    fmt.Sprintf("%s:%d", member.Host, member.Port),
				"priority": member.Priority,
				"votes":    member.Votes,
				"arbiterOnly": member.Arbiter,
			}),
		},
	})

	if result.Err() != nil {
		return fmt.Errorf("failed to add member: %v", result.Err())
	}

	// Update local config
	ha.config.Members = append(ha.config.Members, member)

	log.Printf("Member added successfully")
	return nil
}

// RemoveMember removes a member from replica set
func (ha *HAManager) RemoveMember(host string) error {
	log.Printf("Removing member from replica set: %s", host)

	// Connect to primary
	primaryURI := ha.getPrimaryURI()
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(primaryURI))
	if err != nil {
		return fmt.Errorf("failed to connect to primary: %v", err)
	}
	defer client.Disconnect(context.Background())

	// Remove member
	adminDB := client.Database("admin")
	result := adminDB.RunCommand(context.Background(), bson.M{
		"replSetReconfig": bson.M{
			"_id": ha.config.ReplicaSetName,
			"members": ha.buildMemberConfigWithoutHost(host),
		},
	})

	if result.Err() != nil {
		return fmt.Errorf("failed to remove member: %v", result.Err())
	}

	// Update local config
	ha.config.Members = ha.removeMemberFromConfig(host)

	log.Printf("Member removed successfully")
	return nil
}

// StartHealthMonitoring starts health monitoring
func (ha *HAManager) StartHealthMonitoring() error {
	if ha.isRunning {
		return fmt.Errorf("HA health monitoring is already running")
	}

	if !ha.config.HealthCheck.Enabled {
		return fmt.Errorf("Health check is disabled")
	}

	ha.isRunning = true

	// Start health monitoring goroutine
	go ha.healthMonitoringLoop()

	log.Printf("HA health monitoring started")
	return nil
}

// StopHealthMonitoring stops health monitoring
func (ha *HAManager) StopHealthMonitoring() {
	if !ha.isRunning {
		return
	}

	ha.isRunning = false
	ha.stopChan <- true

	log.Printf("HA health monitoring stopped")
}

// healthMonitoringLoop runs health monitoring
func (ha *HAManager) healthMonitoringLoop() {
	ticker := time.NewTicker(ha.config.HealthCheck.Interval)
	defer ticker.Stop()

	for ha.isRunning {
		select {
		case <-ha.stopChan:
			return
		case <-ticker.C:
			ha.performHealthCheck()
		}
	}
}

// performHealthCheck performs health check on all members
func (ha *HAManager) performHealthCheck() {
	healthStatus := make(map[string]MemberHealth)

	// Check each member
	for _, member := range ha.config.Members {
		if member.Arbiter {
			continue // Skip arbiters from regular health checks
		}

		health := ha.checkMemberHealth(member)
		healthStatus[member.Host] = health
	}

	// Update status
	ha.status.HealthStatus = healthStatus
	ha.status.LastCheck = time.Now()
	ha.status.IsHealthy = ha.isReplicaSetHealthy(healthStatus)

	// Log health status
	ha.logHealthStatus()
}

// checkMemberHealth checks health of individual member
func (ha *HAManager) checkMemberHealth(member ReplicaMember) MemberHealth {
	start := time.Now()
	
	// Try to connect to member
	memberURI := fmt.Sprintf("mongodb://%s:%d", member.Host, member.Port)
	client, err := mongo.Connect(context.Background(), 
		options.Client().ApplyURI(memberURI).
			SetConnectTimeout(ha.config.HealthCheck.Timeout).
			SetServerSelectionTimeout(ha.config.HealthCheck.Timeout))
	
	pingTime := time.Since(start)
	
	if err != nil {
		return MemberHealth{
			Host:         member.Host,
			Status:       "down",
			PingTime:     pingTime,
			LastSeen:     time.Time{},
			ErrorCount:   1,
			ErrorMessage: err.Error(),
		}
	}
	defer client.Disconnect(context.Background())

	// Check if member is responsive
	ctx, cancel := context.WithTimeout(context.Background(), ha.config.HealthCheck.Timeout)
	defer cancel()

	err = client.Ping(ctx, readpref.Primary())
	if err != nil {
		return MemberHealth{
			Host:         member.Host,
			Status:       "unhealthy",
			PingTime:     pingTime,
			LastSeen:     time.Now(),
			ErrorCount:   1,
			ErrorMessage: err.Error(),
		}
	}

	// Get member status
	status := ha.getMemberRole(client, member.Host)
	
	return MemberHealth{
		Host:     member.Host,
		Status:   status,
		PingTime: pingTime,
		LastSeen: time.Now(),
	}
}

// getMemberRole determines the role of a member in replica set
func (ha *HAManager) getMemberRole(client *mongo.Client, host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	adminDB := client.Database("admin")
	result := adminDB.RunCommand(ctx, bson.M{"replSetGetStatus": 1})

	if result.Err() != nil {
		return "unknown"
	}

	var statusDoc bson.M
	if err := result.Decode(&statusDoc); err != nil {
		return "unknown"
	}

	members, ok := statusDoc["members"]
	if !ok {
		return "unknown"
	}

	membersArray, ok := members.(bson.A)
	if !ok {
		return "unknown"
	}

	// Find member status
		for _, member := range membersArray {
			memberDoc, ok := member.(bson.D)
			if !ok {
				continue
			}

			var name interface{}
			var healthStr interface{}
			var stateStr interface{}
			
			// Navigate through bson.D elements
			for _, elem := range memberDoc {
				switch elem.Key {
				case "name":
					name = elem.Value
				case "healthStr":
					healthStr = elem.Value
				case "stateStr":
					stateStr = elem.Value
				}
			}

			if nameStr, ok := name.(string); ok && nameStr == host {
				if health, ok := healthStr.(string); ok {
					return health
				}
				if state, ok := stateStr.(string); ok {
					return state
				}
			}
		}

	return "unknown"
}

// isReplicaSetHealthy checks if replica set is healthy
func (ha *HAManager) isReplicaSetHealthy(healthStatus map[string]MemberHealth) bool {
	primaryCount := 0
	secondaryCount := 0
	downCount := 0

	for _, health := range healthStatus {
		switch health.Status {
		case "primary":
			primaryCount++
		case "secondary":
			secondaryCount++
		case "down", "unhealthy":
			downCount++
		}
	}

	// Replica set is healthy if:
	// - Exactly 1 primary
	// - At least 1 secondary
	// - Less than 50% members down
	totalMembers := len(healthStatus)
	downThreshold := totalMembers / 2

	return primaryCount == 1 && secondaryCount >= 1 && downCount < downThreshold
}

// buildMemberConfig builds member configuration for replica set
func (ha *HAManager) buildMemberConfig() []bson.M {
	var members []bson.M

	for i, member := range ha.config.Members {
		memberConfig := bson.M{
			"_id":     i,
			"host":    fmt.Sprintf("%s:%d", member.Host, member.Port),
			"priority": member.Priority,
			"votes":    member.Votes,
		}

		if member.Arbiter {
			memberConfig["arbiterOnly"] = true
		}

		members = append(members, memberConfig)
	}

	return members
}

// buildMemberConfigWithoutHost builds member config excluding specific host
func (ha *HAManager) buildMemberConfigWithoutHost(excludeHost string) []bson.M {
	var members []bson.M

	for i, member := range ha.config.Members {
		if member.Host == excludeHost {
			continue
		}

		memberConfig := bson.M{
			"_id":     i,
			"host":    fmt.Sprintf("%s:%d", member.Host, member.Port),
			"priority": member.Priority,
			"votes":    member.Votes,
		}

		if member.Arbiter {
			memberConfig["arbiterOnly"] = true
		}

		members = append(members, memberConfig)
	}

	return members
}

// removeMemberFromConfig removes member from local config
func (ha *HAManager) removeMemberFromConfig(host string) []ReplicaMember {
	var members []ReplicaMember

	for _, member := range ha.config.Members {
		if member.Host != host {
			members = append(members, member)
		}
	}

	return members
}

// getPrimaryURI returns URI of primary member
func (ha *HAManager) getPrimaryURI() string {
	// Find highest priority member that's not arbiter
	var primaryMember *ReplicaMember
	highestPriority := -1

	for _, member := range ha.config.Members {
		if !member.Arbiter && member.Priority > highestPriority {
			highestPriority = member.Priority
			primaryMember = &member
		}
	}

	if primaryMember != nil {
		return fmt.Sprintf("mongodb://%s:%d", primaryMember.Host, primaryMember.Port)
	}

	// Fallback to first member
	if len(ha.config.Members) > 0 {
		first := ha.config.Members[0]
		return fmt.Sprintf("mongodb://%s:%d", first.Host, first.Port)
	}

	return "mongodb://localhost:27017"
}

// logHealthStatus logs current health status
func (ha *HAManager) logHealthStatus() {
	log.Printf("HA Health Check - %s", ha.status.LastCheck.Format(time.RFC3339))
	
	for host, health := range ha.status.HealthStatus {
		log.Printf("  %s: %s (ping: %v)", host, health.Status, health.PingTime)
	}
	
	log.Printf("  Overall: %t", ha.status.IsHealthy)
}

// GetStatus returns current HA status
func (ha *HAManager) GetStatus() HAStatus {
	return ha.status
}

// GetReplicaSetStatus gets detailed replica set status
func (ha *HAManager) GetReplicaSetStatus() (map[string]interface{}, error) {
	primaryURI := ha.getPrimaryURI()
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(primaryURI))
	if err != nil {
		return nil, err
	}
	defer client.Disconnect(context.Background())

	adminDB := client.Database("admin")
	result := adminDB.RunCommand(context.Background(), bson.M{"replSetGetStatus": 1})

	if result.Err() != nil {
		return nil, result.Err()
	}

	var statusDoc bson.M
	if err := result.Decode(&statusDoc); err != nil {
		return nil, err
	}
	
	return statusDoc, nil
}

// ForceStepDown forces primary to step down
func (ha *HAManager) ForceStepDown() error {
	log.Printf("Forcing primary step down")

	primaryURI := ha.getPrimaryURI()
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(primaryURI))
	if err != nil {
		return err
	}
	defer client.Disconnect(context.Background())

	adminDB := client.Database("admin")
	result := adminDB.RunCommand(context.Background(), bson.M{"replSetStepDown": 1})

	return result.Err()
}

// CreateDefaultHAConfig creates default HA configuration
func CreateDefaultHAConfig() HAConfig {
	return HAConfig{
		ReplicaSetName: "cyberhandsome-rs",
		Members: []ReplicaMember{
			{
				Host:     "mongodb-primary",
				Port:     27017,
				Priority: 100,
				Votes:    1,
				Arbiter:  false,
			},
			{
				Host:     "mongodb-secondary1",
				Port:     27017,
				Priority:  50,
				Votes:    1,
				Arbiter:  false,
			},
			{
				Host:     "mongodb-secondary2",
				Port:     27017,
				Priority:  50,
				Votes:    1,
				Arbiter:  false,
			},
		},
		Arbiter: "mongodb-arbiter:27017",
		HeartbeatTimeout: 2 * time.Second,
		ElectionTimeout: 10 * time.Second,
		HealthCheck: HealthCheckConfig{
			Enabled:          true,
			Interval:         30 * time.Second,
			Timeout:          5 * time.Second,
			FailureThreshold: 3,
		},
	}
}
