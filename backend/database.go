package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Database handles MongoDB operations
type Database struct {
	client         *mongo.Client
	database       *mongo.Database
	logsCollection *mongo.Collection
	devicesCollection *mongo.Collection
	alertsCollection *mongo.Collection
	rulesCollection *mongo.Collection
}

// NewDatabase creates a new database connection
func NewDatabase(uri, dbName string) (*Database, error) {
	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Connect to MongoDB
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to MongoDB: %v", err)
	}

	// Ping the database to verify connection
	err = client.Ping(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to ping MongoDB: %v", err)
	}

	database := client.Database(dbName)

	return &Database{
		client:           client,
		database:         database,
		logsCollection:   database.Collection("logs"),
		devicesCollection: database.Collection("devices"),
		alertsCollection: database.Collection("alerts"),
		rulesCollection: database.Collection("detection_rules"),
	}, nil
}

// Close closes the database connection
func (db *Database) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return db.client.Disconnect(ctx)
}

// InsertLog inserts a log entry into the database
func (db *Database) InsertLog(logEntry LogEntry) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Generate ID if not present
	if logEntry.ID == "" {
		logEntry.ID = primitive.NewObjectID().Hex()
	}

	_, err := db.logsCollection.InsertOne(ctx, logEntry)
	if err != nil {
		return fmt.Errorf("failed to insert log: %v", err)
	}

	// Update device last seen
	go db.updateDeviceLastSeen(logEntry.DeviceID)

	return nil
}

// GetLogs retrieves logs from the database
func (db *Database) GetLogs(deviceID string, limit int64) ([]LogEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filter := bson.M{}
	if deviceID != "" {
		filter["device_id"] = deviceID
	}

	opts := options.Find()
	opts.SetSort(bson.D{{Key: "timestamp", Value: -1}})
	if limit > 0 {
		opts.SetLimit(limit)
	}

	cursor, err := db.logsCollection.Find(ctx, filter, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to get logs: %v", err)
	}
	defer cursor.Close(ctx)

	var logs []LogEntry
	if err = cursor.All(ctx, &logs); err != nil {
		return nil, fmt.Errorf("failed to decode logs: %v", err)
	}

	return logs, nil
}

// UpsertDevice updates or inserts a device
func (db *Database) UpsertDevice(device Device) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filter := bson.M{"device_id": device.DeviceID}
	update := bson.M{
		"$set": device,
		"$setOnInsert": bson.M{
			"created_at": time.Now(),
		},
	}

	opts := options.Update().SetUpsert(true)
	_, err := db.devicesCollection.UpdateOne(ctx, filter, update, opts)
	if err != nil {
		return fmt.Errorf("failed to upsert device: %v", err)
	}

	return nil
}

// updateDeviceLastSeen updates the last seen time for a device
func (db *Database) updateDeviceLastSeen(deviceID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filter := bson.M{"device_id": deviceID}
	update := bson.M{
		"$set": bson.M{
			"last_seen":  time.Now(),
			"status":     "online",
			"updated_at": time.Now(),
		},
	}

	_, err := db.devicesCollection.UpdateOne(ctx, filter, update)
	if err != nil {
		log.Printf("Failed to update device last seen: %v", err)
	}
}

// GetDevices retrieves all devices
func (db *Database) GetDevices() ([]Device, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cursor, err := db.devicesCollection.Find(ctx, bson.M{})
	if err != nil {
		return nil, fmt.Errorf("failed to get devices: %v", err)
	}
	defer cursor.Close(ctx)

	var devices []Device
	if err = cursor.All(ctx, &devices); err != nil {
		return nil, fmt.Errorf("failed to decode devices: %v", err)
	}

	return devices, nil
}

// InsertAlert inserts an alert into the database
func (db *Database) InsertAlert(alert Alert) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if alert.ID == "" {
		alert.ID = primitive.NewObjectID().Hex()
	}

	_, err := db.alertsCollection.InsertOne(ctx, alert)
	if err != nil {
		return fmt.Errorf("failed to insert alert: %v", err)
	}

	return nil
}

// GetAlerts retrieves alerts from the database
func (db *Database) GetAlerts(deviceID string, limit int64) ([]Alert, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filter := bson.M{}
	if deviceID != "" {
		filter["device_id"] = deviceID
	}

	opts := options.Find()
	opts.SetSort(bson.D{{Key: "timestamp", Value: -1}})
	if limit > 0 {
		opts.SetLimit(limit)
	}

	cursor, err := db.alertsCollection.Find(ctx, filter, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to get alerts: %v", err)
	}
	defer cursor.Close(ctx)

	var alerts []Alert
	if err = cursor.All(ctx, &alerts); err != nil {
		return nil, fmt.Errorf("failed to decode alerts: %v", err)
	}

	return alerts, nil
}

// GetDetectionRules retrieves all detection rules
func (db *Database) GetDetectionRules() ([]DetectionRule, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filter := bson.M{"enabled": true}

	cursor, err := db.rulesCollection.Find(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to get detection rules: %v", err)
	}
	defer cursor.Close(ctx)

	var rules []DetectionRule
	if err = cursor.All(ctx, &rules); err != nil {
		return nil, fmt.Errorf("failed to decode detection rules: %v", err)
	}

	return rules, nil
}

// InitializeDefaultRules creates default detection rules
func (db *Database) InitializeDefaultRules() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Check if rules already exist
	count, err := db.rulesCollection.CountDocuments(ctx, bson.M{})
	if err != nil {
		return fmt.Errorf("failed to count rules: %v", err)
	}

	if count > 0 {
		return nil // Rules already exist
	}

	// Default detection rules
	defaultRules := []DetectionRule{
		{
			Name:        "Suspicious Process Name",
			Description: "Detects processes with suspicious names",
			Severity:    "medium",
			Enabled:     true,
			ProcessNameContains: "hack|crack|keylog|malware|trojan",
		},
		{
			Name:        "High CPU Usage",
			Description: "Detects processes with unusually high CPU usage",
			Severity:    "low",
			Enabled:     true,
			CPUThreshold: 90.0,
		},
		{
			Name:        "High Memory Usage",
			Description: "Detects processes with unusually high memory usage",
			Severity:    "low",
			Enabled:     true,
			MemoryThreshold: 90.0,
		},
		{
			Name:        "PowerShell Suspicious Commands",
			Description: "Detects suspicious PowerShell command lines",
			Severity:    "high",
			Enabled:     true,
			ProcessName: "powershell.exe",
			CmdLineContains: "Invoke-Expression|IEX|DownloadString|EncodedCommand",
		},
		{
			Name:        "Command Prompt Suspicious Activity",
			Description: "Detects suspicious command prompt activity",
			Severity:    "medium",
			Enabled:     true,
			ProcessName: "cmd.exe",
			CmdLineContains: "net user|net localgroup|whoami|systeminfo",
		},
	}

	for _, rule := range defaultRules {
		rule.ID = primitive.NewObjectID().Hex()
		_, err := db.rulesCollection.InsertOne(ctx, rule)
		if err != nil {
			return fmt.Errorf("failed to insert default rule: %v", err)
		}
	}

	log.Println("Default detection rules initialized")
	return nil
}
