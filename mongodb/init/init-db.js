// MongoDB initialization script for Mini EDR
// This script creates the database and initial collections with indexes

// Switch to the mini_edr database
db = db.getSiblingDB('mini_edr');

// Create collections
db.createCollection('logs');
db.createCollection('devices');
db.createCollection('alerts');
db.createCollection('detection_rules');

// Create indexes for better performance

// Logs collection indexes
db.logs.createIndex({ "device_id": 1, "timestamp": -1 });
db.logs.createIndex({ "timestamp": -1 });
db.logs.createIndex({ "log_type": 1 });

// Devices collection indexes
db.devices.createIndex({ "device_id": 1 }, { unique: true });
db.devices.createIndex({ "status": 1 });
db.devices.createIndex({ "last_seen": -1 });

// Alerts collection indexes
db.alerts.createIndex({ "device_id": 1, "timestamp": -1 });
db.alerts.createIndex({ "timestamp": -1 });
db.alerts.createIndex({ "severity": 1 });
db.alerts.createIndex({ "status": 1 });

// Detection rules collection indexes
db.detection_rules.createIndex({ "enabled": 1 });
db.detection_rules.createIndex({ "name": 1 }, { unique: true });

print('Mini EDR database initialized successfully');
print('Collections created: logs, devices, alerts, detection_rules');
print('Indexes created for optimal performance');
