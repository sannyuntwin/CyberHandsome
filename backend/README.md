# EDR Backend

Go backend server for the Mini EDR system with REST API and MongoDB integration.

## Features

- **REST API**: Receives logs from agents and serves dashboard data
- **MongoDB Integration**: Stores logs, devices, alerts, and detection rules
- **Security Detection**: Rule-based suspicious activity detection
- **Device Management**: Tracks endpoint devices and their status
- **Alert System**: Generates and manages security alerts

## API Endpoints

### Logs
- `POST /api/logs` - Receive logs from agents
- `GET /api/logs?device_id=<id>` - Get logs (optional device filter)

### Devices
- `GET /api/devices` - Get all registered devices
- `POST /api/devices` - Register/update device

### Alerts
- `GET /api/alerts?device_id=<id>` - Get alerts (optional device filter)
- `PUT /api/alerts/:id/status` - Update alert status

### Rules
- `GET /api/rules` - Get detection rules
- `POST /api/rules` - Create new detection rule

### Health
- `GET /api/health` - Server health check

## Detection Rules

The system includes built-in detection rules:

1. **Suspicious Process Names** - Detects processes with suspicious names
2. **High CPU Usage** - Flags processes using >90% CPU
3. **High Memory Usage** - Flags processes using >90% memory
4. **PowerShell Suspicious Commands** - Detects dangerous PowerShell commands
5. **Command Prompt Suspicious Activity** - Detects suspicious cmd.exe usage

## Getting Started

### Prerequisites
- Go 1.21+
- MongoDB running on localhost:27017

### Installation
```bash
cd backend
go mod tidy
go run .
```

### Environment Variables
- `MONGO_URI` - MongoDB connection string (default: mongodb://localhost:27017)
- `DB_NAME` - Database name (default: mini_edr)
- `PORT` - Server port (default: 8080)

### Running
```bash
# Start MongoDB
mongod

# Start the backend server
go run .
```

The server will start on http://localhost:8080 and automatically:
- Connect to MongoDB
- Initialize default detection rules
- Start accepting agent connections
- Serve API endpoints for the dashboard

## Database Schema

### Logs Collection
```json
{
  "device_id": "device-hostname",
  "processes": [...],
  "timestamp": "2024-01-01T12:00:00Z",
  "log_type": "new_process"
}
```

### Devices Collection
```json
{
  "device_id": "device-hostname",
  "hostname": "hostname",
  "ip_address": "192.168.1.100",
  "status": "online",
  "last_seen": "2024-01-01T12:00:00Z"
}
```

### Alerts Collection
```json
{
  "device_id": "device-hostname",
  "rule_name": "Suspicious Process Name",
  "severity": "medium",
  "description": "Process name contains suspicious pattern",
  "status": "open"
}
```
