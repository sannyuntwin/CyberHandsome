# Mini EDR System

A simple Endpoint Detection and Response (EDR) system similar to SentinelOne, built with Go, MongoDB, and React.

## Project Structure

```
mini-edr/
├── agent/          # Go agent that runs on endpoints
├── backend/        # Go backend with REST API
├── dashboard/      # React dashboard
└── README.md
```

## Components

### 1. Agent (Go)
- Collects running processes using gopsutil
- Detects new processes by comparing with known processes
- Sends logs to backend every 5 seconds
- Tracks process creation, CPU/memory usage

### 2. Backend (Go + MongoDB)
- REST API to receive agent logs
- Stores logs in MongoDB
- Rule-based suspicious activity detection
- Device management

### 3. Dashboard (React)
- Displays logs and alerts
- Shows connected devices
- Real-time monitoring interface

## Getting Started

### Prerequisites
- Go 1.21+
- MongoDB
- Node.js and npm
- Git

### Step 1: Agent
The agent code is complete in `agent/main.go`. It:
- Scans all running processes
- Detects new processes
- Sends logs to backend every 5 seconds
- Handles process lifecycle tracking

### Next Steps
1. Start the backend API server
2. Set up MongoDB database
3. Create the React dashboard
4. Test the complete system

## How It Works

1. **Agent Discovery**: Agent scans system processes every 5 seconds
2. **Change Detection**: Compares current processes with known baseline
3. **Log Transmission**: Sends new process data to backend
4. **Storage**: Backend stores logs in MongoDB
5. **Analysis**: Rule-based detection identifies suspicious activity
6. **Visualization**: Dashboard displays alerts and system status

## Security Features

- Process monitoring and tracking
- New process detection
- Resource usage monitoring
- Centralized logging
- Rule-based threat detection
