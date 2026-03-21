# CyberHandsome EDR - Docker Deployment Guide

This guide explains how to deploy the CyberHandsome EDR system using Docker and Docker Compose.

## Prerequisites

- Docker 20.10+
- Docker Compose 2.0+
- At least 2GB RAM available
- 5GB free disk space

## Quick Start

### 1. Clone and Build
```bash
# Clone the repository (if not already done)
git clone <repository-url>
cd mini-edr

# Build and start all services
docker-compose up -d
```

### 2. Verify Deployment
```bash
# Check service status
docker-compose ps

# View logs
docker-compose logs -f

# Check health status
docker-compose exec backend wget -qO- http://localhost:8080/api/health
```

### 3. Access Services

- **Dashboard**: http://localhost:3000
- **Backend API**: http://localhost:8080
- **MongoDB**: localhost:27017

## Services

### MongoDB Database
- **Container**: `mini-edr-mongodb`
- **Port**: 27017
- **Credentials**: 
  - Username: `edradmin`
  - Password: `edrpassword123`
  - Database: `mini_edr`

### Backend API
- **Container**: `mini-edr-backend`
- **Port**: 8080
- **Health Check**: `/api/health`
- **Environment Variables**:
  - `MONGO_URI`: MongoDB connection string
  - `DB_NAME`: Database name
  - `PORT`: Service port

### React Dashboard
- **Container**: `mini-edr-dashboard`
- **Port**: 3000
- **Health Check**: `/health`
- **Nginx Configuration**: Includes API proxy to backend

### Example Agent (Testing Only)
- **Container**: `mini-edr-agent-example`
- **Profile**: `testing`
- **Environment Variables**:
  - `BACKEND_URL`: Backend API URL
  - `DEVICE_ID`: Unique device identifier

## Docker Compose Commands

### Basic Operations
```bash
# Start all services
docker-compose up -d

# Start with example agent
docker-compose --profile testing up -d

# Stop all services
docker-compose down

# Stop and remove volumes
docker-compose down -v

# Rebuild and start
docker-compose up -d --build
```

### Logs and Monitoring
```bash
# View all logs
docker-compose logs -f

# View specific service logs
docker-compose logs -f backend
docker-compose logs -f dashboard
docker-compose logs -f mongodb

# View last 100 lines
docker-compose logs --tail=100
```

### Service Management
```bash
# Restart specific service
docker-compose restart backend

# Scale services (if needed)
docker-compose up -d --scale backend=2

# Execute commands in container
docker-compose exec backend sh
docker-compose exec mongodb mongosh
```

## Configuration

### Environment Variables
Create a `.env` file to customize configuration:

```bash
# MongoDB
MONGO_ROOT_USERNAME=edradmin
MONGO_ROOT_PASSWORD=your_secure_password
MONGO_INITDB_DATABASE=mini_edr

# Backend
BACKEND_PORT=8080
DB_NAME=mini_edr

# Dashboard
DASHBOARD_PORT=3000
```

### Custom Networks
The system uses a custom bridge network `edr-network` with subnet `172.20.0.0/16`.

### Volume Management
- MongoDB data: `mongodb_data` volume
- Persistent storage ensures data survives container restarts

## Production Considerations

### Security
1. **Change Default Passwords**: Update MongoDB credentials
2. **Network Isolation**: Use custom networks and firewall rules
3. **SSL/TLS**: Configure HTTPS for production
4. **Resource Limits**: Set memory and CPU limits

### Performance
1. **Resource Allocation**: Ensure adequate RAM for MongoDB
2. **Monitoring**: Use Docker health checks and monitoring tools
3. **Backup Strategy**: Implement MongoDB backup procedures

### Scaling
1. **Load Balancing**: Use nginx or HAProxy for backend scaling
2. **Database Scaling**: Consider MongoDB replica sets
3. **Agent Distribution**: Deploy agents on actual endpoints

## Troubleshooting

### Common Issues

1. **Port Conflicts**:
   ```bash
   # Check port usage
   netstat -tulpn | grep :8080
   
   # Change ports in docker-compose.yml
   ```

2. **Permission Issues**:
   ```bash
   # Fix volume permissions
   sudo chown -R 1001:1001 ./mongodb_data
   ```

3. **Memory Issues**:
   ```bash
   # Check container resource usage
   docker stats
   
   # Increase Docker memory allocation
   ```

### Health Checks
```bash
# Check individual service health
docker-compose exec backend wget -qO- http://localhost:8080/api/health
docker-compose exec dashboard wget -qO- http://localhost/health

# Check MongoDB connection
docker-compose exec mongodb mongosh --eval "db.adminCommand('ismaster')"
```

### Log Analysis
```bash
# Backend errors
docker-compose logs backend | grep ERROR

# MongoDB issues
docker-compose logs mongodb | grep -i "error\|warning"

# Nginx issues
docker-compose logs dashboard | grep -i "error\|warn"
```

## Development

### Local Development
```bash
# Run only database
docker-compose up -d mongodb

# Run backend locally
cd backend && go run .

# Run dashboard locally
cd dashboard && npm start
```

### Testing
```bash
# Run with example agent
docker-compose --profile testing up -d

# Test agent connectivity
docker-compose logs agent-example
```

## Maintenance

### Updates
```bash
# Pull latest images
docker-compose pull

# Rebuild with latest code
docker-compose up -d --build
```

### Cleanup
```bash
# Remove unused images
docker image prune -f

# Remove unused volumes (careful!)
docker volume prune -f
```
