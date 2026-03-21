# CyberHandsome EDR - Kubernetes Deployment Guide

## Overview

This guide provides comprehensive instructions for deploying the CyberHandsome EDR system on Kubernetes. The deployment includes all components: backend services, frontend dashboard, database, monitoring, and supporting infrastructure.

## Prerequisites

### Kubernetes Cluster
- Kubernetes version 1.20 or higher
- At least 3 worker nodes with minimum 4 CPU cores and 8GB RAM each
- Persistent storage support (SSD recommended)
- Load balancer or Ingress controller (nginx recommended)

### Required Tools
- kubectl configured for your cluster
- Helm 3.0+ (optional for additional charts)
- Docker or container runtime
- cert-manager for TLS certificates
- Prometheus Operator (optional for enhanced monitoring)

### Storage Classes
Ensure your cluster has the following storage classes:
- `fast-ssd` - For database and application data
- `nfs` - For shared storage (models, quarantine, backups)

## Quick Start

### 1. Clone Repository
```bash
git clone https://github.com/your-org/cyberhandsome.git
cd cyberhandsome/k8s
```

### 2. Create Namespaces
```bash
kubectl apply -f namespace.yaml
```

### 3. Install cert-manager (if not already installed)
```bash
kubectl apply -f https://github.com/jetstack/cert-manager/releases/download/v1.8.0/cert-manager.yaml
```

### 4. Create Secrets
```bash
# Update secrets.yaml with your actual values
kubectl apply -f secrets.yaml
```

### 5. Deploy Core Infrastructure
```bash
# Deploy configuration maps
kubectl apply -f configmap.yaml

# Deploy storage
kubectl apply -f storage.yaml

# Deploy database
kubectl apply -f mongodb-enhanced.yaml

# Wait for MongoDB to be ready
kubectl wait --for=condition=ready pod -l app=mongodb -n cyberhandsome --timeout=300s
```

### 6. Deploy Application Services
```bash
# Deploy backend
kubectl apply -f backend-deployment-enhanced.yaml
kubectl apply -f backend-service.yaml

# Deploy dashboard
kubectl apply -f dashboard-deployment.yaml

# Wait for services to be ready
kubectl wait --for=condition=ready pod -l app=cyberhandsome-backend -n cyberhandsome --timeout=300s
kubectl wait --for=condition=ready pod -l app=cyberhandsome-dashboard -n cyberhandsome --timeout=300s
```

### 7. Deploy Monitoring
```bash
kubectl apply -f monitoring.yaml
```

### 8. Configure Networking
```bash
kubectl apply -f networking.yaml
```

### 9. Setup RBAC and Autoscaling
```bash
kubectl apply -f rbac.yaml
kubectl apply -f autoscaling.yaml
```

### 10. Configure Backup
```bash
kubectl apply -f backup-restore.yaml
```

## Configuration

### Environment Variables

Update `configmap.yaml` with your specific configuration:

#### Database Configuration
- `MONGO_URI`: MongoDB connection string
- `DB_NAME`: Database name

#### Security Configuration
- `JWT_SECRET`: Strong secret for JWT tokens
- `TLS_ENABLED`: Enable/disable TLS
- `TLS_CERT_FILE`: Path to TLS certificate
- `TLS_KEY_FILE`: Path to TLS private key

#### Feature Flags
- `ML_ENABLED`: Enable machine learning detection
- `REALTIME_ALERTS_ENABLED`: Enable real-time alerts
- `THREAT_INTEL_ENABLED`: Enable threat intelligence
- `FORENSICS_ENABLED`: Enable forensics features
- `MULTI_TENANT_ENABLED`: Enable multi-tenancy
- `COMPLIANCE_ENABLED`: Enable compliance reporting

#### External Services
- `VIRUSTOTAL_API_KEY`: VirusTotal API key
- `OTX_API_KEY`: AlienVault OTX API key
- `SENDGRID_API_KEY`: SendGrid API key for notifications

### Secrets

Update `secrets.yaml` with sensitive data:

#### Authentication
- `jwt-secret`: Base64 encoded JWT secret
- `mongodb-username`: MongoDB username
- `mongodb-password`: MongoDB password

#### TLS Certificates
- `tls.crt`: TLS certificate content
- `tls.key`: TLS private key content

#### API Keys
- `virustotal-api-key`: VirusTotal API key
- `otx-api-key`: OTX API key
- `sendgrid-api-key`: SendGrid API key

## Monitoring and Observability

### Prometheus Metrics
The application exposes metrics on port 9090 at `/metrics`. Key metrics include:

- HTTP request counts and latencies
- Database connection pool metrics
- Alert counts by severity
- ML model performance metrics
- System resource usage

### Grafana Dashboards
Access Grafana at `https://monitoring.cyberhandsome.com/grafana` with credentials from secrets.

Pre-configured dashboards:
- Application Performance
- Security Events
- System Health
- Compliance Metrics

### Logging
Logs are collected by Fluent Bit and sent to Elasticsearch for centralized logging.

## High Availability

### Database
- MongoDB deployed as a 3-node replica set
- Automatic failover and data replication
- Persistent storage with backups

### Application
- Backend deployed with 3 replicas minimum
- Horizontal Pod Autoscaling (HPA) enabled
- Pod Disruption Budgets ensure minimum availability
- Rolling updates with zero downtime

### Network
- Load balancing through Ingress
- Network policies for security
- TLS encryption for all traffic

## Security

### Network Policies
- Strict network isolation between components
- Only required ports open
- Database access restricted to application pods

### RBAC
- Service accounts with least privilege
- Role-based access control for Kubernetes resources
- Audit logging enabled

### Secrets Management
- All sensitive data stored in Kubernetes secrets
- Encrypted at rest and in transit
- Regular secret rotation recommended

## Backup and Disaster Recovery

### Automated Backups
- Daily MongoDB backups scheduled via CronJob
- Backups stored in cloud storage (S3 compatible)
- 30-day retention policy

### Manual Restore
Use the provided restore job to recover from backups:

```bash
# Update backup file name in backup-restore.yaml
kubectl create -f backup-restore.yaml
```

### Disaster Recovery Planning
1. Regular backup verification
2. Multi-region deployment for critical workloads
3. Documentation of recovery procedures
4. Regular DR testing

## Scaling

### Horizontal Scaling
- Backend automatically scales based on CPU/memory usage
- Custom metrics for HTTP request rate
- Maximum 10 replicas configured

### Vertical Scaling
- VPA automatically adjusts resource requests/limits
- Regular resource optimization

### Database Scaling
- MongoDB can be scaled horizontally with additional replicas
- Consider sharding for large datasets

## Troubleshooting

### Common Issues

#### Pod Not Starting
```bash
# Check pod status
kubectl get pods -n cyberhandsome

# Check pod logs
kubectl logs -f <pod-name> -n cyberhandsome

# Describe pod for detailed information
kubectl describe pod <pod-name> -n cyberhandsome
```

#### Database Connection Issues
```bash
# Check MongoDB status
kubectl exec -it mongodb-0 -n cyberhandsome -- mongo --eval "db.adminCommand('ismaster')"

# Check network connectivity
kubectl exec -it <backend-pod> -n cyberhandsome -- nslookup mongodb-service
```

#### Certificate Issues
```bash
# Check cert-manager status
kubectl get certificates -n cyberhandsome

# Check certificate events
kubectl describe certificate <cert-name> -n cyberhandsome
```

### Performance Issues

#### High CPU Usage
```bash
# Check resource usage
kubectl top pods -n cyberhandsome

# Check HPA status
kubectl get hpa -n cyberhandsome
```

#### Database Performance
```bash
# Check MongoDB metrics
kubectl exec -it mongodb-0 -n cyberhandsome -- mongo --eval "db.serverStatus()"

# Check slow queries
kubectl exec -it mongodb-0 -n cyberhandsome -- mongo --eval "db.setProfilingLevel(2)"
```

## Maintenance

### Rolling Updates
```bash
# Update backend image
kubectl set image deployment/cyberhandsome-backend backend=cyberhandsome/backend:v1.1.0 -n cyberhandsome

# Update dashboard image
kubectl set image deployment/cyberhandsome-dashboard dashboard=cyberhandsome/dashboard:v1.1.0 -n cyberhandsome

# Monitor rollout status
kubectl rollout status deployment/cyberhandsome-backend -n cyberhandsome
```

### Configuration Updates
```bash
# Update configmap
kubectl apply -f configmap.yaml

# Restart pods to pick up changes
kubectl rollout restart deployment/cyberhandsome-backend -n cyberhandsome
```

### Certificate Renewal
Certificates are automatically renewed by cert-manager. Monitor renewal status:

```bash
kubectl get certificates -n cyberhandsome
```

## Production Best Practices

1. **Resource Limits**: Always set resource requests and limits
2. **Health Checks**: Implement proper liveness and readiness probes
3. **Security**: Regular security scanning and updates
4. **Monitoring**: Comprehensive monitoring and alerting
5. **Backup**: Regular backup testing and verification
6. **Documentation**: Keep documentation up to date
7. **Testing**: Deploy to staging before production
8. **Capacity Planning**: Monitor resource usage and plan for growth

## Support

For deployment issues:
1. Check the troubleshooting section
2. Review pod logs and events
3. Verify configuration against requirements
4. Check cluster resource availability

For application issues:
1. Review application logs
2. Check database connectivity
3. Verify external service availability
4. Monitor system metrics

## License

This deployment configuration is part of the CyberHandsome EDR system. See the main repository for licensing information.
