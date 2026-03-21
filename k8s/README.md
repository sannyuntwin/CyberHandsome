# CyberHandsome EDR - Kubernetes Deployment Guide

This guide provides comprehensive instructions for deploying the CyberHandsome EDR system on Kubernetes with high availability and enterprise features.

## 🚀 Architecture Overview

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Dashboard    │    │     Backend       │    │   MongoDB       │
│   (React)     │◄──►│   (Go + HA)     │◄──►│  (Replica Set)  │
│                │    │                  │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         ▲                        ▲
         │                        │
         ▼                        ▼
┌─────────────────┐    ┌──────────────────┐
│     Agent      │    │  Monitoring     │
│   (Mobile)     │    │  (Prometheus)    │
│                │    │                  │
└─────────────────┘    └──────────────────┘
```

## 📋 Prerequisites

- **Kubernetes Cluster**: v1.25+ with at least 3 nodes
- **Storage Class**: Fast SSD storage class named `fast-ssd`
- **Load Balancer**: External load balancer support
- **Ingress Controller**: NGINX or Traefik (optional)
- **Monitoring Stack**: Prometheus + Grafana
- **SIEM**: Elasticsearch or Splunk

## 🛠️ Quick Start

### 1. Create Namespace
```bash
kubectl create namespace cyberhandsome
```

### 2. Create Secrets
```bash
# Create TLS certificates
kubectl create secret tls cyberhandsome-tls \
  --cert=tls/server.crt \
  --key=tls/server.key \
  -n cyberhandsome

# Create application secrets
kubectl create secret generic cyberhandsome-secrets \
  --from-literal=mongo-uri="mongodb://admin:password@mongodb-replicaset-0.mongodb-replicaset.cyberhandsome.svc.cluster.local:27017,cyberhandsome-edr" \
  --from-literal=jwt-secret="your-super-secret-jwt-key" \
  --from-literal=mongo-user="admin" \
  --from-literal=mongo-password="your-mongo-password" \
  -n cyberhandsome

# Create MongoDB key file
openssl rand -base64 756 > mongodb-key
kubectl create secret generic mongodb-key \
  --from-file=mongodb-key \
  -n cyberhandsome
```

### 3. Deploy MongoDB Replica Set
```bash
kubectl apply -f mongodb-replicaset.yaml -n cyberhandsome
```

Wait for MongoDB to be ready:
```bash
kubectl wait --for=condition=Ready pod -l app=mongodb -n cyberhandsome --timeout=300s
```

Initialize replica set:
```bash
kubectl apply -f mongodb-replicaset.yaml -n cyberhandsome
```

### 4. Deploy Backend
```bash
kubectl apply -f backend-deployment.yaml -n cyberhandsome
```

### 5. Deploy Monitoring
```bash
kubectl apply -f monitoring/ -n cyberhandsome
```

### 6. Verify Deployment
```bash
kubectl get pods -n cyberhandsome
kubectl get services -n cyberhandsome
kubectl get hpa -n cyberhandsome
```

## 📊 Components

### MongoDB Replica Set
- **3 replicas** for high availability
- **Automatic failover** with primary election
- **Persistent storage** with 10Gi per node
- **Health monitoring** and alerts
- **Backup support** with automated snapshots

### Backend Services
- **3 replicas** with horizontal pod autoscaling
- **Load balancing** with internal service
- **Health checks** and readiness probes
- **Resource limits** and requests
- **Security context** with non-root user

### Monitoring Stack
- **Prometheus** for metrics collection
- **Grafana** for visualization
- **AlertManager** for notifications
- **Custom dashboards** for EDR metrics
- **SLA monitoring** and reporting

## 🔧 Configuration

### Environment Variables
Key configuration for backend deployment:

```yaml
env:
- name: SERVER_HOST
  value: "0.0.0.0"
- name: SERVER_PORT
  value: "8080"
- name: MONGO_URI
  valueFrom:
    secretKeyRef:
      name: cyberhandsome-secrets
      key: mongo-uri
- name: JWT_SECRET
  valueFrom:
    secretKeyRef:
      name: cyberhandsome-secrets
      key: jwt-secret
- name: TLS_ENABLED
  value: "true"
- name: METRICS_ENABLED
  value: "true"
- name: RATE_LIMIT_RPS
  value: "100.0"
- name: DDOS_ENABLED
  value: "true"
```

### Resource Requirements
```yaml
resources:
  requests:
    memory: "256Mi"
    cpu: "250m"
  limits:
    memory: "512Mi"
    cpu: "500m"
```

### Autoscaling
```yaml
minReplicas: 3
maxReplicas: 10
metrics:
- type: Resource
  resource:
    name: cpu
    target:
      type: Utilization
      averageUtilization: 70
```

## 🔒 Security

### Network Policies
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: cyberhandsome-network-policy
spec:
  podSelector:
    matchLabels:
      app: cyberhandsome-backend
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: ingress-nginx
    ports:
    - protocol: TCP
      port: 8080
```

### Pod Security
```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  fsGroup: 1000
  capabilities:
    drop:
    - ALL
```

### RBAC
```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: cyberhandsome
  name: cyberhandsome-role
rules:
- apiGroups: [""]
  resources: ["pods", "services"]
  verbs: ["get", "list", "watch"]
```

## 📈 Monitoring

### Prometheus Configuration
```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: prometheus-config
data:
  prometheus.yml: |
    global:
      scrape_interval: 15s
    scrape_configs:
    - job_name: 'cyberhandsome-backend'
      static_configs:
      - targets: ['cyberhandsome-backend-service:9090']
```

### Grafana Dashboard
- **EDR Overview**: System health and alerts
- **Performance**: Response times and throughput
- **Security**: Authentication and rate limiting
- **Database**: MongoDB metrics and queries
- **ML Model**: Training and prediction metrics

### Alerts
```yaml
groups:
- name: cyberhandsome
  rules:
  - alert: HighErrorRate
    expr: rate(edr_http_requests_total{status=~"5.."}[5m]) > 0.1
    for: 5m
    labels:
      severity: critical
    annotations:
      summary: "High error rate detected"
```

## 🔄 High Availability

### MongoDB HA
- **Primary-Secondary** replication
- **Automatic failover** within 10 seconds
- **Read preference** for load distribution
- **Write concern** for data durability

### Application HA
- **Multi-replica** deployment
- **Pod disruption budgets**
- **Horizontal autoscaling**
- **Health checks** and self-healing

### Data Protection
- **Persistent volumes** with backups
- **Point-in-time recovery**
- **Cross-region replication**
- **Disaster recovery** procedures

## 🚀 Scaling

### Vertical Scaling
```yaml
resources:
  requests:
    memory: "512Mi"
    cpu: "500m"
  limits:
    memory: "1Gi"
    cpu: "1000m"
```

### Horizontal Scaling
```bash
# Manual scaling
kubectl scale deployment cyberhandsome-backend --replicas=5 -n cyberhandsome

# Autoscaling
kubectl patch hpa cyberhandsome-backend-hpa -p '{"spec":{"maxReplicas":20}}' -n cyberhandsome
```

### Database Scaling
```bash
# Add MongoDB replica
kubectl patch statefulset mongodb-replicaset -p '{"spec":{"replicas":4}}' -n cyberhandsome
```

## 📱 Mobile Support

### Mobile Agent Deployment
```bash
# Deploy mobile agent service
kubectl apply -f mobile-agent.yaml -n cyberhandsome
```

### Mobile Monitoring
- **Device health** tracking
- **App security** scanning
- **Network monitoring**
- **Battery optimization**

## 🔧 Troubleshooting

### Common Issues

#### MongoDB Connection Issues
```bash
# Check MongoDB status
kubectl exec -it mongodb-replicaset-0 -n cyberhandsome -- mongo --eval "rs.status()"

# Check network connectivity
kubectl exec -it cyberhandsome-backend-xxx -n cyberhandsome -- nc -zv mongodb-replicaset-0 27017
```

#### Backend Pod Issues
```bash
# Check pod logs
kubectl logs -f cyberhandsome-backend-xxx -n cyberhandsome

# Check pod events
kubectl describe pod cyberhandsome-backend-xxx -n cyberhandsome

# Debug pod
kubectl exec -it cyberhandsome-backend-xxx -n cyberhandsome -- sh
```

#### Performance Issues
```bash
# Check resource usage
kubectl top pods -n cyberhandsome

# Check HPA status
kubectl describe hpa cyberhandsome-backend-hpa -n cyberhandsome
```

### Health Checks
```bash
# Backend health
curl -k https://your-domain/api/public/health

# MongoDB health
kubectl exec -it mongodb-replicaset-0 -n cyberhandsome -- mongo --eval "db.adminCommand('ping')"

# Metrics health
curl http://prometheus-service:9090/-/healthy
```

## 🔄 Updates and Maintenance

### Rolling Updates
```bash
# Update backend image
kubectl set image deployment/cyberhandsome-backend backend=cyberhandsome/backend:2.0.0 -n cyberhandsome

# Monitor rollout
kubectl rollout status deployment/cyberhandsome-backend -n cyberhandsome

# Rollback if needed
kubectl rollout undo deployment/cyberhandsome-backend -n cyberhandsome
```

### Database Maintenance
```bash
# Backup database
kubectl exec -it mongodb-replicaset-0 -n cyberhandsome -- mongodump --out /backup

# Upgrade MongoDB
kubectl patch statefulset mongodb-replicaset -p '{"spec":{"template":{"spec":{"containers":[{"name":"mongodb","image":"mongo:6.1"}]}}}}' -n cyberhandsome
```

## 📊 Performance Tuning

### Backend Optimization
- **Connection pooling** for database
- **Caching** for frequent queries
- **Rate limiting** configuration
- **Memory usage** optimization

### Database Optimization
- **Index creation** for queries
- **Connection limits** tuning
- **Memory allocation** settings
- **Disk I/O** optimization

### Network Optimization
- **Service mesh** implementation
- **Load balancer** configuration
- **DNS resolution** optimization
- **Network policies** tuning

## 🛡️ Security Best Practices

### Kubernetes Security
- **Network policies** for isolation
- **Pod security** standards
- **RBAC** configuration
- **Secret management**

### Application Security
- **TLS encryption** everywhere
- **Input validation** and sanitization
- **Rate limiting** and DDoS protection
- **Audit logging** and monitoring

### Data Protection
- **Encryption at rest** and in transit
- **Access controls** and permissions
- **Data retention** policies
- **Backup encryption**

## 📚 Additional Resources

### Documentation
- [Kubernetes Official Docs](https://kubernetes.io/docs/)
- [MongoDB Replication Guide](https://docs.mongodb.com/manual/replication/)
- [Prometheus Best Practices](https://prometheus.io/docs/practices/)

### Tools
- **kubectl** - Kubernetes CLI
- **helm** - Package manager
- **kustomize** - Configuration management
- **istio** - Service mesh

### Communities
- **Kubernetes Slack**
- **MongoDB Community**
- **Prometheus Users**
- **CyberHandsome Support**

---

**CyberHandsome EDR** - Enterprise-grade endpoint protection on Kubernetes.

*For production deployments, ensure proper security, monitoring, and backup strategies are in place.*
