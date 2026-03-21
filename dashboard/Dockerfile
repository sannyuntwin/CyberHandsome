# Enhanced Multi-Stage Dockerfile for CyberHandsome EDR Dashboard
FROM node:18-alpine AS builder

# Set working directory
WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm install --only=production

# Copy source code
COPY . .

# Build the application
RUN npm run build

# Production stage
FROM nginx:alpine

# Install curl for health checks
RUN apk add --no-cache curl

# Copy built application from builder stage
COPY --from=builder /app/build /usr/share/nginx/html

# Copy enhanced nginx configuration
COPY nginx.conf /etc/nginx/nginx.conf

# Create non-root user
RUN addgroup -g 1001 nginx || true && \
    adduser -D -s -H -G nginx -u 1001 nginx || true

# Set ownership
RUN chown -R nginx:nginx /usr/share/nginx/html /var/cache/nginx /var/log/nginx /etc/nginx/conf.d

# Switch to non-root user
USER nginx

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost/ || exit 1

# Expose port
EXPOSE 80

# Labels
LABEL org.opencontainers.image.title="CyberHandsome EDR Dashboard"
LABEL org.opencontainers.image.description="Enhanced React dashboard with real-time alerts, forensics, multi-tenant management, and compliance reporting"
LABEL org.opencontainers.image.version="2.0.0"

# Start nginx
CMD ["nginx", "-g", "daemon off;"]
