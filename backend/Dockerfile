# Enhanced Multi-Stage Dockerfile for CyberHandsome EDR Backend
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata curl libpcap-dev gcc musl-dev

WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the application with enhanced features
RUN go build \
    -ldflags='-w -s' \
    -o cyberhandsome-backend \
    .

# Final stage
FROM alpine:latest

# Install runtime dependencies
RUN apk --no-cache add ca-certificates tzdata curl libpcap \
    && rm -rf /var/cache/apk/*

# Create non-root user
RUN addgroup -g 1001 cyberhandsome && \
    adduser -D -s -H -G cyberhandsome -u 1001 cyberhandsome

# Set timezone
ENV TZ=UTC

WORKDIR /app

# Copy binary from builder stage
COPY --from=builder /app/cyberhandsome-backend .

# Create required directories
RUN mkdir -p /app/models /app/yara_rules /app/logs /var/lib/cyberhandsome/quarantine /etc/ssl/certs

# Copy YARA rules
COPY --chown=cyberhandsome:cyberhandsome ./yara_rules /app/yara_rules/

# Set ownership
RUN chown -R cyberhandsome:cyberhandsome /app /var/lib/cyberhandsome

# Switch to non-root user
USER cyberhandsome

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/api/public/health || exit 1

# Expose ports
EXPOSE 8080 9090

# Labels for better organization
LABEL org.opencontainers.image.title="CyberHandsome EDR Backend"
LABEL org.opencontainers.image.description="Enhanced EDR backend with real-time alerts, forensics, multi-tenant support, and compliance reporting"
LABEL org.opencontainers.image.version="2.0.0"
LABEL org.opencontainers.image.source="https://github.com/your-org/cyberhandsome"

# Run the application
CMD ["./cyberhandsome-backend"]
