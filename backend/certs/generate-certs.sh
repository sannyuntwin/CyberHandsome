#!/bin/bash

# CyberHandsome EDR - TLS Certificate Generation Script
# This script generates self-signed certificates for development
# For production, use certificates from a trusted CA

set -e

CERT_DIR="$(dirname "$0")"
mkdir -p "$CERT_DIR"

echo "Generating TLS certificates for CyberHandsome EDR..."

# Generate private key
openssl genrsa -out "$CERT_DIR/server.key" 2048

# Generate certificate signing request
openssl req -new -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" -subj "/C=US/ST=CA/L=San Francisco/O=CyberHandsome/OU=EDR/CN=localhost"

# Generate self-signed certificate
openssl x509 -req -days 365 -in "$CERT_DIR/server.csr" -signkey "$CERT_DIR/server.key" -out "$CERT_DIR/server.crt"

# Clean up CSR
rm "$CERT_DIR/server.csr"

# Set appropriate permissions
chmod 600 "$CERT_DIR/server.key"
chmod 644 "$CERT_DIR/server.crt"

echo "TLS certificates generated successfully:"
echo "  Private key: $CERT_DIR/server.key"
echo "  Certificate: $CERT_DIR/server.crt"
echo ""
echo "WARNING: These are self-signed certificates for development only!"
echo "For production, use certificates from a trusted Certificate Authority."
