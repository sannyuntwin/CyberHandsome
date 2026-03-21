# TLS Certificates for CyberHandsome EDR

This directory contains TLS certificates for securing the EDR backend API.

## Development Certificates

For development, you can generate self-signed certificates using the provided script:

```bash
./generate-certs.sh
```

This will create:
- `server.key` - Private key (keep secure!)
- `server.crt` - Self-signed certificate

## Production Certificates

For production deployment, you MUST use certificates from a trusted Certificate Authority. Options include:

1. **Let's Encrypt** (Free, automated)
   ```bash
   certbot certonly --standalone -d your-domain.com
   ```

2. **Commercial CA** (DigiCert, Comodo, etc.)
   - Purchase certificates and install the provided files

3. **Internal CA** (Enterprise environments)
   - Use your organization's internal PKI

## Configuration

Update your `.env` file to use TLS:

```env
TLS_ENABLED=true
TLS_CERT_FILE=./certs/server.crt
TLS_KEY_FILE=./certs/server.key
```

## Security Notes

- **Never commit private keys to version control**
- **Use strong encryption (2048-bit RSA minimum)**
- **Regularly rotate certificates**
- **Monitor certificate expiration**
- **Use HSTS in production**

## Certificate Validation

Test your certificates:

```bash
# Check certificate details
openssl x509 -in server.crt -text -noout

# Verify certificate matches private key
openssl x509 -noout -modulus -in server.crt | openssl md5
openssl rsa -noout -modulus -in server.key | openssl md5
```

## Troubleshooting

### Common Issues

1. **Certificate not trusted**: Add to system trust store or use CA-signed cert
2. **Hostname mismatch**: Ensure CN matches your domain
3. **Expired certificate**: Regenerate or renew certificates
4. **Permission denied**: Check file permissions on private key

### Browser Warnings

With self-signed certificates, browsers will show security warnings. To proceed:
1. Click "Advanced" 
2. Click "Proceed to localhost (unsafe)"
3. Or add the certificate to your browser's trust store

## Automated Renewal

For production, set up automated renewal:

```bash
# Example with Let's Encrypt
0 2 * * * /usr/bin/certbot renew --quiet
```
