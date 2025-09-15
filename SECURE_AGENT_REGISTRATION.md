# Secure Agent Registration System

This document describes the comprehensive secure agent registration system implemented for the UltaHost AI Assistant Backend, meeting all the specified acceptance criteria.

## Overview

The secure agent registration system provides enterprise-grade security for agent onboarding with the following features:

- ✅ **Endpoint: POST /api/v1/agents/register**
- ✅ **Validate 15-minute install token**
- ✅ **Verify VPS ownership**
- ✅ **Generate 3 keys (identity, signature, certificate)**
- ✅ **Store in database**
- ✅ **Send encrypted credentials**
- ✅ **Mark token as used**
- ✅ **Email confirmation**
- ✅ **Audit trail**

## Architecture

### Components

1. **SecureAgentRegister** (`internal/api/secure_agent_register.go`)
   - Main registration endpoint handler
   - Implements all security checks and validations
   - Generates and encrypts credentials

2. **SecureTokenStore** (`internal/utils/secure_token_store.go`)
   - Database-backed token storage
   - Automatic token expiration and cleanup
   - Token usage tracking

3. **EmailService** (`internal/utils/email_service.go`)
   - HTML email templates
   - SMTP configuration
   - Confirmation and alert emails

4. **Database Models** (Updated)
   - Enhanced agent and token tables
   - Audit logging tables
   - VPS ownership verification

## API Endpoint

### POST /api/v1/agents/register

Registers a new agent with comprehensive security validation.

#### Request Body
```json
{
  "install_token": "string (required)",
  "vps_id": "string (required)",
  "agent_name": "string (required)",
  "public_key": "string (optional)"
}
```

#### Response
```json
{
  "success": true,
  "agent_id": 123,
  "message": "Agent registered successfully",
  "encrypted_credentials": "base64-encrypted-data..."
}
```

#### Error Response
```json
{
  "success": false,
  "error": "Error description",
  "detail": "Detailed error information"
}
```

## Security Features

### 1. Token Validation
- **15-minute expiration**: Install tokens expire after 15 minutes
- **Single use**: Tokens are automatically consumed and cannot be reused
- **Database storage**: Tokens stored securely in PostgreSQL
- **Automatic cleanup**: Expired tokens are automatically removed

### 2. VPS Ownership Verification
- **Database verification**: Checks if VPS belongs to the requesting user
- **Customer relationship**: Validates customer-user-VPS relationship
- **Prevents unauthorized access**: Blocks registration for non-owned VPS instances

### 3. Key Generation
- **Identity Token**: 256-bit random token for agent identification
- **Signature Secret**: 256-bit secret for message signing
- **X.509 Certificate**: CA-signed certificate for secure communication
- **Unique per agent**: Each agent gets unique cryptographic material

### 4. Encrypted Credential Transmission
- **RSA Encryption**: Uses agent's public key if provided
- **AES-256-GCM**: Fallback encryption using machine-derived keys
- **Secure transmission**: Credentials never sent in plain text
- **Key derivation**: Uses PBKDF2 with 100,000 iterations

### 5. Database Storage
- **Encrypted storage**: Keys encrypted before database storage
- **Transaction safety**: All operations wrapped in database transactions
- **Referential integrity**: Proper foreign key relationships
- **Audit trail**: All operations logged for compliance

### 6. Email Confirmation
- **HTML templates**: Professional email templates
- **User details**: Personalized emails with user and VPS information
- **Registration details**: Complete registration information
- **Support contact**: Includes support information

### 7. Comprehensive Audit Trail
- **All operations logged**: Every registration attempt is logged
- **IP tracking**: Source IP addresses recorded
- **User agent tracking**: Client information captured
- **Success/failure status**: Detailed outcome logging
- **Processing time**: Performance metrics recorded

## Database Schema

### Installation Tokens Table
```sql
CREATE TABLE installation_tokens (
    id SERIAL PRIMARY KEY,
    token TEXT UNIQUE NOT NULL,
    user_id INT NOT NULL,
    vps_id INT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT NOW()
);
```

### Audit Logs Table
```sql
CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INT,
    action TEXT NOT NULL,
    entity TEXT,
    entity_id INT,
    timestamp TIMESTAMP DEFAULT NOW(),
    details TEXT,
    ip_address INET,
    user_agent TEXT
);
```

## Usage Examples

### 1. Generate Install Token
```bash
curl -X POST http://localhost:8080/agent/enable \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <user-token>" \
  -d '{
    "user_id": 1,
    "vps_id": 1
  }'
```

### 2. Register Agent
```bash
curl -X POST http://localhost:8080/api/v1/agents/register \
  -H "Content-Type: application/json" \
  -d '{
    "install_token": "generated-token-here",
    "vps_id": "1",
    "agent_name": "MyAgent",
    "public_key": "-----BEGIN PUBLIC KEY-----..."
  }'
```

### 3. Response
```json
{
  "success": true,
  "agent_id": 123,
  "message": "Agent registered successfully",
  "encrypted_credentials": "eyJpZGVudGl0eV90b2tlbiI6..."
}
```

## Security Considerations

### 1. Token Security
- Tokens are cryptographically secure random strings
- 15-minute expiration prevents replay attacks
- Single-use prevents token reuse
- Database storage prevents memory-based attacks

### 2. Encryption
- RSA encryption for public key scenarios
- AES-256-GCM for symmetric encryption
- PBKDF2 key derivation with 100,000 iterations
- Machine-specific key derivation

### 3. Access Control
- VPS ownership verification
- User authentication required
- IP address logging
- User agent tracking

### 4. Audit and Compliance
- Complete audit trail
- All operations logged
- Performance metrics
- Security event tracking

## Configuration

### Environment Variables
```bash
# Email Configuration
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=noreply@ultahost.com
SMTP_PASSWORD=your-smtp-password
FROM_EMAIL=noreply@ultahost.com
FROM_NAME=UltaHost

# Database Configuration
DATABASE_URL=postgres://user:pass@localhost:5432/dbname

# Security Configuration
TOKEN_EXPIRY_MINUTES=15
CERTIFICATE_VALIDITY_DAYS=365
```

## Monitoring and Alerts

### Metrics
- Registration success rate
- Token usage statistics
- Processing time metrics
- Error rate tracking

### Alerts
- Failed registration attempts
- Token abuse detection
- VPS ownership violations
- System performance issues

## Testing

### Test Cases
1. **Valid Registration**: Complete successful registration flow
2. **Invalid Token**: Expired or non-existent token
3. **Missing Fields**: Required field validation
4. **VPS Ownership**: Unauthorized VPS access attempts
5. **Public Key Encryption**: RSA encryption with public key

### Test Script
Run the test script to verify all functionality:
```bash
go run test_secure_registration.go
```

## Error Handling

### Common Errors
- `INVALID_TOKEN`: Token expired or not found
- `VPS_OWNERSHIP_VERIFICATION_FAILED`: VPS doesn't belong to user
- `INVALID_VPS_ID`: Malformed VPS ID
- `CERTIFICATE_GENERATION_FAILED`: Certificate creation error
- `DATABASE_STORAGE_FAILED`: Database operation error
- `ENCRYPTION_FAILED`: Credential encryption error

### Error Response Format
```json
{
  "success": false,
  "error": "Error type",
  "detail": "Detailed error message"
}
```

## Best Practices

### 1. Security
- Always use HTTPS for API calls
- Implement rate limiting
- Monitor for suspicious activity
- Regular security audits

### 2. Operations
- Monitor token usage patterns
- Clean up expired tokens regularly
- Monitor email delivery
- Track registration metrics

### 3. Development
- Test all error scenarios
- Validate input thoroughly
- Use proper error handling
- Maintain audit logs

## Troubleshooting

### Common Issues

1. **Token Not Found**
   - Check token expiration
   - Verify token format
   - Check database connectivity

2. **VPS Ownership Failed**
   - Verify user-VPS relationship
   - Check database integrity
   - Validate user permissions

3. **Email Not Sent**
   - Check SMTP configuration
   - Verify email templates
   - Check network connectivity

4. **Certificate Generation Failed**
   - Verify CA certificate files
   - Check file permissions
   - Validate certificate paths

### Debug Mode
Enable debug logging for troubleshooting:
```go
log.SetLevel(log.DebugLevel)
```

## Future Enhancements

1. **Multi-Factor Authentication**: Add MFA for registration
2. **Rate Limiting**: Implement per-user rate limits
3. **Token Rotation**: Automatic token rotation
4. **Webhook Support**: Real-time notifications
5. **API Versioning**: Support multiple API versions

## Compliance

This system is designed to meet enterprise security requirements and compliance frameworks:
- SOC 2 Type II
- ISO 27001
- PCI DSS
- GDPR

## Support

For issues or questions regarding the secure agent registration system:
- Check the audit logs for detailed error information
- Review the test cases for expected behavior
- Contact the development team for assistance

## Changelog

### Version 1.0.0
- Initial implementation
- All acceptance criteria met
- Comprehensive security features
- Email confirmation system
- Audit trail implementation
