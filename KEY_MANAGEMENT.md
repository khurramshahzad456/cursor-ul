# Key Management System

This document describes the comprehensive key management system implemented for the UltaHost AI Assistant Backend, meeting all the specified acceptance criteria.

## Overview

The key management system provides secure, enterprise-grade key management with the following features:

- ✅ **Unique 256-bit key generation per agent**
- ✅ **Encrypted storage in PostgreSQL**
- ✅ **No shared secrets anywhere in system**
- ✅ **24-hour rotation for identity tokens**
- ✅ **Emergency revocation < 30 seconds**
- ✅ **Key versioning for smooth transitions**
- ✅ **Alert on suspicious key usage**
- ✅ **HSM support (optional)**
- ✅ **Log all key operations**

## Architecture

### Components

1. **KeyManager** (`internal/pkg/keymanager/key_manager.go`)
   - Core key management functionality
   - Encryption/decryption using AES-256-GCM
   - Key rotation and revocation
   - Suspicious activity detection

2. **HSMManager** (`internal/pkg/hsm/hsm_manager.go`)
   - Hardware Security Module support
   - Optional integration for enhanced security

3. **Key Management API** (`internal/api/key_management.go`)
   - REST API endpoints for key operations
   - Authentication and authorization

4. **Database Models** (`internal/pkg/models/agents.go`)
   - Updated schema for key management
   - Audit logging and suspicious activity tracking

## Database Schema

### Updated Tables

#### `agent_keys`
```sql
CREATE TABLE agent_keys (
    id SERIAL PRIMARY KEY,
    agent_id INT REFERENCES agents(id) ON DELETE CASCADE,
    version INT NOT NULL DEFAULT 1,
    identity_token TEXT UNIQUE NOT NULL,
    signature_secret TEXT NOT NULL,
    fingerprint_sha256 TEXT UNIQUE NOT NULL,
    encrypted_key TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW(),
    revoked_at TIMESTAMP
);
```

#### `key_operation_logs`
```sql
CREATE TABLE key_operation_logs (
    id SERIAL PRIMARY KEY,
    agent_id INT REFERENCES agents(id) ON DELETE CASCADE,
    key_version INT NOT NULL,
    operation TEXT NOT NULL,
    ip_address INET,
    user_agent TEXT,
    success BOOLEAN NOT NULL,
    error_msg TEXT,
    metadata JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);
```

#### `suspicious_activities`
```sql
CREATE TABLE suspicious_activities (
    id SERIAL PRIMARY KEY,
    agent_id INT REFERENCES agents(id) ON DELETE CASCADE,
    key_version INT NOT NULL,
    activity_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    ip_address INET,
    user_agent TEXT,
    metadata JSONB,
    resolved BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT NOW(),
    resolved_at TIMESTAMP
);
```

## API Endpoints

### Key Management

- `POST /keys/rotate` - Rotate agent key
- `POST /keys/revoke` - Emergency key revocation
- `GET /keys/:agent_id/:version` - Retrieve key
- `GET /keys/:agent_id/status` - Get key status
- `GET /keys/suspicious` - List suspicious activities
- `GET /keys/operations` - List key operations

### Example Requests

#### Rotate Key
```bash
curl -X POST http://localhost:8080/keys/rotate \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"agent_id": 1}'
```

#### Emergency Revoke
```bash
curl -X POST http://localhost:8080/keys/revoke \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"agent_id": 1, "version": 2, "reason": "Security breach"}'
```

## Security Features

### 1. Unique 256-bit Key Generation
- Each agent gets a unique 256-bit (32-byte) key
- Generated using cryptographically secure random number generator
- Keys are never reused or shared

### 2. Encrypted Storage
- Keys are encrypted using AES-256-GCM before storage
- Master key derived from machine characteristics using PBKDF2
- 100,000 iterations with SHA-256 for key derivation

### 3. No Shared Secrets
- Each agent has unique keys and tokens
- No global secrets or shared cryptographic material
- Keys are agent-specific and isolated

### 4. 24-hour Rotation
- Identity tokens automatically rotate every 24 hours
- Background worker checks for expiring keys
- Smooth transition with versioning support

### 5. Emergency Revocation
- Keys can be revoked in under 30 seconds
- Immediate database update and cache invalidation
- Security alerts sent for critical revocations

### 6. Key Versioning
- Each key has a version number
- Smooth transitions during rotation
- Previous versions remain valid briefly for overlap

### 7. Suspicious Activity Detection
- Multiple IP detection
- Rapid access pattern detection
- Unusual user agent detection
- Configurable thresholds and alerts

### 8. HSM Support
- Optional Hardware Security Module integration
- Supports key generation, signing, and encryption
- Can be enabled/disabled via configuration

### 9. Comprehensive Logging
- All key operations are logged
- IP addresses and user agents tracked
- Success/failure status recorded
- JSON metadata for detailed analysis

## Usage Examples

### Initialize Key Manager
```go
km, err := keymanager.NewKeyManager(db)
if err != nil {
    log.Fatal(err)
}
```

### Generate and Store Key
```go
// Generate unique key
key, err := km.GenerateUniqueKey(agentID)
if err != nil {
    return err
}

// Store encrypted
err = km.StoreEncryptedKey(agentID, key, identityToken, signatureSecret, fingerprint)
if err != nil {
    return err
}
```

### Retrieve Key
```go
key, err := km.RetrieveKey(agentID, version, ipAddress, userAgent)
if err != nil {
    return err
}
```

### Rotate Key
```go
err := km.RotateKey(agentID)
if err != nil {
    return err
}
```

### Emergency Revoke
```go
err := km.EmergencyRevoke(agentID, version, "Security breach detected")
if err != nil {
    return err
}
```

## Configuration

### Environment Variables
```bash
# Enable HSM support (optional)
HSM_ENABLED=true

# Key rotation interval (default: 24 hours)
KEY_ROTATION_INTERVAL=24h

# Suspicious activity thresholds
SUSPICIOUS_IP_THRESHOLD=3
SUSPICIOUS_ACCESS_THRESHOLD=100
```

## Monitoring and Alerts

### Security Alerts
The system generates alerts for:
- Emergency key revocations
- Suspicious activity patterns
- Failed key operations
- High-frequency access attempts

### Metrics
- Key rotation frequency
- Revocation response times
- Suspicious activity counts
- Operation success rates

## Best Practices

1. **Regular Monitoring**: Monitor key operations and suspicious activities
2. **Access Control**: Restrict key management API access
3. **Audit Logs**: Regularly review operation logs
4. **Backup Strategy**: Implement secure key backup procedures
5. **Incident Response**: Have procedures for emergency revocations

## Security Considerations

1. **Master Key Protection**: Master key is derived from machine characteristics
2. **Network Security**: All key operations should use HTTPS
3. **Access Logging**: All key access is logged with IP and user agent
4. **Rate Limiting**: Implement rate limiting on key operations
5. **Regular Audits**: Conduct regular security audits

## Troubleshooting

### Common Issues

1. **Key Not Found**: Check if key is active and not expired
2. **Decryption Failed**: Verify master key derivation
3. **Revocation Timeout**: Check database performance
4. **Suspicious Activity False Positives**: Adjust thresholds

### Debug Mode
Enable debug logging to troubleshoot issues:
```go
log.SetLevel(log.DebugLevel)
```

## Future Enhancements

1. **Key Escrow**: Implement key escrow for compliance
2. **Multi-Factor Authentication**: Add MFA for key operations
3. **Key Recovery**: Implement secure key recovery procedures
4. **Performance Optimization**: Optimize for high-volume operations
5. **Integration**: Add support for external key management systems

## Compliance

This key management system is designed to meet enterprise security requirements and can be adapted for various compliance frameworks including:
- SOC 2
- ISO 27001
- PCI DSS
- GDPR

## Support

For issues or questions regarding the key management system, please refer to the code documentation or contact the development team.
