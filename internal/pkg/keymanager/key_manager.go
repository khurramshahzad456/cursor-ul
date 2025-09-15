package keymanager

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"ultahost-ai-gateway/internal/pkg/models"
	"ultahost-ai-gateway/internal/utils"

	"golang.org/x/crypto/pbkdf2"
)

// KeyManager handles all key operations with security best practices
type KeyManager struct {
	db           *sql.DB
	masterKey    []byte
	keyCache     map[string]*CachedKey
	cacheMutex   sync.RWMutex
	alertChannel chan SecurityAlert
}

// CachedKey represents a cached key with metadata
type CachedKey struct {
	Key         []byte
	Version     int
	ExpiresAt   time.Time
	LastAccess  time.Time
	AccessCount int
}

// SecurityAlert represents a security alert
type SecurityAlert struct {
	AgentID     int
	Severity    string
	Type        string
	Description string
	Metadata    map[string]interface{}
}

// KeyOperation represents a key operation for logging
type KeyOperation struct {
	AgentID   int
	Version   int
	Operation string
	IPAddress string
	UserAgent string
	Success   bool
	ErrorMsg  string
	Metadata  map[string]interface{}
}

// SuspiciousActivity represents suspicious activity detection
type SuspiciousActivity struct {
	AgentID      int
	Version      int
	ActivityType string
	Severity     string
	Description  string
	IPAddress    string
	UserAgent    string
	Metadata     map[string]interface{}
}

// NewKeyManager creates a new key manager instance
func NewKeyManager(db *sql.DB) (*KeyManager, error) {
	km := &KeyManager{
		db:           db,
		keyCache:     make(map[string]*CachedKey),
		alertChannel: make(chan SecurityAlert, 100),
	}

	// Derive master key from machine characteristics
	masterKey, err := km.deriveMasterKey()
	if err != nil {
		return nil, fmt.Errorf("failed to derive master key: %w", err)
	}
	km.masterKey = masterKey

	// Start background processes
	go km.keyRotationWorker()
	go km.suspiciousActivityDetector()
	go km.alertProcessor()

	return km, nil
}

// GenerateUniqueKey generates a unique 256-bit key for an agent
func (km *KeyManager) GenerateUniqueKey(agentID int) ([]byte, error) {
	key := make([]byte, 32) // 256 bits
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate random key: %w", err)
	}

	// Log key generation
	km.logKeyOperation(KeyOperation{
		AgentID:   agentID,
		Operation: "GENERATE",
		Success:   true,
		Metadata:  map[string]interface{}{"key_size": 256},
	})

	return key, nil
}

// StoreEncryptedKey stores an encrypted key in the database
func (km *KeyManager) StoreEncryptedKey(agentID int, key []byte, identityToken, signatureSecret, fingerprint string) error {
	// Encrypt the key
	encryptedKey, err := km.encryptKey(key)
	if err != nil {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Operation: "STORE",
			Success:   false,
			ErrorMsg:  err.Error(),
		})
		return fmt.Errorf("failed to encrypt key: %w", err)
	}

	// Calculate key hash for integrity
	keyHash := sha256.Sum256(key)
	keyHashStr := hex.EncodeToString(keyHash[:])

	// Get next version number
	version, err := km.getNextVersion(agentID)
	if err != nil {
		return fmt.Errorf("failed to get next version: %w", err)
	}

	// Store in database
	query := `
		INSERT INTO agent_keys (
			agent_id, version, identity_token, signature_secret, 
			fingerprint_sha256, encrypted_key, key_hash, 
			is_active, expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), NOW())
	`

	expiresAt := time.Now().Add(24 * time.Hour) // 24-hour rotation
	_, err = km.db.Exec(query, agentID, version, identityToken, signatureSecret,
		fingerprint, base64.StdEncoding.EncodeToString(encryptedKey),
		keyHashStr, true, expiresAt)

	if err != nil {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Operation: "STORE",
			Success:   false,
			ErrorMsg:  err.Error(),
		})
		return fmt.Errorf("failed to store encrypted key: %w", err)
	}

	// Cache the key
	km.cacheKey(agentID, key, version, expiresAt)

	// Log successful storage
	km.logKeyOperation(KeyOperation{
		AgentID:   agentID,
		Version:   version,
		Operation: "STORE",
		Success:   true,
		Metadata:  map[string]interface{}{"version": version, "expires_at": expiresAt},
	})

	return nil
}

// RetrieveKey retrieves and decrypts a key for an agent
func (km *KeyManager) RetrieveKey(agentID int, version int, ipAddress, userAgent string) ([]byte, error) {
	// Check cache first
	if key := km.getCachedKey(agentID, version); key != nil {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "ACCESS",
			IPAddress: ipAddress,
			UserAgent: userAgent,
			Success:   true,
			Metadata:  map[string]interface{}{"source": "cache"},
		})
		return key, nil
	}

	// Retrieve from database
	query := `
		SELECT encrypted_key, key_hash, expires_at, revoked_at 
		FROM agent_keys 
		WHERE agent_id = $1 AND version = $2 AND is_active = true
	`

	var encryptedKeyStr, keyHashStr string
	var expiresAt time.Time
	var revokedAt sql.NullTime

	err := km.db.QueryRow(query, agentID, version).Scan(
		&encryptedKeyStr, &keyHashStr, &expiresAt, &revokedAt)

	if err != nil {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "ACCESS",
			IPAddress: ipAddress,
			UserAgent: userAgent,
			Success:   false,
			ErrorMsg:  err.Error(),
		})
		return nil, fmt.Errorf("failed to retrieve key: %w", err)
	}

	// Check if key is revoked
	if revokedAt.Valid {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "ACCESS",
			IPAddress: ipAddress,
			UserAgent: userAgent,
			Success:   false,
			ErrorMsg:  "key is revoked",
		})
		return nil, fmt.Errorf("key is revoked")
	}

	// Check if key is expired
	if time.Now().After(expiresAt) {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "ACCESS",
			IPAddress: ipAddress,
			UserAgent: userAgent,
			Success:   false,
			ErrorMsg:  "key is expired",
		})
		return nil, fmt.Errorf("key is expired")
	}

	// Decode and decrypt
	encryptedKey, err := base64.StdEncoding.DecodeString(encryptedKeyStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode encrypted key: %w", err)
	}

	key, err := km.decryptKey(encryptedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key: %w", err)
	}

	// Verify key integrity
	keyHash := sha256.Sum256(key)
	expectedHash, err := hex.DecodeString(keyHashStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode key hash: %w", err)
	}

	if subtle.ConstantTimeCompare(keyHash[:], expectedHash) != 1 {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "ACCESS",
			IPAddress: ipAddress,
			UserAgent: userAgent,
			Success:   false,
			ErrorMsg:  "key integrity check failed",
		})
		return nil, fmt.Errorf("key integrity check failed")
	}

	// Cache the key
	km.cacheKey(agentID, key, version, expiresAt)

	// Log successful access
	km.logKeyOperation(KeyOperation{
		AgentID:   agentID,
		Version:   version,
		Operation: "ACCESS",
		IPAddress: ipAddress,
		UserAgent: userAgent,
		Success:   true,
		Metadata:  map[string]interface{}{"source": "database"},
	})

	return key, nil
}

// RotateKey rotates a key for an agent (24-hour rotation)
func (km *KeyManager) RotateKey(agentID int) error {
	// Generate new key
	newKey, err := km.GenerateUniqueKey(agentID)
	if err != nil {
		return fmt.Errorf("failed to generate new key: %w", err)
	}

	// Get current active key to create new identity token
	currentKey, err := km.getCurrentActiveKey(agentID)
	if err != nil {
		return fmt.Errorf("failed to get current key: %w", err)
	}

	// Generate new identity token and signature secret
	identityToken := utils.GenerateSecret(32)
	signatureSecret := utils.GenerateSecret(32)

	// Generate new certificate fingerprint
	fingerprint, err := km.generateFingerprint(agentID)
	if err != nil {
		return fmt.Errorf("failed to generate fingerprint: %w", err)
	}

	// Store new key
	err = km.StoreEncryptedKey(agentID, newKey, identityToken, signatureSecret, fingerprint)
	if err != nil {
		return fmt.Errorf("failed to store new key: %w", err)
	}

	// Deactivate old key (but keep it for smooth transition)
	_, err = km.db.Exec(`
		UPDATE agent_keys 
		SET is_active = false, updated_at = NOW() 
		WHERE agent_id = $1 AND version = $2
	`, agentID, currentKey.Version)

	if err != nil {
		return fmt.Errorf("failed to deactivate old key: %w", err)
	}

	// Log rotation
	km.logKeyOperation(KeyOperation{
		AgentID:   agentID,
		Operation: "ROTATE",
		Success:   true,
		Metadata: map[string]interface{}{
			"old_version": currentKey.Version,
			"new_version": currentKey.Version + 1,
		},
	})

	return nil
}

// EmergencyRevoke revokes a key immediately (< 30 seconds)
func (km *KeyManager) EmergencyRevoke(agentID int, version int, reason string) error {
	start := time.Now()

	// Revoke in database
	_, err := km.db.Exec(`
		UPDATE agent_keys 
		SET revoked_at = NOW(), is_active = false, updated_at = NOW() 
		WHERE agent_id = $1 AND version = $2
	`, agentID, version)

	if err != nil {
		km.logKeyOperation(KeyOperation{
			AgentID:   agentID,
			Version:   version,
			Operation: "REVOKE",
			Success:   false,
			ErrorMsg:  err.Error(),
		})
		return fmt.Errorf("failed to revoke key: %w", err)
	}

	// Remove from cache
	km.removeCachedKey(agentID, version)

	// Log revocation
	km.logKeyOperation(KeyOperation{
		AgentID:   agentID,
		Version:   version,
		Operation: "REVOKE",
		Success:   true,
		Metadata: map[string]interface{}{
			"reason":      reason,
			"revoke_time": time.Since(start).Milliseconds(),
		},
	})

	// Send security alert
	km.alertChannel <- SecurityAlert{
		AgentID:     agentID,
		Severity:    "CRITICAL",
		Type:        "EMERGENCY_REVOCATION",
		Description: fmt.Sprintf("Key revoked for agent %d: %s", agentID, reason),
		Metadata: map[string]interface{}{
			"version":     version,
			"revoke_time": time.Since(start).Milliseconds(),
		},
	}

	// Verify revocation time
	if time.Since(start) > 30*time.Second {
		log.Printf("WARNING: Emergency revocation took %v, exceeding 30-second requirement", time.Since(start))
	}

	return nil
}

// CheckSuspiciousActivity checks for suspicious key usage patterns
func (km *KeyManager) CheckSuspiciousActivity(agentID int, version int, ipAddress, userAgent string) {
	// Check for multiple IPs using the same key
	ips, err := km.getRecentIPs(agentID, version, 1*time.Hour)
	if err == nil && len(ips) > 3 {
		km.recordSuspiciousActivity(SuspiciousActivity{
			AgentID:      agentID,
			Version:      version,
			ActivityType: "MULTIPLE_IPS",
			Severity:     "HIGH",
			Description:  fmt.Sprintf("Key used from %d different IPs in the last hour", len(ips)),
			IPAddress:    ipAddress,
			UserAgent:    userAgent,
			Metadata:     map[string]interface{}{"ip_count": len(ips), "ips": ips},
		})
	}

	// Check for rapid access patterns
	accessCount, err := km.getRecentAccessCount(agentID, version, 5*time.Minute)
	if err == nil && accessCount > 100 {
		km.recordSuspiciousActivity(SuspiciousActivity{
			AgentID:      agentID,
			Version:      version,
			ActivityType: "RAPID_ACCESS",
			Severity:     "MEDIUM",
			Description:  fmt.Sprintf("Key accessed %d times in 5 minutes", accessCount),
			IPAddress:    ipAddress,
			UserAgent:    userAgent,
			Metadata:     map[string]interface{}{"access_count": accessCount},
		})
	}

	// Check for unusual user agents
	if km.isUnusualUserAgent(userAgent) {
		km.recordSuspiciousActivity(SuspiciousActivity{
			AgentID:      agentID,
			Version:      version,
			ActivityType: "UNUSUAL_USER_AGENT",
			Severity:     "LOW",
			Description:  fmt.Sprintf("Unusual user agent detected: %s", userAgent),
			IPAddress:    ipAddress,
			UserAgent:    userAgent,
			Metadata:     map[string]interface{}{"user_agent": userAgent},
		})
	}
}

// Helper methods

func (km *KeyManager) deriveMasterKey() ([]byte, error) {
	// Use machine ID and CPU info for key derivation
	machineID, err := utils.ReadFile("/etc/machine-id")
	if err != nil {
		return nil, fmt.Errorf("failed to read machine-id: %w", err)
	}

	cpuInfo, err := utils.ReadFile("/proc/cpuinfo")
	if err != nil {
		return nil, fmt.Errorf("failed to read cpuinfo: %w", err)
	}

	salt := []byte("ultahost-key-manager-v1")
	key := pbkdf2.Key(append(machineID, cpuInfo...), salt, 100000, 32, sha256.New)

	return key, nil
}

func (km *KeyManager) encryptKey(key []byte) ([]byte, error) {
	block, err := aes.NewCipher(km.masterKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, key, nil)
	return ciphertext, nil
}

func (km *KeyManager) decryptKey(encryptedKey []byte) ([]byte, error) {
	block, err := aes.NewCipher(km.masterKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(encryptedKey) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := encryptedKey[:nonceSize], encryptedKey[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

func (km *KeyManager) getNextVersion(agentID int) (int, error) {
	var version int
	err := km.db.QueryRow(`
		SELECT COALESCE(MAX(version), 0) + 1 
		FROM agent_keys 
		WHERE agent_id = $1
	`, agentID).Scan(&version)
	return version, err
}

func (km *KeyManager) getCurrentActiveKey(agentID int) (*models.AgentKey, error) {
	var key models.AgentKey
	err := km.db.QueryRow(`
		SELECT id, agent_id, version, identity_token, signature_secret, 
		       fingerprint_sha256, encrypted_key, key_hash, is_active, 
		       expires_at, created_at, updated_at, revoked_at
		FROM agent_keys 
		WHERE agent_id = $1 AND is_active = true
		ORDER BY version DESC 
		LIMIT 1
	`, agentID).Scan(
		&key.ID, &key.AgentID, &key.Version, &key.IdentityToken,
		&key.SignatureSecret, &key.FingerprintSHA256, &key.EncryptedKey,
		&key.KeyHash, &key.IsActive, &key.ExpiresAt, &key.CreatedAt,
		&key.UpdatedAt, &key.RevokedAt)

	return &key, err
}

func (km *KeyManager) generateFingerprint(agentID int) (string, error) {
	// Generate a unique fingerprint based on agent ID and timestamp
	data := fmt.Sprintf("agent_%d_%d", agentID, time.Now().UnixNano())
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:]), nil
}

func (km *KeyManager) cacheKey(agentID int, key []byte, version int, expiresAt time.Time) {
	km.cacheMutex.Lock()
	defer km.cacheMutex.Unlock()

	cacheKey := fmt.Sprintf("%d_%d", agentID, version)
	km.keyCache[cacheKey] = &CachedKey{
		Key:        key,
		Version:    version,
		ExpiresAt:  expiresAt,
		LastAccess: time.Now(),
	}
}

func (km *KeyManager) getCachedKey(agentID int, version int) []byte {
	km.cacheMutex.RLock()
	defer km.cacheMutex.RUnlock()

	cacheKey := fmt.Sprintf("%d_%d", agentID, version)
	cached, exists := km.keyCache[cacheKey]
	if !exists || time.Now().After(cached.ExpiresAt) {
		return nil
	}

	cached.LastAccess = time.Now()
	cached.AccessCount++
	return cached.Key
}

func (km *KeyManager) removeCachedKey(agentID int, version int) {
	km.cacheMutex.Lock()
	defer km.cacheMutex.Unlock()

	cacheKey := fmt.Sprintf("%d_%d", agentID, version)
	delete(km.keyCache, cacheKey)
}

func (km *KeyManager) logKeyOperation(op KeyOperation) {
	metadata, _ := json.Marshal(op.Metadata)
	_, err := km.db.Exec(`
		INSERT INTO key_operation_logs (
			agent_id, key_version, operation, ip_address, user_agent, 
			success, error_msg, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
	`, op.AgentID, op.Version, op.Operation, op.IPAddress, op.UserAgent,
		op.Success, op.ErrorMsg, string(metadata))

	if err != nil {
		log.Printf("Failed to log key operation: %v", err)
	}
}

func (km *KeyManager) recordSuspiciousActivity(activity SuspiciousActivity) {
	metadata, _ := json.Marshal(activity.Metadata)
	_, err := km.db.Exec(`
		INSERT INTO suspicious_activities (
			agent_id, key_version, activity_type, severity, description,
			ip_address, user_agent, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
	`, activity.AgentID, activity.Version, activity.ActivityType, activity.Severity,
		activity.Description, activity.IPAddress, activity.UserAgent, string(metadata))

	if err != nil {
		log.Printf("Failed to record suspicious activity: %v", err)
	}

	// Send alert
	km.alertChannel <- SecurityAlert{
		AgentID:     activity.AgentID,
		Severity:    activity.Severity,
		Type:        activity.ActivityType,
		Description: activity.Description,
		Metadata:    activity.Metadata,
	}
}

func (km *KeyManager) getRecentIPs(agentID int, version int, duration time.Duration) ([]string, error) {
	rows, err := km.db.Query(`
		SELECT DISTINCT ip_address 
		FROM key_operation_logs 
		WHERE agent_id = $1 AND key_version = $2 
		AND created_at > NOW() - INTERVAL '%d seconds'
		AND operation = 'ACCESS'
	`, agentID, version, int(duration.Seconds()))

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			continue
		}
		ips = append(ips, ip)
	}

	return ips, nil
}

func (km *KeyManager) getRecentAccessCount(agentID int, version int, duration time.Duration) (int, error) {
	var count int
	err := km.db.QueryRow(`
		SELECT COUNT(*) 
		FROM key_operation_logs 
		WHERE agent_id = $1 AND key_version = $2 
		AND created_at > NOW() - INTERVAL '%d seconds'
		AND operation = 'ACCESS'
	`, agentID, version, int(duration.Seconds())).Scan(&count)

	return count, err
}

func (km *KeyManager) isUnusualUserAgent(userAgent string) bool {
	// Simple heuristic for unusual user agents
	unusual := []string{"bot", "crawler", "spider", "scanner", "curl", "wget"}
	userAgentLower := strings.ToLower(userAgent)

	for _, u := range unusual {
		if strings.Contains(userAgentLower, u) {
			return true
		}
	}
	return false
}

// Background workers

func (km *KeyManager) keyRotationWorker() {
	ticker := time.NewTicker(1 * time.Hour) // Check every hour
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			km.performScheduledRotations()
		}
	}
}

func (km *KeyManager) performScheduledRotations() {
	// Find keys that need rotation (expiring in next 2 hours)
	rows, err := km.db.Query(`
		SELECT agent_id, version 
		FROM agent_keys 
		WHERE is_active = true 
		AND expires_at < NOW() + INTERVAL '2 hours'
		AND revoked_at IS NULL
	`)

	if err != nil {
		log.Printf("Failed to query keys for rotation: %v", err)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var agentID, version int
		if err := rows.Scan(&agentID, &version); err != nil {
			continue
		}

		if err := km.RotateKey(agentID); err != nil {
			log.Printf("Failed to rotate key for agent %d: %v", agentID, err)
		}
	}
}

func (km *KeyManager) suspiciousActivityDetector() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			km.analyzeSuspiciousPatterns()
		}
	}
}

func (km *KeyManager) analyzeSuspiciousPatterns() {
	// Analyze patterns in key usage logs
	// This is a simplified version - in production, you'd want more sophisticated analysis
	rows, err := km.db.Query(`
		SELECT agent_id, key_version, ip_address, COUNT(*) as access_count
		FROM key_operation_logs 
		WHERE created_at > NOW() - INTERVAL '1 hour'
		AND operation = 'ACCESS'
		GROUP BY agent_id, key_version, ip_address
		HAVING COUNT(*) > 50
	`)

	if err != nil {
		log.Printf("Failed to analyze suspicious patterns: %v", err)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var agentID, version, accessCount int
		var ipAddress string
		if err := rows.Scan(&agentID, &version, &ipAddress, &accessCount); err != nil {
			continue
		}

		km.recordSuspiciousActivity(SuspiciousActivity{
			AgentID:      agentID,
			Version:      version,
			ActivityType: "HIGH_FREQUENCY_ACCESS",
			Severity:     "MEDIUM",
			Description:  fmt.Sprintf("High frequency access from IP %s: %d requests in 1 hour", ipAddress, accessCount),
			IPAddress:    ipAddress,
			Metadata:     map[string]interface{}{"access_count": accessCount},
		})
	}
}

func (km *KeyManager) alertProcessor() {
	for alert := range km.alertChannel {
		// Process security alerts
		log.Printf("SECURITY ALERT [%s]: %s - %s", alert.Severity, alert.Type, alert.Description)

		// In production, you'd send alerts to monitoring systems, email, Slack, etc.
		// For now, we just log them
		if alert.Severity == "CRITICAL" {
			// Immediate action required
			log.Printf("CRITICAL ALERT: Immediate action required for agent %d", alert.AgentID)
		}
	}
}
