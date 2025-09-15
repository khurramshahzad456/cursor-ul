package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"time"
	"ultahost-ai-gateway/internal/pkg/db"
	"ultahost-ai-gateway/internal/utils"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/pbkdf2"
)

// SecureAgentRegisterRequest represents the request payload for secure agent registration
type SecureAgentRegisterRequest struct {
	InstallToken string `json:"install_token" binding:"required"`
	VPSID        string `json:"vps_id" binding:"required"`
	AgentName    string `json:"agent_name" binding:"required"`
	PublicKey    string `json:"public_key,omitempty"` // Optional: agent's public key for encryption
}

// SecureAgentRegisterResponse represents the response payload
type SecureAgentRegisterResponse struct {
	Success       bool   `json:"success"`
	AgentID       int    `json:"agent_id"`
	Message       string `json:"message"`
	EncryptedData string `json:"encrypted_credentials,omitempty"`
}

// AgentCredentials represents the credentials to be encrypted and sent
type AgentCredentials struct {
	IdentityToken     string    `json:"identity_token"`
	IdentityExpiry    time.Time `json:"identity_expiry"`
	SignatureSecret   string    `json:"signature_secret"`
	Certificate       string    `json:"certificate"`
	PrivateKey        string    `json:"private_key"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	AgentID           int       `json:"agent_id"`
	VPSID             string    `json:"vps_id"`
}

// AuditLogEntry represents an audit log entry
type AuditLogEntry struct {
	ID        int       `db:"id"`
	UserID    int       `db:"user_id"`
	Action    string    `db:"action"`
	Entity    string    `db:"entity"`
	EntityID  int       `db:"entity_id"`
	Timestamp time.Time `db:"timestamp"`
	Details   string    `db:"details"`
	IPAddress string    `db:"ip_address"`
	UserAgent string    `db:"user_agent"`
}

// HandleSecureAgentRegister implements the secure agent registration endpoint
func HandleSecureAgentRegister(c *gin.Context) {
	startTime := time.Now()

	// Get request data
	var req SecureAgentRegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "INVALID_REQUEST", 0, fmt.Sprintf("Invalid request: %v", err))
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid request format",
			"detail":  err.Error(),
		})
		return
	}

	// Get client information for audit trail
	_ = c.ClientIP()
	_ = c.GetHeader("User-Agent")

	log.Printf("[SecureAgentRegister] Starting registration for VPS %s with token %s", req.VPSID, req.InstallToken[:8]+"...")

	// 1. Validate 15-minute install token
	tokenData, valid := utils.ConsumeInstallTokenSecure(req.InstallToken)
	if !valid {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "INVALID_TOKEN", 0, "Invalid or expired install token")
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid or expired install token",
		})
		return
	}

	// 2. Verify VPS ownership
	vpsID, err := strconv.Atoi(req.VPSID)
	if err != nil {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "INVALID_VPS_ID", 0, "Invalid VPS ID format")
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid VPS ID format",
		})
		return
	}

	// Verify VPS ownership by checking if the VPS belongs to the user
	userID, _ := strconv.Atoi(tokenData.UserID)
	if !verifyVPSOwnership(userID, vpsID) {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "VPS_OWNERSHIP_VERIFICATION_FAILED", vpsID, "VPS does not belong to user")
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   "VPS ownership verification failed",
		})
		return
	}

	// 3. Generate 3 keys (identity, signature, certificate)
	identityToken := utils.GenerateSecret(32)
	signatureSecret := utils.GenerateSecret(32)

	// Generate X.509 certificate
	certificate, privateKey, fingerprint, err := generateAgentCertificate(req.AgentName, req.VPSID)
	if err != nil {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "CERTIFICATE_GENERATION_FAILED", vpsID, fmt.Sprintf("Failed to generate certificate: %v", err))
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Failed to generate certificate",
			"detail":  err.Error(),
		})
		return
	}

	// 4. Store in database
	agentID, err := storeAgentInDatabase(vpsID, req.AgentName, identityToken, signatureSecret, certificate, privateKey, fingerprint)
	if err != nil {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "DATABASE_STORAGE_FAILED", vpsID, fmt.Sprintf("Failed to store agent: %v", err))
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Failed to store agent in database",
			"detail":  err.Error(),
		})
		return
	}

	// 5. Send encrypted credentials
	credentials := AgentCredentials{
		IdentityToken:     identityToken,
		IdentityExpiry:    time.Now().Add(30 * 24 * time.Hour), // 30 days
		SignatureSecret:   signatureSecret,
		Certificate:       certificate,
		PrivateKey:        privateKey,
		FingerprintSHA256: fingerprint,
		AgentID:           agentID,
		VPSID:             req.VPSID,
	}

	encryptedCredentials, err := encryptCredentials(credentials, req.PublicKey)
	if err != nil {
		logAuditEvent(c, "AGENT_REGISTER_FAILED", "ENCRYPTION_FAILED", agentID, fmt.Sprintf("Failed to encrypt credentials: %v", err))
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Failed to encrypt credentials",
			"detail":  err.Error(),
		})
		return
	}

	// 6. Mark token as used (already done in ConsumeInstallToken)
	// Token is automatically marked as used when consumed

	// 7. Email confirmation
	go utils.SendAgentRegistrationConfirmation(userID, agentID, req.AgentName, req.VPSID)

	// 8. Audit trail
	processingTime := time.Since(startTime)
	logAuditEvent(c, "AGENT_REGISTER_SUCCESS", "AGENT_CREATED", agentID, fmt.Sprintf("Agent registered successfully in %v", processingTime))

	// Return success response
	response := SecureAgentRegisterResponse{
		Success:       true,
		AgentID:       agentID,
		Message:       "Agent registered successfully",
		EncryptedData: encryptedCredentials,
	}

	log.Printf("[SecureAgentRegister] Successfully registered agent %d for VPS %s in %v", agentID, req.VPSID, processingTime)
	c.JSON(http.StatusOK, response)
}

// verifyVPSOwnership checks if the VPS belongs to the user
func verifyVPSOwnership(userID, vpsID int) bool {
	query := `
		SELECT v.id 
		FROM vps_instances v
		JOIN customer_users cu ON v.customer_id = cu.customer_id
		WHERE cu.id = $1 AND v.id = $2
	`

	var id int
	err := db.DB.QueryRow(query, userID, vpsID).Scan(&id)
	if err != nil {
		log.Printf("[verifyVPSOwnership] Error verifying ownership: %v", err)
		return false
	}

	return id == vpsID
}

// generateAgentCertificate generates a certificate for the agent
func generateAgentCertificate(agentName, vpsID string) (string, string, string, error) {
	// Generate private key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to generate private key: %w", err)
	}

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("Agent_%s_%s", agentName, vpsID),
			Organization: []string{"UltaHost"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // 1 year
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// Load CA certificate and key
	caCert, caKey, err := loadCACertificate()
	if err != nil {
		return "", "", "", fmt.Errorf("failed to load CA: %w", err)
	}

	// Create certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to create certificate: %w", err)
	}

	// Encode certificate
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	// Encode private key
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})

	// Compute fingerprint
	fingerprint, err := utils.ComputeCertFingerprintSHA256(certPEM)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to compute fingerprint: %w", err)
	}

	return string(certPEM), string(keyPEM), fingerprint, nil
}

// loadCACertificate loads the CA certificate and private key
func loadCACertificate() (*x509.Certificate, *rsa.PrivateKey, error) {
	// Read CA certificate
	caCertPEM, err := utils.ReadFile("./certs/ca.crt")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA cert: %w", err)
	}

	// Read CA private key
	caKeyPEM, err := utils.ReadFile("./certs/ca.key")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA key: %w", err)
	}

	// Parse certificate
	block, _ := pem.Decode(caCertPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("failed to parse CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}

	// Parse private key
	block, _ = pem.Decode(caKeyPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("failed to parse CA key PEM")
	}
	caKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA private key: %w", err)
	}

	return caCert, caKey, nil
}

// storeAgentInDatabase stores the agent and its credentials in the database
func storeAgentInDatabase(vpsID int, agentName, identityToken, signatureSecret, certificate, privateKey, fingerprint string) (int, error) {
	tx, err := db.DB.Begin()
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// Insert agent
	var agentID int
	err = tx.QueryRow(`
		INSERT INTO agents (vps_id, name, created_at, updated_at)
		VALUES ($1, $2, NOW(), NOW())
		RETURNING id
	`, vpsID, agentName).Scan(&agentID)
	if err != nil {
		return 0, fmt.Errorf("failed to insert agent: %w", err)
	}

	// Insert agent keys
	_, err = tx.Exec(`
		INSERT INTO agent_keys (
			agent_id, version, identity_token, signature_secret,
			fingerprint_sha256, encrypted_key, key_hash,
			is_active, expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), NOW())
	`, agentID, 1, identityToken, signatureSecret, fingerprint,
		"", "", true, time.Now().Add(30*24*time.Hour))
	if err != nil {
		return 0, fmt.Errorf("failed to insert agent keys: %w", err)
	}

	// Insert agent certificate
	_, err = tx.Exec(`
		INSERT INTO agent_certificates (agent_id, certificate, private_key, created_at, updated_at)
		VALUES ($1, $2, $3, NOW(), NOW())
	`, agentID, certificate, privateKey)
	if err != nil {
		return 0, fmt.Errorf("failed to insert agent certificate: %w", err)
	}

	// Commit transaction
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}

	return agentID, nil
}

// encryptCredentials encrypts the agent credentials
func encryptCredentials(credentials AgentCredentials, publicKey string) (string, error) {
	// Serialize credentials to JSON
	jsonData, err := json.Marshal(credentials)
	if err != nil {
		return "", fmt.Errorf("failed to marshal credentials: %w", err)
	}

	// If public key is provided, use RSA encryption
	if publicKey != "" {
		return encryptWithRSA(jsonData, publicKey)
	}

	// Otherwise, use AES encryption with a derived key
	return encryptWithAES(jsonData)
}

// encryptWithRSA encrypts data using RSA public key
func encryptWithRSA(data []byte, publicKeyPEM string) (string, error) {
	// Parse public key
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return "", fmt.Errorf("failed to parse public key PEM")
	}

	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse public key: %w", err)
	}

	rsaPubKey, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("not an RSA public key")
	}

	// Encrypt data
	encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPubKey, data, nil)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt with RSA: %w", err)
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// encryptWithAES encrypts data using AES-256-GCM
func encryptWithAES(data []byte) (string, error) {
	// Derive key from machine characteristics
	key, err := deriveEncryptionKey()
	if err != nil {
		return "", fmt.Errorf("failed to derive encryption key: %w", err)
	}

	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	// Generate nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt
	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// deriveEncryptionKey derives an encryption key from machine characteristics
func deriveEncryptionKey() ([]byte, error) {
	// Read machine ID
	machineID, err := utils.ReadFile("/etc/machine-id")
	if err != nil {
		return nil, fmt.Errorf("failed to read machine-id: %w", err)
	}

	// Read CPU info
	cpuInfo, err := utils.ReadFile("/proc/cpuinfo")
	if err != nil {
		return nil, fmt.Errorf("failed to read cpuinfo: %w", err)
	}

	// Derive key using PBKDF2
	salt := []byte("ultahost-agent-encryption-v1")
	key := pbkdf2.Key(append(machineID, cpuInfo...), salt, 100000, 32, sha256.New)

	return key, nil
}

// logAuditEvent logs an audit event to the database
func logAuditEvent(c *gin.Context, action, entity string, entityID int, details string) {
	// Get user ID from context (if available)
	userID := 0
	if userData, exists := c.Get("userData"); exists {
		if user, ok := userData.(map[string]interface{}); ok {
			if id, exists := user["id"]; exists {
				if uid, ok := id.(int); ok {
					userID = uid
				}
			}
		}
	}

	// Insert audit log
	_, err := db.DB.Exec(`
		INSERT INTO audit_logs (user_id, action, entity, entity_id, timestamp, details, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, NOW(), $5, $6, $7)
	`, userID, action, entity, entityID, details, c.ClientIP(), c.GetHeader("User-Agent"))

	if err != nil {
		log.Printf("[logAuditEvent] Failed to log audit event: %v", err)
	}
}
