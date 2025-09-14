package utils

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type AgentKeys struct {
	IdentityToken     string
	IdentityTokenPrev string // previous token (still valid briefly)

	SignatureSecret   string
	SignatureSecretPrev string // keep last signature secret too

	Certificate       string `json:"certificate_pem"`
	CertificatePrev   string // keep previous cert until expiry overlap
	PrivateKey        string
	PrivateKeyPrev    string

	FingerprintSHA256 string
}

var (
	agentKeysStore   = make(map[string]AgentKeys)
	agentKeysStoreMu sync.Mutex
)

func SaveAgentKeys(CommonName string, keys AgentKeys) {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()

	if existing, ok := agentKeysStore[CommonName]; ok {
		// Keep previous values for overlap	
		keys.IdentityTokenPrev = existing.IdentityToken
		keys.SignatureSecretPrev = existing.SignatureSecret
		keys.CertificatePrev = existing.Certificate
		keys.PrivateKeyPrev = existing.PrivateKey
	}

	agentKeysStore[CommonName] = keys
}

// GetAgentKeys retrieves keys for a VPS
func GetAgentKeys(CommonName string) (AgentKeys, bool) {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()
	keys, exists := agentKeysStore[CommonName]
	return keys, exists
}

// GetAgentKeysByIdentity loads cert+key for a specific agent by its identity token
func GetAgentKeysByIdentity(identityToken string) (*tls.Certificate, error) {
	agentDir := filepath.Join("./agents", identityToken)

	certPath := filepath.Join(agentDir, "agent.crt")
	keyPath := filepath.Join(agentDir, "agent.key")

	// Check if files exist
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("certificate file not found for agent %s", identityToken)
	}
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("key file not found for agent %s", identityToken)
	}

	// Load the cert + key
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair: %v", err)
	}

	return &cert, nil
}

var revokedIdentities = make(map[string]time.Time) 
var revokedCerts = make(map[string]time.Time)      

func RevokeIdentityToken(token string) {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()
	revokedIdentities[token] = time.Now()
}

func IsIdentityRevoked(token string) bool {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()
	_, exists := revokedIdentities[token]
	return exists
}

func RevokeCert(fingerprint string) {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()
	revokedCerts[fingerprint] = time.Now()
}

func IsCertRevoked(fingerprint string) bool {
	agentKeysStoreMu.Lock()
	defer agentKeysStoreMu.Unlock()
	_, exists := revokedCerts[fingerprint]
	return exists
}
