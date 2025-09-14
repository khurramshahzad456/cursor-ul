package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"
	"ultahost-ai-gateway/internal/utils"

	"github.com/gin-gonic/gin"
)

// Request payload for agent registration
type AgentRegisterRequest struct {
	InstallToken string `json:"install_token" binding:"required"`
	VPSID        string `json:"vps_id" binding:"required"`
}

// generateSecret creates a random hex string of given length (in bytes → hex string is 2x length).
func generateSecret(length int) string {
	bytes := make([]byte, length)
	_, _ = rand.Read(bytes) // ignoring error intentionally, safe here
	return hex.EncodeToString(bytes)
}

// generateSelfSignedCert creates a 1-year self-signed cert + private key (not used in main flow)
func generateSelfSignedCert() (certPEM []byte, keyPEM []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"UltaHost Agent"}},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // 1 year validity
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return certPEM, keyPEM, nil
}

// HandleAgentRegister handles agent bootstrap & secure key delivery
func HandleAgentRegister(c *gin.Context) {
	// Retrieve token data from middleware]
	
	tokenData, exists := c.Get("tokenData")
	if !exists {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token data missing"})
		return
	}
	td := tokenData.(utils.TokenData)

	// Debug + structured log
	fmt.Printf("[AgentRegister] TokenData received: %+v \n", td)
	log.Println("[AgentRegister] TokenData received:", td)

	//  Key #2: Identity Token (30d lifetime) - agent’s permanent badge
	identityToken := generateSecret(32)
	identityExpiry := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)

	//  Key #3: Signature Secret (Permanent) - agent’s personal signing key
	signatureSecret := generateSecret(32)

	//  Key #4: X.509 Certificate (30–365d validity, depending on config)
	keys, clientCertPEM, clientKeyPEM, err := ProceedCerts(td.VPSID)
	if err != nil {
		log.Println("[AgentRegister] ERROR generating cert:", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate cert", "detail": err.Error()})
		return
	}
	certexpiry := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)

	// Load CA root cert (used to verify agent certs later)
	cert, err := GetCrt()
	if err != nil {
		log.Println("[AgentRegister] ERROR loading CA cert:", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load CA cert", "detail": err.Error()})
		return
	}

	// Compute fingerprint of client cert for tracking
	fingerprint, err := utils.ComputeCertFingerprintSHA256(clientCertPEM)
	if err != nil {
		log.Println("[AgentRegister] ERROR computing fingerprint:", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "fingerprint calc failed"})
		return
	}

	// Save agent keys securely (persistent storage)
	time.Sleep(50 * time.Millisecond) // avoid race conditions
	utils.SaveAgentKeys("Agent_"+td.VPSID, utils.AgentKeys{
		IdentityToken:     identityToken,
		SignatureSecret:   signatureSecret,
		Certificate:       base64.StdEncoding.EncodeToString(clientCertPEM),
		PrivateKey:        base64.StdEncoding.EncodeToString(clientKeyPEM),
		FingerprintSHA256: fingerprint,
	})

	// Populate response payload
	keys["IdentityToken"] = identityToken
	keys["IdentityTokenExpiry"] = identityExpiry
	keys["SignatureSecret"] = signatureSecret
	keys["SignatureSecretExpiry"] = "Permanent"
	keys["FingerprintSHA256"] = fingerprint
	keys["Cert"] = string(cert)
	keys["CertExpiry"] = certexpiry

	// Final debug + structured log
	fmt.Printf("[AgentRegister] Issued keys for Agent_%s (IdentityToken expiry: %s, Cert expiry: %s)\n",
		td.VPSID, identityExpiry, certexpiry)
	log.Println("[AgentRegister] Issued keys for Agent_", td.VPSID,
		" IdentityToken expiry:", identityExpiry,
		" Cert expiry:", certexpiry)

	// Return JSON response
	c.JSON(http.StatusOK, keys)
}
