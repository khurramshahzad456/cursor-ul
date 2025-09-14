package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// loadCA loads CA certificate and private key from given paths
func loadCA(keyPathth, certPath string) (*x509.Certificate, *rsa.PrivateKey, error) {
	log.Println("[loadCA] Loading CA cert and key from:", certPath, keyPathth)

	// Read CA certificate
	caCertPEM, err := os.ReadFile(certPath + "/ca.crt")
	if err != nil {
		log.Println("[loadCA] ERROR reading ca.crt:", err)
		return nil, nil, err
	}

	// Read CA private key
	caKeyPEM, err := os.ReadFile(keyPathth + "/ca.key")
	if err != nil {
		log.Println("[loadCA] ERROR reading ca.key:", err)
		return nil, nil, err
	}

	// Decode certificate PEM
	block, _ := pem.Decode(caCertPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("[loadCA] failed to parse CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Println("[loadCA] ERROR parsing CA certificate:", err)
		return nil, nil, err
	}

	// Decode private key PEM
	block, _ = pem.Decode(caKeyPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("[loadCA] failed to parse CA key PEM")
	}

	// Try PKCS#8 format
	keyInterface, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		log.Println("[loadCA] Private key not PKCS#8, trying PKCS#1...")
		// fallback: try PKCS#1 parsing
		caKey, err2 := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err2 != nil {
			return nil, nil, fmt.Errorf("[loadCA] failed to parse private key: %v / %v", err, err2)
		}
		return caCert, caKey, nil
	}

	// Ensure it's RSA
	caKey, ok := keyInterface.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("[loadCA] private key is not RSA")
	}

	log.Println("[loadCA] Successfully loaded CA certificate and key")
	return caCert, caKey, nil
}

// generateClientCert creates a client certificate signed by the CA
func generateClientCert(caCert *x509.Certificate, caKey *rsa.PrivateKey, commonName string) ([]byte, []byte, error) {
	log.Println("[generateClientCert] Generating client certificate for:", commonName)

	// Generate client private key
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Println("[generateClientCert] ERROR generating client private key:", err)
		return nil, nil, err
	}

	// Certificate template
	clientCertTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour), // 1 year validity
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// Sign the client cert with CA
	certDER, err := x509.CreateCertificate(rand.Reader, clientCertTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		log.Println("[generateClientCert] ERROR creating client cert:", err)
		return nil, nil, err
	}

	// Encode private key to PEM
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(clientKey),
	})

	// Encode cert to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	log.Println("[generateClientCert] Successfully generated cert for:", commonName)
	return certPEM, keyPEM, nil
}

// ProceedCerts generates client certificate + key for given VPS
func ProceedCerts(vpsID string) (map[string]string, []byte, []byte, error) {
	path := "./certs"

	log.Println("[ProceedCerts] Loading CA for VPS:", vpsID)
	caCert, caKey, err := loadCA(path, path)
	if err != nil {
		log.Println("[ProceedCerts] ERROR loading CA:", err)
		return nil, nil, nil, err
	}

	clientCN := "Agent_" + vpsID
	clientCertPEM, clientKeyPEM, err := generateClientCert(caCert, caKey, clientCN)
	if err != nil {
		log.Println("[ProceedCerts] ERROR generating client cert:", err)
		return nil, nil, nil, err
	}

	fmt.Println("[ProceedCerts] Generated client certificate and key for:", clientCN)
	log.Println("[ProceedCerts] Generated client certificate and key for:", clientCN)

	keys := map[string]string{
		"cert": string(clientCertPEM),
		"key":  string(clientKeyPEM),
	}

	return keys, clientCertPEM, clientKeyPEM, nil
}

// encryptAESGCM encrypts data using AES-256-GCM
func encryptAESGCM(key, plaintext []byte) ([]byte, error) {
	log.Println("[encryptAESGCM] Encrypting data with AES-GCM")

	block, err := aes.NewCipher(key)
	if err != nil {
		log.Println("[encryptAESGCM] ERROR creating cipher:", err)
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		log.Println("[encryptAESGCM] ERROR creating GCM:", err)
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		log.Println("[encryptAESGCM] ERROR generating nonce:", err)
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	log.Println("[encryptAESGCM] Successfully encrypted data")
	return ciphertext, nil
}

// GetCrt loads CA root certificate (public part only)
func GetCrt() ([]byte, error) {
	log.Println("[GetCrt] Reading CA root certificate from ./certs/ca.crt")

	caCertPEM, err := os.ReadFile("./certs/ca.crt")
	if err != nil {
		log.Println("[GetCrt] ERROR reading CA cert:", err)
		return nil, err
	}

	log.Println("[GetCrt] Successfully loaded CA root cert")
	return caCertPEM, nil
}

// deriveKeyFromMachine generates AES key from machine ID + CPU info (PBKDF2)
func deriveKeyFromMachine() ([]byte, error) {
	log.Println("[deriveKeyFromMachine] Deriving encryption key from machine ID and CPU info")

	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		log.Println("[deriveKeyFromMachine] ERROR reading machine-id:", err)
		return nil, fmt.Errorf("failed to read machine-id: %w", err)
	}

	cpuInfo, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		log.Println("[deriveKeyFromMachine] ERROR reading cpuinfo:", err)
		return nil, fmt.Errorf("failed to read cpuinfo: %w", err)
	}

	salt := []byte("ultaai-agent-v1")

	// Derive 32-byte key using PBKDF2 with SHA-256, 100,000 iterations
	key := pbkdf2.Key(append(machineID, cpuInfo...), salt, 100000, 32, sha256.New)

	log.Println("[deriveKeyFromMachine] Successfully derived encryption key")
	return key, nil
}
