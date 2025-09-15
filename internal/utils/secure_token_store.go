package utils

import (
	"database/sql"
	"fmt"
	"log"
	"time"
	"ultahost-ai-gateway/internal/pkg/db"
)

// SecureTokenStore provides database-backed token storage
type SecureTokenStore struct {
	db *sql.DB
}

// NewSecureTokenStore creates a new secure token store
func NewSecureTokenStore() *SecureTokenStore {
	return &SecureTokenStore{
		db: db.DB,
	}
}

// SaveInstallToken saves a token with TTL in the database
func (sts *SecureTokenStore) SaveInstallToken(token string, userID, vpsID string, ttl time.Duration) error {
	expiresAt := time.Now().Add(ttl)

	query := `
		INSERT INTO installation_tokens (token, user_id, vps_id, expires_at, used)
		VALUES ($1, $2, $3, $4, false)
		ON CONFLICT (token) DO UPDATE SET
			expires_at = EXCLUDED.expires_at,
			used = false
	`

	_, err := sts.db.Exec(query, token, userID, vpsID, expiresAt)
	if err != nil {
		return fmt.Errorf("failed to save install token: %w", err)
	}

	log.Printf("[SecureTokenStore] Saved token for user=%s vps=%s (expires at %s)", userID, vpsID, expiresAt.Format(time.RFC3339))
	return nil
}

// ConsumeInstallToken validates and consumes a token from the database
func (sts *SecureTokenStore) ConsumeInstallToken(token string) (TokenData, bool) {
	query := `
		SELECT user_id, vps_id, expires_at, used
		FROM installation_tokens
		WHERE token = $1
	`

	var userID, vpsID string
	var expiresAt time.Time
	var used bool

	err := sts.db.QueryRow(query, token).Scan(&userID, &vpsID, &expiresAt, &used)
	if err != nil {
		if err == sql.ErrNoRows {
			log.Printf("[SecureTokenStore] Token not found: %s", token[:8]+"...")
		} else {
			log.Printf("[SecureTokenStore] Error querying token: %v", err)
		}
		return TokenData{}, false
	}

	// Check if token is expired
	if time.Now().After(expiresAt) {
		log.Printf("[SecureTokenStore] Expired token used: %s", token[:8]+"...")
		// Mark as used to prevent future attempts
		sts.markTokenAsUsed(token)
		return TokenData{}, false
	}

	// Check if token is already used
	if used {
		log.Printf("[SecureTokenStore] Already used token attempted: %s", token[:8]+"...")
		return TokenData{}, false
	}

	// Mark token as used
	if err := sts.markTokenAsUsed(token); err != nil {
		log.Printf("[SecureTokenStore] Failed to mark token as used: %v", err)
		return TokenData{}, false
	}

	tokenData := TokenData{
		UserID: userID,
		VPSID:  vpsID,
		Token:  token,
		Expiry: expiresAt,
	}

	log.Printf("[SecureTokenStore] Successfully consumed token for user=%s vps=%s", userID, vpsID)
	return tokenData, true
}

// markTokenAsUsed marks a token as used in the database
func (sts *SecureTokenStore) markTokenAsUsed(token string) error {
	query := `UPDATE installation_tokens SET used = true WHERE token = $1`
	_, err := sts.db.Exec(query, token)
	return err
}

// ValidateToken validates a token without consuming it
func (sts *SecureTokenStore) ValidateToken(token string) (TokenData, bool) {
	query := `
		SELECT user_id, vps_id, expires_at, used
		FROM installation_tokens
		WHERE token = $1
	`

	var userID, vpsID string
	var expiresAt time.Time
	var used bool

	err := sts.db.QueryRow(query, token).Scan(&userID, &vpsID, &expiresAt, &used)
	if err != nil {
		return TokenData{}, false
	}

	// Check if token is expired or used
	if time.Now().After(expiresAt) || used {
		return TokenData{}, false
	}

	return TokenData{
		UserID: userID,
		VPSID:  vpsID,
		Token:  token,
		Expiry: expiresAt,
	}, true
}

// CleanupExpiredTokens removes expired tokens from the database
func (sts *SecureTokenStore) CleanupExpiredTokens() error {
	query := `DELETE FROM installation_tokens WHERE expires_at < NOW()`
	result, err := sts.db.Exec(query)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired tokens: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected > 0 {
		log.Printf("[SecureTokenStore] Cleaned up %d expired tokens", rowsAffected)
	}

	return nil
}

// GetTokenStats returns statistics about tokens
func (sts *SecureTokenStore) GetTokenStats() (map[string]int, error) {
	stats := make(map[string]int)

	// Count active tokens
	var activeCount int
	err := sts.db.QueryRow("SELECT COUNT(*) FROM installation_tokens WHERE expires_at > NOW() AND used = false").Scan(&activeCount)
	if err != nil {
		return nil, fmt.Errorf("failed to count active tokens: %w", err)
	}
	stats["active"] = activeCount

	// Count used tokens
	var usedCount int
	err = sts.db.QueryRow("SELECT COUNT(*) FROM installation_tokens WHERE used = true").Scan(&usedCount)
	if err != nil {
		return nil, fmt.Errorf("failed to count used tokens: %w", err)
	}
	stats["used"] = usedCount

	// Count expired tokens
	var expiredCount int
	err = sts.db.QueryRow("SELECT COUNT(*) FROM installation_tokens WHERE expires_at < NOW()").Scan(&expiredCount)
	if err != nil {
		return nil, fmt.Errorf("failed to count expired tokens: %w", err)
	}
	stats["expired"] = expiredCount

	return stats, nil
}

// Global secure token store instance
var SecureTokenStoreInstance = NewSecureTokenStore()

// Convenience functions that use the global instance
func SaveInstallTokenSecure(token string, userID, vpsID string, ttl time.Duration) error {
	return SecureTokenStoreInstance.SaveInstallToken(token, userID, vpsID, ttl)
}

func ConsumeInstallTokenSecure(token string) (TokenData, bool) {
	return SecureTokenStoreInstance.ConsumeInstallToken(token)
}

func ValidateTokenSecure(token string) (TokenData, bool) {
	return SecureTokenStoreInstance.ValidateToken(token)
}
