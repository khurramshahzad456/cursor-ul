package utils

import (
	"log"
	"sync"
	"time"
)

type TokenData struct {
	UserID string
	VPSID  string `json:"vps_id" binding:"required"`
	Token  string `json:"install_token" binding:"required"`
	Expiry time.Time
}

var (
	tokenStore   = make(map[string]TokenData)
	tokenStoreMu sync.Mutex
)

// SaveInstallToken saves token with TTL
func SaveInstallToken(token string, userID, vpsID string, ttl time.Duration) {
	tokenStoreMu.Lock()
	defer tokenStoreMu.Unlock()

	tokenStore[token] = TokenData{
		UserID: userID,
		VPSID:  vpsID,
		Token:  token,
		Expiry: time.Now().Add(ttl),
	}

	log.Printf("[TokenStore] Saved token for user=%s vps=%s (expires at %s)", userID, vpsID, tokenStore[token].Expiry.Format(time.RFC3339))
}

// ConsumeInstallToken returns token data and deletes it
func ConsumeInstallToken(token string) (TokenData, bool) {
	tokenStoreMu.Lock()
	defer tokenStoreMu.Unlock()

	data, exists := tokenStore[token]
	if !exists {
		log.Printf("[TokenStore] Attempted use of non-existing token=%s", token)
		return TokenData{}, false
	}
	if time.Now().After(data.Expiry) {
		log.Printf("[TokenStore] Expired token used for user=%s vps=%s", data.UserID, data.VPSID)
		delete(tokenStore, token)
		return TokenData{}, false
	}

	// Delete token so it can't be reused
	delete(tokenStore, token)
	log.Printf("[TokenStore] Consumed token for user=%s vps=%s", data.UserID, data.VPSID)
	return data, true
}

// Optional: Debugging helper
func ListActiveTokens() []TokenData {
	tokenStoreMu.Lock()
	defer tokenStoreMu.Unlock()

	var active []TokenData
	for _, t := range tokenStore {
		if time.Now().Before(t.Expiry) {
			active = append(active, t)
		}
	}
	return active
}
