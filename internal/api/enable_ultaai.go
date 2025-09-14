package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"time"
	"ultahost-ai-gateway/internal/utils"

	"github.com/gin-gonic/gin"
)

type EnableUltaAIRequest struct {
	UserID string `json:"user_id" binding:"required"`
	VPSID  string `json:"vps_id" binding:"required"`
}

// Generate secure random token
func generateRandomToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func HandleEnableUltaAI(c *gin.Context) {
	var req EnableUltaAIRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	token, err := generateRandomToken(16)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
		return
	}

	ttl := 15 * time.Minute
	utils.SaveInstallToken(token, req.UserID, req.VPSID, ttl)

	expiry := time.Now().Add(ttl).Format(time.RFC3339)

	curlCmd := fmt.Sprintf(
		`# This token will expire at %s
		curl -s https://193.109.193.72:8089/install.sh | sudo bash -s -- --token=%s`,
		expiry, token,
	)

	// log with short token preview
	log.Printf("[EnableUltaAI] Issued install token=%s... for user=%s vps=%s (expires at %s)",
		token[:8], req.UserID, req.VPSID, expiry)

	c.JSON(http.StatusOK, gin.H{
		"token":       token,
		"expires_in":  ttl.String(),
		"expires_at":  expiry,
		"install_cmd": curlCmd,
	})
}
