package api

import (
	"log"
	"net/http"
	"ultahost-ai-gateway/internal/utils"

	"github.com/gin-gonic/gin"
)

// InstallTokenMiddleware checks install token validity
func InstallTokenMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		var body utils.TokenData

		if err := c.ShouldBindJSON(&body); err != nil {
			log.Printf("[Middleware] Missing/invalid token request: %v", err)
			c.JSON(http.StatusBadRequest, gin.H{"error": "Missing or invalid install_token"})
			c.Abort()
			return
		}

		tokenData, ok := utils.ConsumeInstallToken(body.Token)
		if !ok {
			log.Printf("[Middleware] Rejected token for VPS=%s User=%s", body.VPSID, body.UserID)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})
			c.Abort()
			return
		}

		// Extra response header for debugging (optional)
		c.Header("X-Install-Token-VPS", tokenData.VPSID)
		c.Header("X-Install-Token-User", tokenData.UserID)

		log.Printf("[Middleware] Accepted token for VPS=%s User=%s", tokenData.VPSID, tokenData.UserID)

		// Store data for handler use
		c.Set("tokenData", tokenData)
		c.Next()
	}
}
