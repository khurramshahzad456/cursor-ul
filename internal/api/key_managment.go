package api

import (
	"net/http"
	"strconv"
	"time"
	"ultahost-ai-gateway/internal/pkg/keymanager"

	"github.com/gin-gonic/gin"
)

// KeyManagementAPI handles key management operations
type KeyManagementAPI struct {
	keyManager *keymanager.KeyManager
}

// NewKeyManagementAPI creates a new key management API
func NewKeyManagementAPI(km *keymanager.KeyManager) *KeyManagementAPI {
	return &KeyManagementAPI{
		keyManager: km,
	}
}

// RotateKeyRequest represents a key rotation request
type RotateKeyRequest struct {
	AgentID int `json:"agent_id" binding:"required"`
}

// RevokeKeyRequest represents a key revocation request
type RevokeKeyRequest struct {
	AgentID int    `json:"agent_id" binding:"required"`
	Version int    `json:"version" binding:"required"`
	Reason  string `json:"reason" binding:"required"`
}

// GetKeyRequest represents a key retrieval request
type GetKeyRequest struct {
	AgentID int `json:"agent_id" binding:"required"`
	Version int `json:"version" binding:"required"`
}

// HandleRotateKey handles key rotation requests
func (kma *KeyManagementAPI) HandleRotateKey(c *gin.Context) {
	var req RotateKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request", "detail": err.Error()})
		return
	}

	// Get client information for logging
	_ = c.ClientIP()
	_ = c.GetHeader("User-Agent")

	// Perform key rotation
	err := kma.keyManager.RotateKey(req.AgentID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":    "Failed to rotate key",
			"detail":   err.Error(),
			"agent_id": req.AgentID,
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":   "Key rotated successfully",
		"agent_id":  req.AgentID,
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// HandleEmergencyRevoke handles emergency key revocation
func (kma *KeyManagementAPI) HandleEmergencyRevoke(c *gin.Context) {
	var req RevokeKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request", "detail": err.Error()})
		return
	}

	// Get client information for logging
	_ = c.ClientIP()
	_ = c.GetHeader("User-Agent")

	// Perform emergency revocation
	start := time.Now()
	err := kma.keyManager.EmergencyRevoke(req.AgentID, req.Version, req.Reason)
	revokeTime := time.Since(start)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":          "Failed to revoke key",
			"detail":         err.Error(),
			"agent_id":       req.AgentID,
			"version":        req.Version,
			"revoke_time_ms": revokeTime.Milliseconds(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":        "Key revoked successfully",
		"agent_id":       req.AgentID,
		"version":        req.Version,
		"reason":         req.Reason,
		"revoke_time_ms": revokeTime.Milliseconds(),
		"timestamp":      time.Now().Format(time.RFC3339),
	})
}

// HandleGetKey handles key retrieval requests
func (kma *KeyManagementAPI) HandleGetKey(c *gin.Context) {
	agentIDStr := c.Param("agent_id")
	versionStr := c.Param("version")

	agentID, err := strconv.Atoi(agentIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid agent ID"})
		return
	}

	version, err := strconv.Atoi(versionStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid version"})
		return
	}

	// Get client information for logging
	ipAddress := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	// Check for suspicious activity before retrieving key
	kma.keyManager.CheckSuspiciousActivity(agentID, version, ipAddress, userAgent)

	// Retrieve the key
	key, err := kma.keyManager.RetrieveKey(agentID, version, ipAddress, userAgent)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error":    "Failed to retrieve key",
			"detail":   err.Error(),
			"agent_id": agentID,
			"version":  version,
		})
		return
	}

	// Return key information (in production, you might want to return a hash or encrypted version)
	c.JSON(http.StatusOK, gin.H{
		"agent_id":  agentID,
		"version":   version,
		"key_hash":  string(key), // In production, return hash instead of actual key
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// HandleGetKeyStatus handles key status requests
func (kma *KeyManagementAPI) HandleGetKeyStatus(c *gin.Context) {
	agentIDStr := c.Param("agent_id")
	agentID, err := strconv.Atoi(agentIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid agent ID"})
		return
	}

	// Get key status from database
	// This would typically query the database for key information
	// For now, return a placeholder response
	c.JSON(http.StatusOK, gin.H{
		"agent_id":      agentID,
		"active_keys":   1,
		"total_keys":    1,
		"last_rotation": time.Now().Add(-12 * time.Hour).Format(time.RFC3339),
		"next_rotation": time.Now().Add(12 * time.Hour).Format(time.RFC3339),
		"timestamp":     time.Now().Format(time.RFC3339),
	})
}

// HandleGetSuspiciousActivities handles suspicious activity requests
func (kma *KeyManagementAPI) HandleGetSuspiciousActivities(c *gin.Context) {
	agentIDStr := c.Query("agent_id")
	severity := c.Query("severity")
	limitStr := c.DefaultQuery("limit", "50")

	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 50
	}

	// Build query parameters
	params := make(map[string]interface{})
	if agentIDStr != "" {
		agentID, err := strconv.Atoi(agentIDStr)
		if err == nil {
			params["agent_id"] = agentID
		}
	}
	if severity != "" {
		params["severity"] = severity
	}

	// In a real implementation, you would query the database
	// For now, return a placeholder response
	c.JSON(http.StatusOK, gin.H{
		"activities": []gin.H{
			{
				"id":          1,
				"agent_id":    1,
				"type":        "MULTIPLE_IPS",
				"severity":    "HIGH",
				"description": "Key used from 5 different IPs in 1 hour",
				"created_at":  time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
				"resolved":    false,
			},
		},
		"total":     1,
		"limit":     limit,
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// HandleGetKeyOperations handles key operation log requests
func (kma *KeyManagementAPI) HandleGetKeyOperations(c *gin.Context) {
	agentIDStr := c.Query("agent_id")
	operation := c.Query("operation")
	limitStr := c.DefaultQuery("limit", "100")

	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 100
	}

	// Build query parameters
	params := make(map[string]interface{})
	if agentIDStr != "" {
		agentID, err := strconv.Atoi(agentIDStr)
		if err == nil {
			params["agent_id"] = agentID
		}
	}
	if operation != "" {
		params["operation"] = operation
	}

	// In a real implementation, you would query the database
	// For now, return a placeholder response
	c.JSON(http.StatusOK, gin.H{
		"operations": []gin.H{
			{
				"id":         1,
				"agent_id":   1,
				"version":    1,
				"operation":  "ACCESS",
				"ip_address": "192.168.1.100",
				"success":    true,
				"created_at": time.Now().Add(-1 * time.Hour).Format(time.RFC3339),
			},
		},
		"total":     1,
		"limit":     limit,
		"timestamp": time.Now().Format(time.RFC3339),
	})
}
