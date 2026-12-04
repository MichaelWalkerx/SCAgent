package handler

import (
	"github.com/gin-gonic/gin"
	"scagent/backend/internal/pkg/response"
)

func Health(c *gin.Context) {
	response.OK(c, gin.H{"status": "ok", "service": "scagent-backend"})
}
