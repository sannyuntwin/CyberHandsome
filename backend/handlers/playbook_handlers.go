package main

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// handleGetThreatIntelStatistics returns threat intelligence statistics
func (s *Server) handleGetThreatIntelStatistics(c *gin.Context) {
	stats := s.threatIntel.GetStatistics()
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    stats,
	})
}

// handleCheckIOC checks if an indicator is malicious
func (s *Server) handleCheckIOC(c *gin.Context) {
	var request struct {
		Indicator string `json:"indicator" binding:"required"`
		Type      int    `json:"type" binding:"required"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	isMalicious, confidence, iocs := s.threatIntel.CheckIOC(request.Indicator, IOCType(request.Type))

	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"malicious":   isMalicious,
		"confidence":  confidence,
		"iocs":        iocs,
		"indicator":   request.Indicator,
		"type":        request.Type,
	})
}

// handleGetTopMaliciousIOCs returns top malicious IOCs
func (s *Server) handleGetTopMaliciousIOCs(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "50")
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 {
		limit = 50
	}

	topIOCs := s.threatIntel.GetTopMaliciousIOCs(limit)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    topIOCs,
		"limit":   limit,
	})
}

// handleSearchIOCs searches IOCs by various criteria
func (s *Server) handleSearchIOCs(c *gin.Context) {
	query := c.Query("q")
	typeStr := c.Query("type")
	severity := c.Query("severity")
	source := c.Query("source")

	var iocType IOCType = -1
	if typeStr != "" {
		// Convert string to IOCType
		switch typeStr {
		case "domain":
			iocType = IOCTypeDomain
		case "ip":
			iocType = IOCTypeIP
		case "hash":
			iocType = IOCTypeHash
		case "url":
			iocType = IOCTypeURL
		case "email":
			iocType = IOCTypeEmail
		case "file":
			iocType = IOCTypeFile
		}
	}

	results := s.threatIntel.SearchIOCs(query, iocType, severity, source)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    results,
		"query":   query,
		"type":    typeStr,
		"severity": severity,
		"source":  source,
	})
}

// handleExportIOCs exports IOCs in various formats
func (s *Server) handleExportIOCs(c *gin.Context) {
	format := c.DefaultQuery("format", "json")

	data, err := s.threatIntel.ExportIOCs(format)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	// Set appropriate content type
	switch format {
	case "json":
		c.Header("Content-Type", "application/json")
	case "csv":
		c.Header("Content-Type", "text/csv")
		c.Header("Content-Disposition", "attachment; filename=iocs.csv")
	case "stix":
		c.Header("Content-Type", "application/json")
		c.Header("Content-Disposition", "attachment; filename=iocs.stix")
	}

	c.Data(http.StatusOK, "application/octet-stream", data)
}

// handleStartThreatIntel starts threat intelligence manager
func (s *Server) handleStartThreatIntel(c *gin.Context) {
	if err := s.threatIntel.Start(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat intelligence manager started",
	})
}

// handleStopThreatIntel stops threat intelligence manager
func (s *Server) handleStopThreatIntel(c *gin.Context) {
	s.threatIntel.Stop()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat intelligence manager stopped",
	})
}

// ==================== RESPONSE AUTOMATION HANDLERS ====================

// handleGetPlaybooks returns all playbooks
func (s *Server) handleGetPlaybooks(c *gin.Context) {
	playbooks := s.playbookEngine.ListPlaybooks()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    playbooks,
	})
}

// handleGetPlaybook returns a specific playbook
func (s *Server) handleGetPlaybook(c *gin.Context) {
	id := c.Param("id")

	playbook, err := s.playbookEngine.GetPlaybook(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    playbook,
	})
}

// handleExecutePlaybook executes a playbook
func (s *Server) handleExecutePlaybook(c *gin.Context) {
	id := c.Param("id")
	var request struct {
		TriggerData map[string]interface{} `json:"trigger_data"`
		ExecutedBy  string                 `json:"executed_by"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	if request.ExecutedBy == "" {
		request.ExecutedBy = "api_user"
	}

	executionID, err := s.playbookEngine.ExecutePlaybook(id, request.TriggerData, request.ExecutedBy)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"success":     true,
		"execution_id": executionID,
		"message":     "Playbook execution started",
	})
}

// handleGetPlaybookStatistics returns playbook engine statistics
func (s *Server) handleGetPlaybookStatistics(c *gin.Context) {
	stats := s.playbookEngine.GetStatistics()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    stats,
	})
}

// handleStartPlaybookEngine starts playbook engine
func (s *Server) handleStartPlaybookEngine(c *gin.Context) {
	if err := s.playbookEngine.Start(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Playbook engine started",
	})
}

// handleStopPlaybookEngine stops playbook engine
func (s *Server) handleStopPlaybookEngine(c *gin.Context) {
	s.playbookEngine.Stop()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Playbook engine stopped",
	})
}

// ==================== THREAT HUNTING HANDLERS ====================

// handleGetThreatHuntingQueries returns all threat hunting queries
func (s *Server) handleGetThreatHuntingQueries(c *gin.Context) {
	queries := s.threatHunting.GetQueries()
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    queries,
	})
}

// handleGetThreatHuntingQuery returns a specific threat hunting query
func (s *Server) handleGetThreatHuntingQuery(c *gin.Context) {
	id := c.Param("id")
	query, err := s.threatHunting.GetQuery(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    query,
	})
}

// handleExecuteThreatHunt executes a threat hunting query
func (s *Server) handleExecuteThreatHunt(c *gin.Context) {
	id := c.Param("id")
	var request struct {
		Parameters map[string]interface{} `json:"parameters"`
		ExecutedBy string                 `json:"executed_by"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	if request.ExecutedBy == "" {
		request.ExecutedBy = "api_user"
	}

	executionID, err := s.threatHunting.ExecuteHunt(id, request.Parameters, request.ExecutedBy)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"success":      true,
		"execution_id": executionID,
		"message":      "Threat hunt started",
	})
}

// handleGetThreatHuntExecutions returns all threat hunting executions
func (s *Server) handleGetThreatHuntExecutions(c *gin.Context) {
	executions := s.threatHunting.GetExecutions()
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    executions,
	})
}

// handleGetThreatHuntExecution returns a specific threat hunting execution
func (s *Server) handleGetThreatHuntExecution(c *gin.Context) {
	id := c.Param("id")
	execution, err := s.threatHunting.GetExecution(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    execution,
	})
}

// handleCancelThreatHunt cancels a running threat hunt
func (s *Server) handleCancelThreatHunt(c *gin.Context) {
	id := c.Param("id")
	err := s.threatHunting.CancelExecution(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat hunt cancelled",
	})
}

// handleGetThreatHuntingIOCs returns all threat hunting IOCs
func (s *Server) handleGetThreatHuntingIOCs(c *gin.Context) {
	query := c.Query("q")
	iocType := c.Query("type")
	severity := c.Query("severity")

	var iocs []IOC
	if query != "" || iocType != "" || severity != "" {
		iocs = s.threatHunting.SearchIOCs(query, iocType, severity)
	} else {
		iocs = s.threatHunting.GetIOCs()
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    iocs,
		"query":   query,
		"type":    iocType,
		"severity": severity,
	})
}

// handleGetThreatHuntingIOC returns a specific threat hunting IOC
func (s *Server) handleGetThreatHuntingIOC(c *gin.Context) {
	id := c.Param("id")
	ioc, err := s.threatHunting.GetIOC(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    ioc,
	})
}

// handleCreateThreatHuntingQuery creates a new threat hunting query
func (s *Server) handleCreateThreatHuntingQuery(c *gin.Context) {
	var query HuntQuery
	if err := c.ShouldBindJSON(&query); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	err := s.threatHunting.CreateQuery(query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"success": true,
		"data":    query,
		"message": "Threat hunting query created",
	})
}

// handleUpdateThreatHuntingQuery updates an existing threat hunting query
func (s *Server) handleUpdateThreatHuntingQuery(c *gin.Context) {
	id := c.Param("id")
	var query HuntQuery
	if err := c.ShouldBindJSON(&query); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	query.ID = id // Ensure ID matches URL parameter
	err := s.threatHunting.UpdateQuery(query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    query,
		"message": "Threat hunting query updated",
	})
}

// handleDeleteThreatHuntingQuery deletes a threat hunting query
func (s *Server) handleDeleteThreatHuntingQuery(c *gin.Context) {
	id := c.Param("id")
	err := s.threatHunting.DeleteQuery(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat hunting query deleted",
	})
}

// handleGetThreatHuntingStatistics returns threat hunting statistics
func (s *Server) handleGetThreatHuntingStatistics(c *gin.Context) {
	stats := s.threatHunting.GetStatistics()
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    stats,
	})
}

// handleStartThreatHuntingEngine starts the threat hunting engine
func (s *Server) handleStartThreatHuntingEngine(c *gin.Context) {
	if err := s.threatHunting.Start(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat hunting engine started",
	})
}

// handleStopThreatHuntingEngine stops the threat hunting engine
func (s *Server) handleStopThreatHuntingEngine(c *gin.Context) {
	s.threatHunting.Stop()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Threat hunting engine stopped",
	})
}

// Placeholder handlers for other endpoints
func (s *Server) handleCreateThreatHuntingIOC(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{
		"success": false,
		"message": "Create IOC not implemented",
	})
}

func (s *Server) handleUpdateThreatHuntingIOC(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{
		"success": false,
		"message": "Update IOC not implemented",
	})
}

func (s *Server) handleDeleteThreatHuntingIOC(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{
		"success": false,
		"message": "Delete IOC not implemented",
	})
}
