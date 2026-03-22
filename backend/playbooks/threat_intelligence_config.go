package main

import (
	"time"
)

// CreateDefaultThreatIntelConfig creates default threat intelligence configuration
func CreateDefaultThreatIntelConfig() ThreatIntelConfig {
	return ThreatIntelConfig{
		Enabled:              true,
		UpdateInterval:       1 * time.Hour,
		RetentionPeriod:      30 * 24 * time.Hour, // 30 days
		MaxIOCsPerFeed:       1000,
		APIKeys: map[string]string{
			"virustotal": "",
			"otx":         "",
			"misp":        "",
			"misp_url":    "",
		},
		FeedsEnabled: []string{
			"virustotal",
			"otx",
			"misp",
		},
		AutoEnrich:            true,
		ReputationThreshold:  0.7,
	}
}
