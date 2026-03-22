package main

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// RateLimiterConfig represents rate limiter configuration
type RateLimiterConfig struct {
	RequestsPerSecond float64
	BurstSize         int
	CleanupInterval   time.Duration
}

// RateLimiter manages rate limiting for different clients
type RateLimiter struct {
	clients map[string]*rate.Limiter
	mu      sync.RWMutex
	config  RateLimiterConfig
}

// NewRateLimiter creates a new rate limiter
func NewRateLimiter(config RateLimiterConfig) *RateLimiter {
	rl := &RateLimiter{
		clients: make(map[string]*rate.Limiter),
		config:  config,
	}

	// Start cleanup goroutine
	go rl.cleanup()

	return rl
}

// getClientLimiter gets or creates a limiter for a client
func (rl *RateLimiter) getClientLimiter(clientIP string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limiter, exists := rl.clients[clientIP]
	if !exists {
		limiter = rate.NewLimiter(rate.Limit(rl.config.RequestsPerSecond), rl.config.BurstSize)
		rl.clients[clientIP] = limiter
	}

	return limiter
}

// cleanup removes inactive limiters
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(rl.config.CleanupInterval)
	defer ticker.Stop()

	for range ticker.C {
		rl.mu.Lock()
		for ip, limiter := range rl.clients {
			if limiter.TokensAt(time.Now()) >= float64(rl.config.RequestsPerSecond) {
				delete(rl.clients, ip)
			}
		}
		rl.mu.Unlock()
	}
}

// Middleware creates rate limiting middleware
func (rl *RateLimiter) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		limiter := rl.getClientLimiter(clientIP)

		if !limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Rate limit exceeded",
				"retry_after": rl.config.BurstSize,
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// DDoSProtectionConfig represents DDoS protection configuration
type DDoSProtectionConfig struct {
	Enabled                bool
	MaxConcurrentRequests  int
	RequestTimeout         time.Duration
	BlacklistDuration      time.Duration
	WhitelistIPs          []string
	BlacklistThreshold     int
	BlacklistTimeWindow    time.Duration
}

// DDoSProtection handles DDoS protection
type DDoSProtection struct {
	config      DDoSProtectionConfig
	requests    map[string][]time.Time
	blacklist   map[string]time.Time
	mu          sync.RWMutex
	semaphore   chan struct{}
}

// NewDDoSProtection creates new DDoS protection
func NewDDoSProtection(config DDoSProtectionConfig) *DDoSProtection {
	dp := &DDoSProtection{
		config:    config,
		requests:  make(map[string][]time.Time),
		blacklist: make(map[string]time.Time),
		semaphore: make(chan struct{}, config.MaxConcurrentRequests),
	}

	// Start cleanup goroutine
	go dp.cleanup()

	return dp
}

// isBlacklisted checks if IP is blacklisted
func (dp *DDoSProtection) isBlacklisted(clientIP string) bool {
	dp.mu.RLock()
	defer dp.mu.RUnlock()

	blacklistTime, exists := dp.blacklist[clientIP]
	if !exists {
		return false
	}

	if time.Since(blacklistTime) > dp.config.BlacklistDuration {
		dp.mu.RUnlock()
		dp.mu.Lock()
		delete(dp.blacklist, clientIP)
		dp.mu.Unlock()
		dp.mu.RLock()
		return false
	}

	return true
}

// isWhitelisted checks if IP is whitelisted
func (dp *DDoSProtection) isWhitelisted(clientIP string) bool {
	for _, whitelistedIP := range dp.config.WhitelistIPs {
		if clientIP == whitelistedIP {
			return true
		}
	}
	return false
}

// shouldBlacklist checks if IP should be blacklisted
func (dp *DDoSProtection) shouldBlacklist(clientIP string) bool {
	dp.mu.RLock()
	defer dp.mu.RUnlock()

	requests := dp.requests[clientIP]
	if len(requests) < dp.config.BlacklistThreshold {
		return false
	}

	// Check if threshold was exceeded within time window
	cutoff := time.Now().Add(-dp.config.BlacklistTimeWindow)
	validRequests := 0
	for _, reqTime := range requests {
		if reqTime.After(cutoff) {
			validRequests++
		}
	}

	return validRequests >= dp.config.BlacklistThreshold
}

// blacklistIP adds IP to blacklist
func (dp *DDoSProtection) blacklistIP(clientIP string) {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	dp.blacklist[clientIP] = time.Now()
}

// recordRequest records a request from an IP
func (dp *DDoSProtection) recordRequest(clientIP string) {
	dp.mu.Lock()
	defer dp.mu.Unlock()

	now := time.Now()
	dp.requests[clientIP] = append(dp.requests[clientIP], now)

	// Cleanup old requests
	cutoff := now.Add(-dp.config.BlacklistTimeWindow)
	var validRequests []time.Time
	for _, reqTime := range dp.requests[clientIP] {
		if reqTime.After(cutoff) {
			validRequests = append(validRequests, reqTime)
		}
	}
	dp.requests[clientIP] = validRequests
}

// cleanup removes old data
func (dp *DDoSProtection) cleanup() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		dp.mu.Lock()
		
		// Cleanup old requests
		now := time.Now()
		cutoff := now.Add(-dp.config.BlacklistTimeWindow)
		for ip, requests := range dp.requests {
			var validRequests []time.Time
			for _, reqTime := range requests {
				if reqTime.After(cutoff) {
					validRequests = append(validRequests, reqTime)
				}
			}
			if len(validRequests) == 0 {
				delete(dp.requests, ip)
			} else {
				dp.requests[ip] = validRequests
			}
		}

		// Cleanup expired blacklists
		for ip, blacklistTime := range dp.blacklist {
			if now.Sub(blacklistTime) > dp.config.BlacklistDuration {
				delete(dp.blacklist, ip)
			}
		}

		dp.mu.Unlock()
	}
}

// Middleware creates DDoS protection middleware
func (dp *DDoSProtection) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		
		// Debug logging
		fmt.Printf("DDoS Debug: ClientIP = %s\n", clientIP)
		
		// Always allow localhost and private IPs for development
		if clientIP == "127.0.0.1" || clientIP == "::1" || clientIP == "localhost" ||
		   clientIP == "192.168.88.130" || clientIP == "172.21.16.1" {
			fmt.Printf("DDoS Debug: Allowing localhost IP %s\n", clientIP)
			c.Next()
			return
		}
		
		fmt.Printf("DDoS Debug: DDoS Enabled = %v\n", dp.config.Enabled)
		
		if !dp.config.Enabled {
			c.Next()
			return
		}

		// Check whitelist
		if dp.isWhitelisted(clientIP) {
			c.Next()
			return
		}

		// Check blacklist
		if dp.isBlacklisted(clientIP) {
			fmt.Printf("DDoS Debug: IP %s is blacklisted\n", clientIP)
			c.JSON(http.StatusForbidden, gin.H{
				"error": "IP address is temporarily blocked",
			})
			c.Abort()
			return
		}

		// Record request
		dp.recordRequest(clientIP)

		// Check if should blacklist
		if dp.shouldBlacklist(clientIP) {
			dp.blacklistIP(clientIP)
			c.JSON(http.StatusForbidden, gin.H{
				"error": "IP address has been temporarily blocked due to suspicious activity",
			})
			c.Abort()
			return
		}

		// Rate limiting with semaphore
		select {
		case dp.semaphore <- struct{}{}:
			defer func() { <-dp.semaphore }()
		default:
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Server is experiencing high load, please try again later",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
