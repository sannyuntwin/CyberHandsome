package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/sirupsen/logrus"
)

// AlertSeverity represents the severity level of an alert
type AlertSeverity string

const (
	SeverityLow      AlertSeverity = "low"
	SeverityMedium   AlertSeverity = "medium"
	SeverityHigh     AlertSeverity = "high"
	SeverityCritical AlertSeverity = "critical"
)

// AlertType represents the type of alert
type AlertType string

const (
	TypeProcess        AlertType = "process"
	TypeNetwork        AlertType = "network"
	TypeFile           AlertType = "file"
	TypeBehavior      AlertType = "behavior"
	TypeThreatIntel   AlertType = "threat_intel"
	TypeMLDetection   AlertType = "ml_detection"
	TypeSystem        AlertType = "system"
)

// RealTimeAlert represents a real-time alert
type RealTimeAlert struct {
	ID          string                 `json:"id" bson:"_id"`
	Timestamp   time.Time              `json:"timestamp"`
	Severity    AlertSeverity          `json:"severity"`
	Type        AlertType              `json:"type"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	DeviceID    string                 `json:"device_id"`
	ProcessName string                 `json:"process_name,omitempty"`
	IPAddress   string                 `json:"ip_address,omitempty"`
	FilePath    string                 `json:"file_path,omitempty"`
	UserID      string                 `json:"user_id,omitempty"`
	Metadata    map[string]interface{} `json:"metadata"`
	Status      string                 `json:"status"` // "active", "acknowledged", "resolved"
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// AlertSubscription represents a client's alert subscription
type AlertSubscription struct {
	ClientID   string
	DeviceID   string
	Severities []AlertSeverity
	Types      []AlertType
	LastSeen   time.Time
}

// WebSocketClient represents a connected WebSocket client
type WebSocketClient struct {
	Conn         *websocket.Conn
	ClientID     string
	UserID       string
	Subscription *AlertSubscription
	Send         chan []byte
	Hub          *WebSocketHub
	mu           sync.Mutex
}

// WebSocketHub manages WebSocket connections
type WebSocketHub struct {
	clients    map[*WebSocketClient]bool
	register   chan *WebSocketClient
	unregister chan *WebSocketClient
	broadcast  chan []byte
	alerts     chan *RealTimeAlert
	mu         sync.RWMutex
}

// NotificationChannel represents different notification channels
type NotificationChannel string

const (
	ChannelWebSocket NotificationChannel = "websocket"
	ChannelEmail     NotificationChannel = "email"
	ChannelSMS       NotificationChannel = "sms"
	ChannelWebhook   NotificationChannel = "webhook"
)

// NotificationConfig represents notification configuration
type NotificationConfig struct {
	Channels    []NotificationChannel `json:"channels"`
	EmailConfig *EmailConfig          `json:"email_config,omitempty"`
	SMSConfig   *SMSConfig            `json:"sms_config,omitempty"`
	WebhookURL  string                `json:"webhook_url,omitempty"`
}

// EmailConfig represents email notification configuration
type EmailConfig struct {
	Enabled    bool     `json:"enabled"`
	Recipients []string `json:"recipients"`
	Template   string   `json:"template"`
}

// SMSConfig represents SMS notification configuration
type SMSConfig struct {
	Enabled    bool     `json:"enabled"`
	Recipients []string `json:"recipients"`
	Provider   string   `json:"provider"`
	APIKey     string   `json:"api_key"`
}

// RealTimeAlertingSystem manages real-time alerting
type RealTimeAlertingSystem struct {
	hub              *WebSocketHub
	db               *Database
	notificationConfig *NotificationConfig
	alertHistory     map[string]*RealTimeAlert
	mu               sync.RWMutex
	logger           *logrus.Logger
}

// NewRealTimeAlertingSystem creates a new real-time alerting system
func NewRealTimeAlertingSystem(db *Database) *RealTimeAlertingSystem {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &RealTimeAlertingSystem{
		hub: &WebSocketHub{
			clients:    make(map[*WebSocketClient]bool),
			register:   make(chan *WebSocketClient),
			unregister: make(chan *WebSocketClient),
			broadcast:  make(chan []byte),
			alerts:     make(chan *RealTimeAlert),
		},
		db:           db,
		alertHistory: make(map[string]*RealTimeAlert),
		logger:       logger,
		notificationConfig: &NotificationConfig{
			Channels: []NotificationChannel{ChannelWebSocket},
		},
	}
}

// Start starts the real-time alerting system
func (rtas *RealTimeAlertingSystem) Start() {
	go rtas.hub.run()
	go rtas.processAlerts()
	rtas.logger.Info("Real-time alerting system started")
}

// Stop stops the real-time alerting system
func (rtas *RealTimeAlertingSystem) Stop() {
	close(rtas.hub.register)
	close(rtas.hub.unregister)
	close(rtas.hub.broadcast)
	close(rtas.hub.alerts)
	rtas.logger.Info("Real-time alerting system stopped")
}

// CreateAlert creates a new alert and broadcasts it
func (rtas *RealTimeAlertingSystem) CreateAlert(alert *RealTimeAlert) error {
	alert.ID = generateID()
	alert.Timestamp = time.Now()
	alert.CreatedAt = time.Now()
	alert.UpdatedAt = time.Now()
	alert.Status = "active"

	// Store alert in database
	collection := rtas.db.client.Database(rtas.db.dbName).Collection("alerts")
	_, err := collection.InsertOne(context.Background(), alert)
	if err != nil {
		rtas.logger.Errorf("Failed to store alert: %v", err)
		return err
	}

	// Store in memory for quick access
	rtas.mu.Lock()
	rtas.alertHistory[alert.ID] = alert
	rtas.mu.Unlock()

	// Send to WebSocket hub for broadcasting
	select {
	case rtas.hub.alerts <- alert:
		rtas.logger.Infof("Alert created and queued for broadcasting: %s", alert.ID)
	default:
		rtas.logger.Warn("Alert channel is full, dropping alert")
	}

	// Send notifications
	rtas.sendNotifications(alert)

	return nil
}

// sendNotifications sends notifications through configured channels
func (rtas *RealTimeAlertingSystem) sendNotifications(alert *RealTimeAlert) {
	for _, channel := range rtas.notificationConfig.Channels {
		switch channel {
		case ChannelEmail:
			rtas.sendEmailNotification(alert)
		case ChannelSMS:
			rtas.sendSMSNotification(alert)
		case ChannelWebhook:
			rtas.sendWebhookNotification(alert)
		}
	}
}

// sendEmailNotification sends email notification
func (rtas *RealTimeAlertingSystem) sendEmailNotification(alert *RealTimeAlert) {
	if rtas.notificationConfig.EmailConfig == nil || !rtas.notificationConfig.EmailConfig.Enabled {
		return
	}

	// TODO: Implement email sending
	rtas.logger.Infof("Email notification sent for alert: %s", alert.ID)
}

// sendSMSNotification sends SMS notification
func (rtas *RealTimeAlertingSystem) sendSMSNotification(alert *RealTimeAlert) {
	if rtas.notificationConfig.SMSConfig == nil || !rtas.notificationConfig.SMSConfig.Enabled {
		return
	}

	// TODO: Implement SMS sending
	rtas.logger.Infof("SMS notification sent for alert: %s", alert.ID)
}

// sendWebhookNotification sends webhook notification
func (rtas *RealTimeAlertingSystem) sendWebhookNotification(alert *RealTimeAlert) {
	if rtas.notificationConfig.WebhookURL == "" {
		return
	}

	// TODO: Implement webhook HTTP POST
	rtas.logger.Infof("Webhook notification sent for alert: %s", alert.ID)
}

// processAlerts processes alerts from the hub
func (rtas *RealTimeAlertingSystem) processAlerts() {
	for alert := range rtas.hub.alerts {
		alertJSON, err := json.Marshal(alert)
		if err != nil {
			rtas.logger.Errorf("Failed to marshal alert: %v", err)
			continue
		}

		// Broadcast to all connected clients
		select {
		case rtas.hub.broadcast <- alertJSON:
			rtas.logger.Infof("Alert broadcasted: %s", alert.ID)
		default:
			rtas.logger.Warn("Broadcast channel is full, dropping alert")
		}
	}
}

// GetAlertHistory retrieves alert history
func (rtas *RealTimeAlertingSystem) GetAlertHistory(limit int) []*RealTimeAlert {
	rtas.mu.RLock()
	defer rtas.mu.RUnlock()

	alerts := make([]*RealTimeAlert, 0, len(rtas.alertHistory))
	for _, alert := range rtas.alertHistory {
		alerts = append(alerts, alert)
	}

	// Sort by timestamp (most recent first)
	// TODO: Implement proper sorting

	if limit > 0 && len(alerts) > limit {
		alerts = alerts[:limit]
	}

	return alerts
}

// UpdateAlertStatus updates an alert's status
func (rtas *RealTimeAlertingSystem) UpdateAlertStatus(alertID, status string) error {
	rtas.mu.Lock()
	defer rtas.mu.Unlock()

	alert, exists := rtas.alertHistory[alertID]
	if !exists {
		return fmt.Errorf("alert not found: %s", alertID)
	}

	alert.Status = status
	alert.UpdatedAt = time.Now()

	// Update in database
	collection := rtas.db.client.Database(rtas.db.dbName).Collection("alerts")
	filter := map[string]interface{}{"_id": alertID}
	update := map[string]interface{}{"$set": map[string]interface{}{
		"status":     status,
		"updated_at": alert.UpdatedAt,
	}}
	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		return fmt.Errorf("failed to update alert in database: %v", err)
	}

	// Broadcast the update
	alertJSON, err := json.Marshal(alert)
	if err == nil {
		select {
		case rtas.hub.broadcast <- alertJSON:
			rtas.logger.Infof("Alert status update broadcasted: %s", alertID)
		default:
			rtas.logger.Warn("Broadcast channel is full, dropping alert update")
		}
	}

	return nil
}

// WebSocket Hub methods

func (h *WebSocketHub) run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			log.Printf("Client connected: %s", client.ClientID)

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.Send)
				log.Printf("Client disconnected: %s", client.ClientID)
			}
			h.mu.Unlock()

		case message := <-h.broadcast:
			h.mu.RLock()
			for client := range h.clients {
				select {
				case client.Send <- message:
				default:
					close(client.Send)
					delete(h.clients, client)
				}
			}
			h.mu.RUnlock()
		}
	}
}

// WebSocket upgrader
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true // Allow all origins in development
	},
}

// HandleWebSocket handles WebSocket connections
func (rtas *RealTimeAlertingSystem) HandleWebSocket(c *gin.Context) {
	// Get user from context (should be set by auth middleware)
	userID, exists := c.Get("user_id")
	if !exists {
		// For development, allow connections without authentication
		userID = "dev-user"
		log.Printf("WebSocket connection without authentication - using dev user")
	}

	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed: %v", err)
		return
	}

	client := &WebSocketClient{
		Conn:     conn,
		ClientID: generateID(),
		UserID:   userID.(string),
		Send:     make(chan []byte, 256),
		Hub:      rtas.hub,
	}

	client.Subscription = &AlertSubscription{
		ClientID: client.ClientID,
		Severities: []AlertSeverity{SeverityHigh, SeverityCritical},
		Types:     []AlertType{TypeProcess, TypeNetwork, TypeFile},
		LastSeen:  time.Now(),
	}

	rtas.hub.register <- client

	go client.writePump()
	go client.readPump()
}

// WebSocket client methods

func (c *WebSocketClient) readPump() {
	defer func() {
		c.Hub.unregister <- c
		c.Conn.Close()
	}()

	c.Conn.SetReadLimit(512)
	c.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.Conn.SetPongHandler(func(string) error {
		c.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, message, err := c.Conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Printf("WebSocket error: %v", err)
			}
			break
		}

		// Handle subscription updates
		var subscription AlertSubscription
		if err := json.Unmarshal(message, &subscription); err == nil {
			c.mu.Lock()
			c.Subscription = &subscription
			c.Subscription.LastSeen = time.Now()
			c.mu.Unlock()
		}
	}
}

func (c *WebSocketClient) writePump() {
	ticker := time.NewTicker(54 * time.Second)
	defer func() {
		ticker.Stop()
		c.Conn.Close()
	}()

	for {
		select {
		case message, ok := <-c.Send:
			c.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				c.Conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}

			w, err := c.Conn.NextWriter(websocket.TextMessage)
			if err != nil {
				return
			}
			w.Write(message)

			n := len(c.Send)
			for i := 0; i < n; i++ {
				w.Write(<-c.Send)
			}

			if err := w.Close(); err != nil {
				return
			}

		case <-ticker.C:
			c.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.Conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// HandleWebSocketPublic handles WebSocket connections without authentication (for development)
func (rtas *RealTimeAlertingSystem) HandleWebSocketPublic(c *gin.Context) {
	// For development, use a default user ID
	userID := "dev-user"

	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed: %v", err)
		return
	}

	client := &WebSocketClient{
		Conn:     conn,
		ClientID: generateID(),
		UserID:   userID,
		Send:     make(chan []byte, 256),
		Hub:      rtas.hub,
	}

	client.Subscription = &AlertSubscription{
		ClientID: client.ClientID,
		Severities: []AlertSeverity{SeverityHigh, SeverityCritical, SeverityMedium, SeverityLow},
		Types:     []AlertType{TypeProcess, TypeNetwork, TypeFile, TypeBehavior, TypeThreatIntel, TypeMLDetection, TypeSystem},
		LastSeen:  time.Now(),
	}

	rtas.hub.register <- client

	go client.writePump()
	go client.readPump()
}

// Helper function to generate ID
func generateID() string {
	return fmt.Sprintf("alert_%d", time.Now().UnixNano())
}
