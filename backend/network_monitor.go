package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// NetworkConnection represents a network connection
type NetworkConnection struct {
	Timestamp    time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID     string    `json:"device_id" bson:"device_id"`
	Protocol     string    `json:"protocol" bson:"protocol"`
	SrcIP        string    `json:"src_ip" bson:"src_ip"`
	SrcPort      uint16    `json:"src_port" bson:"src_port"`
	DstIP        string    `json:"dst_ip" bson:"dst_ip"`
	DstPort      uint16    `json:"dst_port" bson:"dst_port"`
	ProcessName  string    `json:"process_name" bson:"process_name"`
	ProcessPID   int32     `json:"process_pid" bson:"process_pid"`
	BytesSent    uint64    `json:"bytes_sent" bson:"bytes_sent"`
	BytesReceived uint64   `json:"bytes_received" bson:"bytes_received"`
	Duration     time.Duration `json:"duration" bson:"duration"`
	ConnectionState string   `json:"connection_state" bson:"connection_state"`
}

// DNSQuery represents a DNS query
type DNSQuery struct {
	Timestamp   time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID    string    `json:"device_id" bson:"device_id"`
	QueryType   string    `json:"query_type" bson:"query_type"`
	QueryName   string    `json:"query_name" bson:"query_name"`
	ResponseIPs []string  `json:"response_ips" bson:"response_ips"`
	ProcessName string    `json:"process_name" bson:"process_name"`
	ProcessPID  int32     `json:"process_pid" bson:"process_pid"`
	ResponseCode int      `json:"response_code" bson:"response_code"`
}

// NetworkThreat represents a network-based threat
type NetworkThreat struct {
	Timestamp      time.Time `json:"timestamp" bson:"timestamp"`
	DeviceID       string    `json:"device_id" bson:"device_id"`
	ThreatType     string    `json:"threat_type" bson:"threat_type"`
	Severity       string    `json:"severity" bson:"severity"`
	Description    string    `json:"description" bson:"description"`
	SrcIP          string    `json:"src_ip" bson:"src_ip"`
	DstIP          string    `json:"dst_ip" bson:"dst_ip"`
	DstPort        uint16    `json:"dst_port" bson:"dst_port"`
	Protocol       string    `json:"protocol" bson:"protocol"`
	ProcessName    string    `json:"process_name" bson:"process_name"`
	ProcessPID     int32     `json:"process_pid" bson:"process_pid"`
	Confidence     float64   `json:"confidence" bson:"confidence"`
	RuleName       string    `json:"rule_name" bson:"rule_name"`
}

// NetworkMonitor handles network traffic monitoring
type NetworkMonitor struct {
	db           *Database
	deviceID     string
	handle       *pcap.Handle
	connections  map[string]*NetworkConnection
	dnsQueries   []DNSQuery
	threatRules  []NetworkThreatRule
	isRunning    bool
	stopChannel  chan bool
}

// NetworkThreatRule represents a network threat detection rule
type NetworkThreatRule struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Severity     string   `json:"severity"`
	Protocol     string   `json:"protocol"`
	DstPort      uint16   `json:"dst_port"`
	DstIPPattern string   `json:"dst_ip_pattern"`
	DomainPattern string   `json:"domain_pattern"`
	ProcessNames []string `json:"process_names"`
	Enabled      bool     `json:"enabled"`
}

// NewNetworkMonitor creates a new network monitor
func NewNetworkMonitor(db *Database, deviceID string) *NetworkMonitor {
	return &NetworkMonitor{
		db:          db,
		deviceID:    deviceID,
		connections:  make(map[string]*NetworkConnection),
		dnsQueries:  make([]DNSQuery, 0),
		threatRules: getDefaultNetworkThreatRules(),
		isRunning:   false,
		stopChannel: make(chan bool),
	}
}

// getDefaultNetworkThreatRules returns default network threat detection rules
func getDefaultNetworkThreatRules() []NetworkThreatRule {
	return []NetworkThreatRule{
		{
			Name:         "Suspicious DNS Query",
			Description:  "Detects queries to known malicious domains",
			Severity:     "high",
			Protocol:     "udp",
			DstPort:      53,
			DomainPattern: `.*\.onion$|.*\.tk$|.*\.ml$`,
			Enabled:      true,
		},
		{
			Name:         "Tor Network Access",
			Description:  "Detects connections to Tor network",
			Severity:     "medium",
			Protocol:     "tcp",
			DstPort:      0,
			DstIPPattern: `^10\..*|^172\.16\..*|^192\.168\..*|^127\..*`,
			Enabled:      true,
		},
		{
			Name:         "Suspicious Port Connection",
			Description:  "Detects connections to suspicious ports",
			Severity:     "medium",
			Protocol:     "tcp",
			DstPort:      4444,
			Enabled:      true,
		},
		{
			Name:         "Cryptocurrency Mining",
			Description:  "Detects cryptocurrency mining connections",
			Severity:     "low",
			Protocol:     "tcp",
			DstPort:      0,
			DomainPattern: `.*pool\..*|.*mine\..*|.*crypto\..*`,
			Enabled:      true,
		},
	}
}

// Start begins network monitoring
func (nm *NetworkMonitor) Start(interfaceName string) error {
	if nm.isRunning {
		return fmt.Errorf("network monitor is already running")
	}

	// Open network interface
	handle, err := pcap.OpenLive(interfaceName, 1600, true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("failed to open network interface: %v", err)
	}

	// Set filter to capture TCP and UDP packets
	if err := handle.SetBPFFilter("tcp or udp"); err != nil {
		return fmt.Errorf("failed to set BPF filter: %v", err)
	}

	nm.handle = handle
	nm.isRunning = true

	// Start packet processing goroutine
	go nm.processPackets()

	// Start periodic cleanup goroutine
	go nm.cleanupRoutine()

	return nil
}

// Stop stops network monitoring
func (nm *NetworkMonitor) Stop() {
	if !nm.isRunning {
		return
	}

	nm.isRunning = false
	nm.stopChannel <- true

	if nm.handle != nil {
		nm.handle.Close()
	}
}

// processPackets processes network packets
func (nm *NetworkMonitor) processPackets() {
	packetSource := gopacket.NewPacketSource(nm.handle, nm.handle.LinkType())
	
	for nm.isRunning {
		select {
		case <-nm.stopChannel:
			return
		case packet := <-packetSource.Packets():
			nm.analyzePacket(packet)
		}
	}
}

// analyzePacket analyzes a network packet
func (nm *NetworkMonitor) analyzePacket(packet gopacket.Packet) {
	// Extract layers
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return
	}

	ip, _ := ipLayer.(*layers.IPv4)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	udpLayer := packet.Layer(layers.LayerTypeUDP)

	var protocol string
	var srcPort, dstPort uint16

	if tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		protocol = "tcp"
		srcPort = uint16(tcp.SrcPort)
		dstPort = uint16(tcp.DstPort)
	} else if udpLayer != nil {
		udp, _ := udpLayer.(*layers.UDP)
		protocol = "udp"
		srcPort = uint16(udp.SrcPort)
		dstPort = uint16(udp.DstPort)
	} else {
		return
	}

	// Create connection key
	connKey := fmt.Sprintf("%s:%d-%s:%d", ip.SrcIP, srcPort, ip.DstIP, dstPort)

	// Update or create connection record
	if conn, exists := nm.connections[connKey]; exists {
		conn.Duration = time.Since(conn.Timestamp)
		// Update bytes sent/received (simplified)
		conn.BytesSent += uint64(len(packet.Data()))
	} else {
		// New connection
		conn := &NetworkConnection{
			Timestamp:      time.Now(),
			DeviceID:       nm.deviceID,
			Protocol:       protocol,
			SrcIP:          ip.SrcIP.String(),
			SrcPort:        srcPort,
			DstIP:          ip.DstIP.String(),
			DstPort:        dstPort,
			ConnectionState: "established",
		}
		nm.connections[connKey] = conn

		// Check for threats
		nm.checkNetworkThreats(conn)
	}

	// Check for DNS queries
	if dstPort == 53 && protocol == "udp" {
		nm.analyzeDNSQuery(packet)
	}
}

// analyzeDNSQuery analyzes DNS queries
func (nm *NetworkMonitor) analyzeDNSQuery(packet gopacket.Packet) {
	// Extract DNS layer
	dnsLayer := packet.Layer(layers.LayerTypeDNS)
	if dnsLayer == nil {
		return
	}

	dns, _ := dnsLayer.(*layers.DNS)
	
	// Process DNS questions
	for _, question := range dns.Questions {
		// Convert DNS type to string
		var queryType string
		switch question.Type {
		case layers.DNSTypeA:
			queryType = "A"
		case layers.DNSTypeAAAA:
			queryType = "AAAA"
		case layers.DNSTypeCNAME:
			queryType = "CNAME"
		case layers.DNSTypeMX:
			queryType = "MX"
		case layers.DNSTypeTXT:
			queryType = "TXT"
		case layers.DNSTypeNS:
			queryType = "NS"
		case layers.DNSTypeSOA:
			queryType = "SOA"
		default:
			queryType = fmt.Sprintf("Type%d", question.Type)
		}
		
		query := DNSQuery{
			Timestamp:   time.Now(),
			DeviceID:    nm.deviceID,
			QueryType:   queryType,
			QueryName:   string(question.Name),
			ResponseIPs: make([]string, 0),
			ResponseCode: int(dns.ResponseCode),
		}

		// Extract response IPs
		for _, answer := range dns.Answers {
			if answer.IP != nil {
				query.ResponseIPs = append(query.ResponseIPs, answer.IP.String())
			}
		}

		nm.dnsQueries = append(nm.dnsQueries, query)

		// Check for suspicious domains
		nm.checkDNSThreats(&query)
	}
}

// checkNetworkThreats checks for network-based threats
func (nm *NetworkMonitor) checkNetworkThreats(conn *NetworkConnection) {
	for _, rule := range nm.threatRules {
		if !rule.Enabled {
			continue
		}

		if nm.matchesNetworkRule(conn, &rule) {
			threat := NetworkThreat{
				Timestamp:   time.Now(),
				DeviceID:    nm.deviceID,
				ThreatType:  rule.Name,
				Severity:    rule.Severity,
				Description: rule.Description,
				SrcIP:       conn.SrcIP,
				DstIP:       conn.DstIP,
				DstPort:     conn.DstPort,
				Protocol:    conn.Protocol,
				Confidence:  0.8,
				RuleName:    rule.Name,
			}

			// Store threat in database
			go nm.storeNetworkThreat(threat)
		}
	}
}

// checkDNSThreats checks for DNS-based threats
func (nm *NetworkMonitor) checkDNSThreats(query *DNSQuery) {
	// Check for suspicious domain patterns
	suspiciousPatterns := []string{
		`.*\.onion$`,
		`.*\.tk$`,
		`.*\.ml$`,
		`.*\.ga$`,
		`.*\.cf$`,
		`.*malware.*`,
		`.*phishing.*`,
		`.*botnet.*`,
	}

	for _, pattern := range suspiciousPatterns {
		matched, _ := regexp.MatchString(pattern, strings.ToLower(query.QueryName))
		if matched {
			threat := NetworkThreat{
				Timestamp:   time.Now(),
				DeviceID:    nm.deviceID,
				ThreatType:  "Suspicious DNS Query",
				Severity:    "medium",
				Description: fmt.Sprintf("Suspicious DNS query to: %s", query.QueryName),
				Protocol:    "dns",
				Confidence:  0.7,
				RuleName:    "DNS Pattern Match",
			}

			go nm.storeNetworkThreat(threat)
			break
		}
	}
}

// matchesNetworkRule checks if a connection matches a threat rule
func (nm *NetworkMonitor) matchesNetworkRule(conn *NetworkConnection, rule *NetworkThreatRule) bool {
	// Check protocol
	if rule.Protocol != "" && !strings.EqualFold(conn.Protocol, rule.Protocol) {
		return false
	}

	// Check destination port
	if rule.DstPort > 0 && conn.DstPort != rule.DstPort {
		return false
	}

	// Check destination IP pattern
	if rule.DstIPPattern != "" {
		matched, _ := regexp.MatchString(rule.DstIPPattern, conn.DstIP)
		if !matched {
			return false
		}
	}

	return true
}

// storeNetworkThreat stores a network threat in the database
func (nm *NetworkMonitor) storeNetworkThreat(threat NetworkThreat) {
	// Convert to LogEntry for storage
	logEntry := LogEntry{
		DeviceID:  threat.DeviceID,
		Timestamp:  threat.Timestamp,
		LogType:    "network_threat",
		Processes: []ProcessInfo{
			{
				Name:        threat.ProcessName,
				PID:         threat.ProcessPID,
				Timestamp:   threat.Timestamp,
				CmdLine:     fmt.Sprintf("Network threat: %s", threat.Description),
			},
		},
	}

	if err := nm.db.InsertLog(logEntry); err != nil {
		// Log error but don't stop monitoring
		// In production, this should go to a proper logging system
	}
}

// cleanupRoutine performs periodic cleanup of old connections
func (nm *NetworkMonitor) cleanupRoutine() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for nm.isRunning {
		select {
		case <-nm.stopChannel:
			return
		case <-ticker.C:
			nm.cleanupOldConnections()
		}
	}
}

// cleanupOldConnections removes old connection records
func (nm *NetworkMonitor) cleanupOldConnections() {
	cutoff := time.Now().Add(-10 * time.Minute)
	
	for key, conn := range nm.connections {
		if conn.Timestamp.Before(cutoff) {
			delete(nm.connections, key)
		}
	}

	// Also cleanup old DNS queries (keep last 1000)
	if len(nm.dnsQueries) > 1000 {
		nm.dnsQueries = nm.dnsQueries[len(nm.dnsQueries)-1000:]
	}
}

// GetActiveConnections returns currently active connections
func (nm *NetworkMonitor) GetActiveConnections() []NetworkConnection {
	connections := make([]NetworkConnection, 0, len(nm.connections))
	for _, conn := range nm.connections {
		connections = append(connections, *conn)
	}
	return connections
}

// GetRecentDNSQueries returns recent DNS queries
func (nm *NetworkMonitor) GetRecentDNSQueries(limit int) []DNSQuery {
	if limit <= 0 || limit > len(nm.dnsQueries) {
		limit = len(nm.dnsQueries)
	}
	
	start := len(nm.dnsQueries) - limit
	return nm.dnsQueries[start:]
}

// AddThreatRule adds a new threat detection rule
func (nm *NetworkMonitor) AddThreatRule(rule NetworkThreatRule) {
	nm.threatRules = append(nm.threatRules, rule)
}

// RemoveThreatRule removes a threat detection rule by name
func (nm *NetworkMonitor) RemoveThreatRule(name string) {
	for i, rule := range nm.threatRules {
		if rule.Name == name {
			nm.threatRules = append(nm.threatRules[:i], nm.threatRules[i+1:]...)
			break
		}
	}
}

// GetThreatRules returns all threat detection rules
func (nm *NetworkMonitor) GetThreatRules() []NetworkThreatRule {
	return nm.threatRules
}
