// *******************************************************************
// src/bird/bird.go
//
// Copyright (C) 2024 iEdon
// Copyright (C) 2026 Luochancy
//
// This file is part of a project derived from peerapi-agent.
// Modified by Luochancy on 2026-06.
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package bird

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PooledConnection represents a connection in the pool
type PooledConnection struct {
	conn     *BirdConn
	lastUsed time.Time
	inUse    bool
	// id       int // Add connection ID for faster lookup
}

// BirdPool manages a pool of BIRD connections
type BirdPool struct {
	sync.RWMutex
	pool                   []*PooledConnection
	available              chan *PooledConnection // Channel for available connections
	poolSize               int
	poolSizeMax            int
	connectionMaxRetries   int
	connectionRetryDelayMs int
	socketPath             string
	shutdown               chan struct{} // Graceful shutdown signal
	closeOnce              sync.Once
	closed                 bool

	dialMu          sync.Mutex
	lastDialFailure time.Time
	dialBackoff     time.Duration
	dialBackoffMin  time.Duration
	dialBackoffMax  time.Duration
}

// ProtocolMetrics represents the metrics for a single BGP protocol/session
type ProtocolMetrics struct {
	State      string
	Since      string
	Info       string
	IPv4Import int64
	IPv4Export int64
	IPv6Import int64
	IPv6Export int64
}

// ProtocolResult represents the result of a single protocol query
type ProtocolResult struct {
	SessionName string
	Metrics     ProtocolMetrics
	Error       error
}

// BatchQuery represents a BIRD query request
type BatchQuery struct {
	SessionName string
	Command     string
}

// BatchResult represents the result of a batch query
type BatchResult struct {
	SessionName string
	Output      string
	Error       error
}

// NewBirdPool creates a new BIRD connection pool
func NewBirdPool(socketPath string, poolSize, poolSizeMax, connectionMaxRetries, connectionRetryDelayMs int) (*BirdPool, error) {
	if poolSize <= 0 {
		poolSize = 1
	}
	if poolSizeMax < poolSize {
		poolSizeMax = poolSize * 4 // Default max is 4x the base pool size
	}
	if connectionMaxRetries <= 0 {
		connectionMaxRetries = 1
	}

	bp := &BirdPool{
		poolSize:               poolSize,
		poolSizeMax:            poolSizeMax,
		connectionMaxRetries:   connectionMaxRetries,
		connectionRetryDelayMs: connectionRetryDelayMs,
		socketPath:             socketPath,
		available:              make(chan *PooledConnection, poolSizeMax), // Buffered channel
		shutdown:               make(chan struct{}),
		dialBackoffMin:         time.Second,
		dialBackoffMax:         30 * time.Second,
	}

	// Initialize connection pool
	for i := range bp.poolSize {
		bc, err := bp.createConnection()
		if err != nil {
			bp.Close()
			return nil, fmt.Errorf("failed to initialize connection %d: %v", i, err)
		}
		pc := &PooledConnection{
			conn:     bc,
			lastUsed: time.Now(),
			// id:       bp.nextID,
		}
		// bp.nextID++
		bp.pool = append(bp.pool, pc)
		// Pre-populate available channel
		bp.available <- pc
	}

	// Start pool maintenance goroutine
	go bp.poolMaintenance()

	return bp, nil
}

func (bp *BirdPool) waitForDialWindow() {
	bp.dialMu.Lock()
	backoff := bp.dialBackoff
	lastFailure := bp.lastDialFailure
	bp.dialMu.Unlock()

	if backoff == 0 {
		return
	}

	waitUntil := lastFailure.Add(backoff)
	sleep := time.Until(waitUntil)
	if sleep > 0 {
		time.Sleep(sleep)
	}
}

func (bp *BirdPool) recordDialFailure() {
	now := time.Now()
	bp.dialMu.Lock()
	if bp.dialBackoff == 0 {
		bp.dialBackoff = bp.dialBackoffMin
	} else {
		bp.dialBackoff *= 2
		if bp.dialBackoff > bp.dialBackoffMax {
			bp.dialBackoff = bp.dialBackoffMax
		}
	}
	bp.lastDialFailure = now
	bp.dialMu.Unlock()
}

func (bp *BirdPool) resetDialBackoff() {
	bp.dialMu.Lock()
	bp.dialBackoff = 0
	bp.lastDialFailure = time.Time{}
	bp.dialMu.Unlock()
}

func (bp *BirdPool) createConnection() (*BirdConn, error) {
	// With retry logic for handling connection / temporary resource unavailability
	var lastError error
	for attempt := 0; attempt < bp.connectionMaxRetries; attempt++ {
		bp.waitForDialWindow()
		bc, err := NewBirdConnection(bp.socketPath)
		if err != nil {
			lastError = err
			bp.recordDialFailure()
			// Retry on connection failure
			if attempt < bp.connectionMaxRetries-1 {
				time.Sleep(time.Duration(bp.connectionRetryDelayMs) * time.Millisecond)
				continue
			}
			return nil, lastError
		}
		bp.resetDialBackoff()

		restricted, restrictErr := bc.Restrict()
		if restrictErr != nil || !restricted {
			if restrictErr == nil {
				restrictErr = fmt.Errorf("failed to enter restricted mode")
			}
			lastError = restrictErr
			bc.Close()
			bp.recordDialFailure()
			// Don't retry restriction failures
			return nil, restrictErr
		}

		return bc, nil
	}

	return nil, fmt.Errorf("failed to create connection after %d attempts, last error: %v", bp.connectionMaxRetries, lastError)
}

func (bp *BirdPool) GetConnection() (*PooledConnection, error) {
	// Fast path: grab an idle connection from the buffered channel
	for {
		select {
		case <-bp.shutdown:
			return nil, fmt.Errorf("connection pool is shutting down")
		case pc := <-bp.available:
			if pc == nil {
				continue
			}
			bp.Lock()
			if bp.closed {
				conn := pc.conn
				pc.conn = nil
				bp.Unlock()
				if conn != nil {
					conn.Close()
				}
				return nil, fmt.Errorf("connection pool is shutting down")
			}
			if pc.conn != nil {
				pc.inUse = true
				pc.lastUsed = time.Now()
				bp.Unlock()
				return pc, nil
			}
			bp.Unlock()
			// Connection was closed by maintenance, continue draining
		default:
			goto createOrWait
		}
	}

createOrWait:
	// Reserve a slot under lock, then dial WITHOUT holding bp.Lock()
	var reserved *PooledConnection
	bp.Lock()
	if bp.closed {
		bp.Unlock()
		return nil, fmt.Errorf("connection pool is shutting down")
	}
	if len(bp.pool) < bp.poolSizeMax {
		reserved = &PooledConnection{
			lastUsed: time.Now(),
			inUse:    true,
		}
		bp.pool = append(bp.pool, reserved)
	}
	bp.Unlock()

	if reserved != nil {
		birdConn, err := bp.createConnection()
		if err != nil {
			// Remove reserved slot on failure
			bp.Lock()
			for i, item := range bp.pool {
				if item == reserved {
					bp.pool = append(bp.pool[:i], bp.pool[i+1:]...)
					break
				}
			}
			bp.Unlock()
			return nil, fmt.Errorf("failed to create new connection: %v", err)
		}

		bp.Lock()
		if bp.closed {
			bp.Unlock()
			birdConn.Close()
			return nil, fmt.Errorf("connection pool is shutting down")
		}
		reserved.conn = birdConn
		reserved.lastUsed = time.Now()
		bp.Unlock()
		return reserved, nil
	}

	// Wait for an available connection with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for {
		select {
		case pc := <-bp.available:
			if pc == nil {
				continue
			}
			bp.Lock()
			if bp.closed {
				conn := pc.conn
				pc.conn = nil
				bp.Unlock()
				if conn != nil {
					conn.Close()
				}
				return nil, fmt.Errorf("connection pool is shutting down")
			}
			if pc.conn != nil {
				pc.inUse = true
				pc.lastUsed = time.Now()
				bp.Unlock()
				return pc, nil
			}
			bp.Unlock()
		case <-ctx.Done():
			return nil, fmt.Errorf("timeout waiting for available connection")
		case <-bp.shutdown:
			return nil, fmt.Errorf("connection pool is shutting down")
		}
	}
}

func (bp *BirdPool) ReleaseConnection(pc *PooledConnection) {
	if pc == nil {
		return
	}

	bp.Lock()
	if bp.closed {
		conn := pc.conn
		pc.conn = nil
		pc.inUse = false
		bp.Unlock()
		if conn != nil {
			conn.Close()
		}
		return
	}
	pc.inUse = false
	pc.lastUsed = time.Now()
	bp.Unlock()

	// Return connection to available pool (non-blocking; bp.available is never closed)
	select {
	case bp.available <- pc:
		// Successfully returned to pool
	default:
		// Channel is full: close and remove from pool to prevent leaks
		bp.Lock()
		conn := pc.conn
		pc.conn = nil
		for i, item := range bp.pool {
			if item == pc {
				bp.pool = append(bp.pool[:i], bp.pool[i+1:]...)
				break
			}
		}
		bp.Unlock()
		if conn != nil {
			conn.Close()
		}
	}
}

// Close closes all connections in the pool safely and idempotently
func (bp *BirdPool) Close() {
	bp.closeOnce.Do(func() {
		close(bp.shutdown)

		bp.Lock()
		bp.closed = true
		poolSnapshot := bp.pool
		bp.pool = nil
		bp.Unlock()

		// Drain any buffered connections without closing bp.available (avoids concurrent send panic)
		for {
			select {
			case pc := <-bp.available:
				if pc != nil && pc.conn != nil {
					pc.conn.Close()
					pc.conn = nil
				}
			default:
				goto drainComplete
			}
		}
	drainComplete:

		for _, pc := range poolSnapshot {
			if pc != nil && pc.conn != nil {
				pc.conn.Close()
				pc.conn = nil
			}
		}
	})
}

// poolMaintenance periodically checks for and removes stale connections
func (bp *BirdPool) poolMaintenance() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			var toClose []*BirdConn
			bp.Lock()
			if !bp.closed && len(bp.pool) > bp.poolSize {
				now := time.Now()
				newPool := make([]*PooledConnection, 0, bp.poolSize)
				for _, pc := range bp.pool {
					if pc == nil {
						continue
					}

					// Keep if in use or if it's part of the base pool size
					if pc.inUse || len(newPool) < bp.poolSize {
						newPool = append(newPool, pc)
						continue
					}

					// Remove if connection is old and unused
					if now.Sub(pc.lastUsed) > 5*time.Minute {
						if pc.conn != nil {
							toClose = append(toClose, pc.conn)
							pc.conn = nil
						}
					} else {
						newPool = append(newPool, pc)
					}
				}
				bp.pool = newPool
			}
			bp.Unlock()
			for _, conn := range toClose {
				conn.Close()
			}
		case <-bp.shutdown:
			return
		}
	}
}

func (bp *BirdPool) WithConnection(fn func(conn *BirdConn) error) error {
	pc, err := bp.GetConnection()
	if err != nil {
		return err
	}
	defer bp.ReleaseConnection(pc)

	bp.RLock()
	conn := pc.conn
	bp.RUnlock()

	if conn == nil {
		newConn, createErr := bp.createConnection()
		if createErr != nil {
			return fmt.Errorf("connection is nil and failed to create new connection: %v", createErr)
		}
		bp.Lock()
		pc.conn = newConn
		conn = newConn
		bp.Unlock()
	}

	err = fn(conn)
	if err != nil {
		// Try to reconnect on error - use atomic replacement
		newConn, reconnErr := bp.createConnection()
		if reconnErr == nil {
			bp.Lock()
			oldConn := pc.conn
			pc.conn = newConn
			conn = newConn
			bp.Unlock()

			// Close old connection safely
			if oldConn != nil {
				oldConn.Close()
			}

			// Retry the operation once with the new connection
			err = fn(conn)
		}
	}
	return err
}

func (bp *BirdPool) ShowStatus() (string, error) {
	var output string
	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		if err := conn.Write("show status"); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	return output, err
}

// ShowProtocols executes "show protocols" and returns the output
func (bp *BirdPool) ShowProtocols() (string, error) {
	var output string
	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		buf.Grow(8192) // Pre-allocate buffer for protocols output
		if err := conn.Write("show protocols"); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	return output, err
}

// ShowProtocolsAll executes "show protocols all <name>" and returns the output
func (bp *BirdPool) ShowProtocolsAll(name string) (string, error) {
	var output string
	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		buf.Grow(4096)
		if err := conn.Write("show protocols all " + name); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	return output, err
}

// ShowRouteAll executes "show route all" and returns the output
func (bp *BirdPool) ShowRouteAll() (string, error) {
	var output string
	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		buf.Grow(65536) // Route table can be large
		if err := conn.Write("show route all"); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	return output, err
}

// ShowRouteForPrefix executes "show route for <prefix>" and returns the output
func (bp *BirdPool) ShowRouteForPrefix(prefix string) (string, error) {
	var output string
	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		buf.Grow(8192)
		if err := conn.Write("show route for " + prefix); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	return output, err
}

// This does not affect by pool size, always use a new conn
func (bp *BirdPool) Configure() (bool, error) {
	bp.waitForDialWindow()
	status, reply, err := bp.configCommand("configure")
	if err != nil {
		return false, err
	}
	switch status {
	case 3:
		return true, nil
	case 4, 5:
		// BIRD can acknowledge a reconfiguration before retiring the old protocols.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			status, reply, err = bp.configCommand("configure status")
			if err != nil {
				return false, err
			}
			if status != 0 {
				break
			}
			if strings.Contains(reply, "Daemon is up and running") {
				return true, nil
			}
		}
	}
	return false, fmt.Errorf("BIRD reconfiguration did not complete (code %d): %s", status, reply)
}

func (bp *BirdPool) configCommand(command string) (int, string, error) {
	bc, err := NewBirdConnection(bp.socketPath)
	if err != nil {
		bp.recordDialFailure()
		return 0, "", err
	}
	bp.resetDialBackoff()
	defer bc.Close()

	if err := bc.Write(command); err != nil {
		return 0, "", err
	}

	var reply bytes.Buffer
	statusCode, err := bc.ReadWithStatus(&reply)
	return statusCode, strings.TrimSpace(reply.String()), err
}

// GetProtocolStatus executes "show protocols all <sessionName>" and extracts route statistics
// Returns route counts for IPv4 and IPv6 (imported and exported), along with protocol state, since time, and info
func (bp *BirdPool) GetProtocolStatus(sessionName string) (string, string, string, int64, int64, int64, int64, error) {
	var output string

	err := bp.WithConnection(func(conn *BirdConn) error {
		var buf bytes.Buffer
		buf.Grow(4096) // Pre-allocate buffer to reduce allocations

		if err := conn.Write("show protocols all " + sessionName); err != nil {
			return err
		}
		if err := conn.Read(&buf); err != nil {
			return err
		}
		output = buf.String()
		return nil
	})
	if err != nil {
		return "", "", "", 0, 0, 0, 0, err
	}

	// Parse the output using optimized byte operations
	return parseProtocolOutput([]byte(output))
}

// parseProtocolOutput optimizes the parsing of BIRD protocol output
func parseProtocolOutput(data []byte) (string, string, string, int64, int64, int64, int64, error) {
	var (
		state      string
		since      string
		info       string
		ipv4Import int64
		ipv4Export int64
		ipv6Import int64
		ipv6Export int64
	)

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return state, since, info, ipv4Import, ipv4Export, ipv6Import, ipv6Export, nil
	}

	lines := bytes.Split(trimmed, []byte("\n"))
	var currentChannel string

	// Parse first data line (after header) for state, since, and info
	if len(lines) > 1 {
		dataLine := bytes.TrimSpace(lines[1])
		fields := bytes.Fields(dataLine)

		// Handles both ISO long (YYYY-MM-DD HH:MM:SS) and ISO short (HH:MM:SS.mmm), with or without Info
		// e.g. xxxx BGP --- up 2025-06-12 16:11:45 Established
		// e.g. xxxx BGP --- up 16:11:45.123 Established
		// e.g. xxxx BGP --- down 16:11:45.123
		if len(fields) >= 4 {
			state = string(fields[3])
			if len(fields) >= 6 && isoDateRe.Match(fields[4]) {
				since = string(fields[4]) + " " + string(fields[5])
				if len(fields) > 6 {
					info = string(bytes.Join(fields[6:], []byte(" ")))
				}
			} else if len(fields) >= 5 {
				since = string(fields[4])
				if len(fields) > 5 {
					info = string(bytes.Join(fields[5:], []byte(" ")))
				}
			}
		}
	}

	if len(lines) <= 2 {
		return state, since, info, ipv4Import, ipv4Export, ipv6Import, ipv6Export, nil
	}

	// Process remaining lines for channel information
	for _, line := range lines[2:] {
		lineStr := string(bytes.TrimSpace(line))

		// Detect channel using regex
		if matches := channelRegex.FindStringSubmatch(lineStr); len(matches) > 1 {
			currentChannel = matches[1]
			continue
		}

		// Check for DOWN state using regex
		if stateDownRegex.Match(bytes.TrimSpace(line)) {
			switch currentChannel {
			case "ipv4":
				ipv4Import = 0
				ipv4Export = 0
			case "ipv6":
				ipv6Import = 0
				ipv6Export = 0
			}
			continue
		}

		// Extract route counts using regex
		if matches := routeLineRegex.FindStringSubmatch(lineStr); len(matches) > 3 {
			imported, err1 := strconv.ParseInt(matches[1], 10, 64)
			exported, err2 := strconv.ParseInt(matches[3], 10, 64)

			if err1 == nil && err2 == nil {
				switch currentChannel {
				case "ipv4":
					ipv4Import = imported
					ipv4Export = exported
				case "ipv6":
					ipv6Import = imported
					ipv6Export = exported
				}
			}
		}
	}

	return state, since, info, ipv4Import, ipv4Export, ipv6Import, ipv6Export, nil
}

// Pre-compiled regex patterns for better performance
var (
	routeLineRegex = regexp.MustCompile(`^Routes:\s+(\d+)\s+imported,(?:\s+(\d+)\s+filtered,)?\s+(\d+)\s+exported(?:,\s+(\d+)\s+preferred)?`)
	channelRegex   = regexp.MustCompile(`^Channel\s+(ipv[46])$`)
	stateDownRegex = regexp.MustCompile(`^State:.*DOWN`)
	isoDateRe      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

	// Additional optimized patterns for protocol parsing
	protocolLineRegex = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$`)
	sinceTimeRegex    = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})`)

	// LG parsing patterns
	routePrefixRegex  = regexp.MustCompile(`^(\S+\s+\S+|\S+)\s+via\s+\S+\s+on\s+(\S+)`)
	routeUnreachable  = regexp.MustCompile(`^(\S+\s+\S+|\S+)\s+\[.*\]\s+\* \(.*\)`)

	// Protocol summary line: name proto table state since... info...
	// Example: dn42_abc456 BGP --- up 2025-06-12 16:11:45 Established
	// Example: dn42_abc456 BGP --- down 2025-06-12 16:11:45 Active
	protoSummaryRe = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)\s+(up|down)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*(.*)`)

	// Route entry: prefix [prefs] * (type) info
	// 172.20.x.x/32         unicast [xxx 2025-06-12 16:11:45 from x.x.x.x] * (100) [ASxxxxx i]
	// 172.20.x.x/32         via 10.x.x.x on dn42_xxx [xxx 14:20 from x.x.x.x] * (100)
	routeEntryRe         = regexp.MustCompile(`^([0-9a-fA-F.:]+/\d+)\s+(.*)$`)
	routeSecondaryPathRe = regexp.MustCompile(`^(unicast|blackhole|unreachable|prohibit|via\s+\S+\s+on\s+\S+)\s+(\[.*)$`)
	routeBracketRe       = regexp.MustCompile(`\[([^\]]+)\]`)

	// Route detail fields
	routeViaRe    = regexp.MustCompile(`via\s+(\S+)\s+on\s+(\S+)`)
	routeDevRe    = regexp.MustCompile(`^dev\s+(\S+)`)
	routeTypeRe   = regexp.MustCompile(`^Type:\s+(.+)`)
	routeFromRe   = regexp.MustCompile(`from\s+([^\s\]]+)`)
	routeMetricRe = regexp.MustCompile(`(?:metric\s+|BGP\.med:\s+)(\d+)`)

	// BGP-level detail field patterns
	bgpStateRe        = regexp.MustCompile(`BGP state:\s+(\S+)`)
	neighborAddrRe    = regexp.MustCompile(`Neighbor address:\s+(\S+)`)
	neighborASRe      = regexp.MustCompile(`Neighbor AS:\s+(\d+)`)
	localASRe         = regexp.MustCompile(`Local AS:\s+(\d+)`)
	neighborIDRe      = regexp.MustCompile(`Neighbor ID:\s+(\S+)`)
	sourceAddrRe      = regexp.MustCompile(`Source address:\s+(\S+)`)
	holdTimerRe       = regexp.MustCompile(`Hold timer:\s+(\S+)`)
	keepaliveTimerRe  = regexp.MustCompile(`Keepalive timer:\s+(\S+)`)
	connectDelayRe    = regexp.MustCompile(`Connect delay:\s+(\S+)`)
	lastErrorRe       = regexp.MustCompile(`Last error:\s+(.+)`)
	sessionRe         = regexp.MustCompile(`Session:\s+(.+)`)
	hostnameRe        = regexp.MustCompile(`Hostname:\s+(.+)`)

	// Channel-level detail field patterns
	channelTableRe       = regexp.MustCompile(`Table:\s+(\S+)`)
	channelPreferenceRe  = regexp.MustCompile(`Preference:\s+(\d+)`)
	channelInputFilterRe = regexp.MustCompile(`Input filter:\s+(.+)`)
	channelOutputFilterRe = regexp.MustCompile(`Output filter:\s+(.+)`)
	channelImportLimitRe = regexp.MustCompile(`Import limit:\s+(\d+)`)
	channelStateRe       = regexp.MustCompile(`State:\s+(\S+)`)
	bgpNextHopRe         = regexp.MustCompile(`BGP Next hop:\s+(.+)`)
	routeChangeLineRe    = regexp.MustCompile(`^\s*(Import|Export)\s+(updates|withdraws):\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)`)
)

// BGPState represents BGP-specific state information
type BGPState struct {
	State           string `json:"state,omitempty"`
	NeighborAddress string `json:"neighbor_address,omitempty"`
	NeighborAS      int64  `json:"neighbor_as,omitempty"`
	LocalAS         int64  `json:"local_as,omitempty"`
	NeighborID      string `json:"neighbor_id,omitempty"`
	SourceAddress   string `json:"source_address,omitempty"`
	HoldTimer       string `json:"hold_timer,omitempty"`
	KeepaliveTimer  string `json:"keepalive_timer,omitempty"`
	ConnectDelay    string `json:"connect_delay,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	Session         string `json:"session,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
}

// ProtocolSummary represents a single protocol from "show protocols"
type ProtocolSummary struct {
	Name    string `json:"name"`
	Proto   string `json:"proto"`
	Table   string `json:"table"`
	State   string `json:"state"`
	Since   string `json:"since"`
	Info    string `json:"info,omitempty"`
}

// ProtocolDetail represents detailed protocol info from "show protocols all <name>"
type ProtocolDetail struct {
	Name         string                     `json:"name"`
	Proto        string                     `json:"proto"`
	Table        string                     `json:"table"`
	State        string                     `json:"state"`
	Since        string                     `json:"since"`
	Info         string                     `json:"info,omitempty"`
	Channels     []ChannelInfo              `json:"channels"`
	BGP          *BGPState                  `json:"bgp,omitempty"`
}

// parseRCSNum parses a route change stat number, treating "---" as 0
func parseRCSNum(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "---" || s == "" {
		return 0
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// RCSCounters holds the 5-column route change stat counters
type RCSCounters struct {
	Received int64 `json:"received,omitempty"`
	Rejected int64 `json:"rejected,omitempty"`
	Filtered int64 `json:"filtered,omitempty"`
	Ignored  int64 `json:"ignored,omitempty"`
	Accepted int64 `json:"accepted,omitempty"`
}

// RouteChangeStats holds per-direction route change counters for a channel
type RouteChangeStats struct {
	ImportUpdates   RCSCounters `json:"import_updates,omitempty"`
	ImportWithdraws RCSCounters `json:"import_withdraws,omitempty"`
	ExportUpdates   RCSCounters `json:"export_updates,omitempty"`
	ExportWithdraws RCSCounters `json:"export_withdraws,omitempty"`
}

// ChannelInfo represents a BIRD channel (ipv4/ipv6)
type ChannelInfo struct {
	Name             string            `json:"name"`
	State            string            `json:"state"`
	Imported         int64             `json:"imported"`
	Exported         int64             `json:"exported"`
	Filtered         int64             `json:"filtered,omitempty"`
	Preferred        int64             `json:"preferred,omitempty"`
	Table            string            `json:"table,omitempty"`
	Preference       int64             `json:"preference,omitempty"`
	InputFilter      string            `json:"input_filter,omitempty"`
	OutputFilter     string            `json:"output_filter,omitempty"`
	ImportLimit      int64             `json:"import_limit,omitempty"`
	RouteChangeStats *RouteChangeStats `json:"route_change_stats,omitempty"`
	BGPNextHop       string            `json:"bgp_next_hop,omitempty"`
}

// RouteEntry represents a single routing table entry
type RouteEntry struct {
	Prefix   string `json:"prefix"`
	Interface string `json:"interface,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Type     string `json:"type,omitempty"`
	Since    string `json:"since,omitempty"`
	From     string `json:"from,omitempty"`
	Metric   int64  `json:"metric,omitempty"`
	Primary  bool   `json:"primary"`
}

// ParseProtocolsSummary parses "show protocols" output into structured data
// BIRD output format:
//
// Name       Proto      Table      State  Since         Info
// dn42_xxx   BGP        ---        up     2025-06-12 16:11:45  Established
// static1    Static     master4    up     2025-01-01 00:00:00
func ParseProtocolsSummary(raw string) []ProtocolSummary {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var result []ProtocolSummary

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Skip header line
		if strings.HasPrefix(line, "Name ") || strings.HasPrefix(line, "name ") {
			continue
		}

		// Try structured regex first
		if m := protoSummaryRe.FindStringSubmatch(line); len(m) >= 6 {
			p := ProtocolSummary{
				Name:  m[1],
				Proto: m[2],
				Table: m[3],
				State: m[4],
				Since: strings.TrimSpace(m[5]),
			}
			if len(m) > 6 {
				p.Info = strings.TrimSpace(m[6])
			}
			result = append(result, p)
			continue
		}

		// Fallback: space-separated fields (handle both 2-token ISO long and 1-token ISO short)
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			p := ProtocolSummary{
				Name:  fields[0],
				Proto: fields[1],
				Table: fields[2],
				State: fields[3],
			}
			if len(fields) >= 6 && isoDateRe.MatchString(fields[4]) {
				p.Since = fields[4] + " " + fields[5]
				if len(fields) >= 7 {
					p.Info = strings.Join(fields[6:], " ")
				}
			} else if len(fields) >= 5 {
				p.Since = fields[4]
				if len(fields) >= 6 {
					p.Info = strings.Join(fields[5:], " ")
				}
			}
			result = append(result, p)
		}
	}

	return result
}

// ParseProtocolDetail parses "show protocols all <name>" output into structured data
// This is more complex as it includes channel information with route counts
func ParseProtocolDetail(raw string) *ProtocolDetail {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) < 2 {
		return nil
	}

	detail := &ProtocolDetail{}

	// Parse first data line (line[1] after header)
	firstLine := strings.TrimSpace(lines[1])
	if m := protoSummaryRe.FindStringSubmatch(firstLine); len(m) >= 6 {
		detail.Name = m[1]
		detail.Proto = m[2]
		detail.Table = m[3]
		detail.State = m[4]
		detail.Since = strings.TrimSpace(m[5])
		if len(m) > 6 {
			detail.Info = strings.TrimSpace(m[6])
		}
	} else {
		fields := strings.Fields(firstLine)
		if len(fields) >= 4 {
			detail.Name = fields[0]
			detail.Proto = fields[1]
			detail.Table = fields[2]
			detail.State = fields[3]
			if len(fields) >= 6 && isoDateRe.MatchString(fields[4]) {
				detail.Since = fields[4] + " " + fields[5]
				if len(fields) >= 7 {
					detail.Info = strings.Join(fields[6:], " ")
				}
			} else if len(fields) >= 5 {
				detail.Since = fields[4]
				if len(fields) >= 6 {
					detail.Info = strings.Join(fields[5:], " ")
				}
			}
		}
	}

	if len(lines) <= 2 {
		return detail
	}

	// Parse BGP-level fields and channels
	var currentChannel *ChannelInfo
	bgp := &BGPState{}
	hasBgpData := false

	for _, line := range lines[2:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Channel header: "Channel ipv4" or "Channel ipv6"
		if m := channelRegex.FindStringSubmatch(line); len(m) > 1 {
			if currentChannel != nil {
				detail.Channels = append(detail.Channels, *currentChannel)
			}
			currentChannel = &ChannelInfo{
				Name:  m[1],
				State: "up",
			}
			continue
		}

		if currentChannel != nil {
			// Channel State: UP / DOWN
			if m := channelStateRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.State = strings.ToLower(m[1])
				continue
			}
			// Channel Table
			if m := channelTableRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.Table = m[1]
				continue
			}
			// Channel Preference
			if m := channelPreferenceRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.Preference, _ = strconv.ParseInt(m[1], 10, 64)
				continue
			}
			// Channel Input filter
			if m := channelInputFilterRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.InputFilter = m[1]
				continue
			}
			// Channel Output filter
			if m := channelOutputFilterRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.OutputFilter = m[1]
				continue
			}
			// Channel Import limit
			if m := channelImportLimitRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.ImportLimit, _ = strconv.ParseInt(m[1], 10, 64)
				continue
			}
			// Routes: N imported, [F filtered,] M exported[, K preferred]
			if m := routeLineRegex.FindStringSubmatch(line); len(m) > 3 {
				currentChannel.Imported, _ = strconv.ParseInt(m[1], 10, 64)
				if m[2] != "" {
					currentChannel.Filtered, _ = strconv.ParseInt(m[2], 10, 64)
				}
				currentChannel.Exported, _ = strconv.ParseInt(m[3], 10, 64)
				if len(m) > 4 && m[4] != "" {
					currentChannel.Preferred, _ = strconv.ParseInt(m[4], 10, 64)
				}
				continue
			}
			// BGP Next hop (per channel)
			if m := bgpNextHopRe.FindStringSubmatch(line); len(m) > 1 {
				currentChannel.BGPNextHop = m[1]
				continue
			}
			// Route change stats line: "Import updates: N N N N N" etc
			if m := routeChangeLineRe.FindStringSubmatch(line); len(m) > 2 {
				if currentChannel.RouteChangeStats == nil {
					currentChannel.RouteChangeStats = &RouteChangeStats{}
				}
				rcs := currentChannel.RouteChangeStats
				counters := RCSCounters{
					Received: parseRCSNum(m[3]),
					Rejected: parseRCSNum(m[4]),
					Filtered: parseRCSNum(m[5]),
					Ignored:  parseRCSNum(m[6]),
					Accepted: parseRCSNum(m[7]),
				}
				direction := m[1]   // Import or Export
				action := m[2]      // updates or withdraws
				switch {
				case direction == "Import" && action == "updates":
					rcs.ImportUpdates = counters
				case direction == "Import" && action == "withdraws":
					rcs.ImportWithdraws = counters
				case direction == "Export" && action == "updates":
					rcs.ExportUpdates = counters
				case direction == "Export" && action == "withdraws":
					rcs.ExportWithdraws = counters
				}
				continue
			}
			continue
		}

		// BGP-level fields (before any channel section)
		if m := bgpStateRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.State = m[1]; hasBgpData = true
			continue
		}
		if m := neighborAddrRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.NeighborAddress = m[1]; hasBgpData = true
			continue
		}
		if m := neighborASRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.NeighborAS, _ = strconv.ParseInt(m[1], 10, 64); hasBgpData = true
			continue
		}
		if m := localASRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.LocalAS, _ = strconv.ParseInt(m[1], 10, 64); hasBgpData = true
			continue
		}
		if m := neighborIDRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.NeighborID = m[1]; hasBgpData = true
			continue
		}
		if m := sourceAddrRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.SourceAddress = m[1]; hasBgpData = true
			continue
		}
		if m := holdTimerRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.HoldTimer = m[1]; hasBgpData = true
			continue
		}
		if m := keepaliveTimerRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.KeepaliveTimer = m[1]; hasBgpData = true
			continue
		}
		if m := connectDelayRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.ConnectDelay = m[1]; hasBgpData = true
			continue
		}
		if m := lastErrorRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.LastError = m[1]; hasBgpData = true
			continue
		}
		if m := sessionRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.Session = m[1]; hasBgpData = true
			continue
		}
		if m := hostnameRe.FindStringSubmatch(line); len(m) > 1 {
			bgp.Hostname = m[1]; hasBgpData = true
			continue
		}
	}

	if currentChannel != nil {
		detail.Channels = append(detail.Channels, *currentChannel)
	}

	if hasBgpData {
		detail.BGP = bgp
	}

	return detail
}

// parseRoutePathHeader builds a RouteEntry from a BIRD route path header line.
func parseRoutePathHeader(prefix, rest string) RouteEntry {
	entry := RouteEntry{
		Prefix:  prefix,
		Primary: strings.Contains(rest, "] *"),
	}

	// Capture initial route type keyword if present (e.g. unicast, blackhole, unreachable, prohibit)
	restFields := strings.Fields(rest)
	if len(restFields) > 0 {
		switch restFields[0] {
		case "unicast", "blackhole", "unreachable", "prohibit":
			entry.Type = restFields[0]
		}
	}

	// Parse first bracket block: [<protocol> <since...> [from <ip>]]
	if m := routeBracketRe.FindStringSubmatch(rest); len(m) > 1 {
		bFields := strings.Fields(m[1])
		if len(bFields) >= 1 {
			entry.Protocol = bFields[0]
		}
		if len(bFields) >= 2 {
			fromIdx := -1
			for i := 1; i < len(bFields); i++ {
				if bFields[i] == "from" {
					fromIdx = i
					break
				}
			}
			if fromIdx >= 0 {
				if fromIdx+1 < len(bFields) {
					entry.From = bFields[fromIdx+1]
				}
				if fromIdx > 1 {
					entry.Since = strings.Join(bFields[1:fromIdx], " ")
				}
			} else {
				entry.Since = strings.Join(bFields[1:], " ")
			}
		}
	}

	// Extract metric if inline
	if m := routeMetricRe.FindStringSubmatch(rest); len(m) > 1 {
		entry.Metric, _ = strconv.ParseInt(m[1], 10, 64)
	}

	// Extract via/on inline (some routes have it on the same line)
	if m := routeViaRe.FindStringSubmatch(rest); len(m) > 2 {
		entry.Interface = m[2]
	}

	return entry
}

// ParseRoutes parses "show route all" output into structured entries
// BIRD2 output format:
// 172.20.x.x/32        unicast [xxx 2025-06-12 16:11:45 from x.x.x.x] * (100) [ASxxxxx i]
//     via 10.x.x.x on dn42_xxx
//     Type: BGP univ
//                      unicast [yyy 2025-06-12 16:12:00 from y.y.y.y] (100) [ASyyyyy i]
//     via 10.y.y.y on dn42_yyy
func ParseRoutes(raw string) []RouteEntry {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var result []RouteEntry

	var currentPrefix string
	var currentEntry *RouteEntry

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			if currentEntry != nil {
				result = append(result, *currentEntry)
				currentEntry = nil
			}
			continue
		}

		// Table header line (e.g. "Table master4:")
		if strings.HasPrefix(line, "Table ") && strings.HasSuffix(line, ":") {
			if currentEntry != nil {
				result = append(result, *currentEntry)
				currentEntry = nil
			}
			currentPrefix = ""
			continue
		}

		// New route entry line starting with an IP/CIDR prefix
		if m := routeEntryRe.FindStringSubmatch(line); len(m) == 3 {
			if currentEntry != nil {
				result = append(result, *currentEntry)
			}
			currentPrefix = m[1]
			entry := parseRoutePathHeader(currentPrefix, m[2])
			currentEntry = &entry
			continue
		}

		// Secondary path for the current prefix (no leading prefix, starts with route action + [...])
		if currentPrefix != "" && routeSecondaryPathRe.MatchString(line) {
			if currentEntry != nil {
				result = append(result, *currentEntry)
			}
			entry := parseRoutePathHeader(currentPrefix, line)
			currentEntry = &entry
			continue
		}

		// Continuation detail lines for currentEntry
		if currentEntry != nil {
			if m := routeViaRe.FindStringSubmatch(line); len(m) > 2 {
				currentEntry.Interface = m[2]
				continue
			}
			if m := routeDevRe.FindStringSubmatch(line); len(m) > 1 && currentEntry.Interface == "" {
				currentEntry.Interface = m[1]
				continue
			}
			if m := routeTypeRe.FindStringSubmatch(line); len(m) > 1 {
				currentEntry.Type = strings.TrimSpace(m[1])
				continue
			}
			if m := routeMetricRe.FindStringSubmatch(line); len(m) > 1 {
				currentEntry.Metric, _ = strconv.ParseInt(m[1], 10, 64)
				continue
			}
			if m := routeFromRe.FindStringSubmatch(line); len(m) > 1 && currentEntry.From == "" {
				currentEntry.From = m[1]
			}
		}
	}

	// Flush last entry
	if currentEntry != nil {
		result = append(result, *currentEntry)
	}

	return result
}

// Compile patterns once at package initialization for optimal performance
func init() {
	// Verify all patterns compile correctly
	patterns := []*regexp.Regexp{
		routeLineRegex,
		channelRegex,
		stateDownRegex,
		protocolLineRegex,
		sinceTimeRegex,
	}

	for i, pattern := range patterns {
		if pattern == nil {
			panic(fmt.Sprintf("Failed to compile regex pattern %d", i))
		}
	}
}
