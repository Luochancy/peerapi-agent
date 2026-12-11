// *******************************************************************
// src/task_session_sync.go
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

// Package main implements the peerapi agent functionality
// This file focuses on session management tasks
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PEERING_STATUS_DELETED = iota
	PEERING_STATUS_DISABLED
	PEERING_STATUS_ENABLED
	PEERING_STATUS_PENDING_APPROVAL
	PEERING_STATUS_QUEUED_FOR_SETUP
	PEERING_STATUS_QUEUED_FOR_DELETE
	PEERING_STATUS_PROBLEM
	PEERING_STATUS_TEARDOWN
)

var (
	// WireGuard public key: base64 encoded
	base64Regex = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)

	// Interface name: alphanumeric start (prevents leading "-" CLI flag injection and "."/".."), up to 15 chars
	interfaceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)

	// Hostname: RFC 1123 compliant
	hostnameRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

	syncSessionsRunning   atomic.Bool
	sessionReconcileMutex sync.Mutex
	sessionStates         = make(map[string]sessionSyncState) // Only accessed by syncSessions.
	sessionIDPattern      = regexp.MustCompile("(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
)

const (
	// ASN_MAX is the maximum valid ASN value
	ASN_MAX = 4294967295 // Maximum ASN value (32-bit unsigned integer)

	// Allowed MTU range (common network interface MTU values)
	MIN_MTU = 1280
	MAX_MTU = 9999
)

// getBgpSessions fetches BGP session information from the PeerAPI server
func getBgpSessions() ([]BgpSession, error) {
	// Create HTTP client with timeout
	client := &http.Client{
		Timeout: time.Duration(cfg.PeerAPI.RequestTimeout) * time.Second,
	}

	// Build request URL
	url := fmt.Sprintf("%s/agent/%s/sessions", cfg.PeerAPI.APIURL, cfg.PeerAPI.RouterUUID)

	// Generate authentication token
	token, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("[GetBGPSessions] failed to generate token: %v", err)
	}

	// Create request
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("[GetBGPSessions] failed to create request: %v", err)
	}

	// Set headers
	setHTTPClientHeader(req, token, false)

	// Send request to PeerAPI
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("[GetBGPSessions] failed to get sessions: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("[GetBGPSessions] failed to get sessions, status code: %d", resp.StatusCode)
	}

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("[GetBGPSessions] failed to read response body: %v", err)
	}

	return decodeSessionSnapshot(body, cfg.PeerAPI.RouterUUID)
}

func decodeSessionSnapshot(body []byte, router string) ([]BgpSession, error) {
	var response struct {
		Code *int            `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("decode session snapshot: %w", err)
	}
	if response.Code == nil || *response.Code != 0 {
		return nil, fmt.Errorf("invalid session snapshot response code")
	}
	var data BgpSessionsResponse
	if err := json.Unmarshal(response.Data, &data); err != nil {
		return nil, fmt.Errorf("decode snapshot data: %w", err)
	}
	if data.BgpSessions == nil {
		return nil, fmt.Errorf("session snapshot must contain a bgpSessions array")
	}

	seen := make(map[string]struct{}, len(data.BgpSessions))
	for i := range data.BgpSessions {
		session := &data.BgpSessions[i]
		if !sessionIDPattern.MatchString(session.UUID) || !strings.EqualFold(session.Router, router) ||
			!sessionIDPattern.MatchString(session.Revision) ||
			session.Status < PEERING_STATUS_DISABLED || session.Status > PEERING_STATUS_TEARDOWN ||
			session.ASN == 0 || session.ASN > ASN_MAX || session.Type == "" || validateInterfaceName(session.Interface) != nil {
			return nil, fmt.Errorf("invalid session snapshot entry at index %d", i)
		}
		session.UUID = strings.ToLower(session.UUID)
		if _, exists := seen[session.UUID]; exists {
			return nil, fmt.Errorf("duplicate session %s in snapshot", session.UUID)
		}
		seen[session.UUID] = struct{}{}
	}
	return data.BgpSessions, nil
}

// reportNewStatusToCenter reports a session status change to the PeerAPI server
func reportNewStatusToCenter(report *SessionModifyRequest) error {
	sessionUUID := report.Session
	// Create HTTP client with timeout
	client := &http.Client{
		Timeout: time.Duration(cfg.PeerAPI.RequestTimeout) * time.Second,
	}

	// Build request URL
	url := fmt.Sprintf("%s/agent/%s/modify", cfg.PeerAPI.APIURL, cfg.PeerAPI.RouterUUID)

	// Generate authentication token
	token, err := generateToken()
	if err != nil {
		return fmt.Errorf("<%s> failed to generate token: %v", sessionUUID, err)
	}

	jsonBody, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("<%s> failed to marshal request body: %v", sessionUUID, err)
	}

	// Create request
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonBody))
	if err != nil {
		return fmt.Errorf("<%s> failed to create request: %v", sessionUUID, err)
	}

	// Set headers
	setHTTPClientHeader(req, token, true)

	// Send request to PeerAPI
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("<%s> failed to notify: %v", sessionUUID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("<%s> failed to notify, status code: %d", sessionUUID, resp.StatusCode)
	}

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("<%s> failed to read response body: %v", sessionUUID, err)
	}

	// Parse response
	var response PeerApiResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return fmt.Errorf("<%s> failed to parse response: %v", sessionUUID, err)
	}

	if response.Code != 0 {
		return fmt.Errorf("<%s> got an error response from PeerAPI: %s", sessionUUID, response.Message)
	}

	return nil
}

type sessionSyncState struct {
	local          BgpSession
	cleaned        bool
	cleanupPending bool
	report         *SessionModifyRequest
}

func reconcileSession(desired BgpSession, previous sessionSyncState, configure, cleanup func(*BgpSession) error) sessionSyncState {
	if previous.report != nil && desired.Revision == previous.report.Revision &&
		desired.Status == previous.report.ExpectedStatus {
		return previous
	}
	if !previous.cleanupPending && reflect.DeepEqual(desired, previous.local) {
		previous.report = nil
		return previous
	}

	result := sessionSyncState{local: desired}
	old := previous.local
	if desired.Status == PEERING_STATUS_PENDING_APPROVAL && (old.UUID == "" || previous.cleaned) {
		result.cleaned = true
		return result
	}
	active := desired.Status == PEERING_STATUS_QUEUED_FOR_SETUP ||
		desired.Status == PEERING_STATUS_ENABLED || desired.Status == PEERING_STATUS_PROBLEM
	var validationErr error
	if active {
		validationErr = validateSessionInputs(&desired)
	}

	resources := &desired
	if old.UUID != "" && !previous.cleaned {
		resources = &old
	}
	identityChanged := resources.Interface != desired.Interface || resources.Type != desired.Type ||
		(isSharedPhysicalType(resources.Type) && (resources.ASN != desired.ASN ||
			resources.IPv4 != desired.IPv4 || resources.IPv6 != desired.IPv6 || resources.IPv6LinkLocal != desired.IPv6LinkLocal))

	if previous.cleanupPending || identityChanged || !active || validationErr != nil {
		if err := cleanup(resources); err != nil {
			log.Printf("[SyncSessions] Cleanup failed for %s (will retry): %v", desired.UUID, err)
			return sessionSyncState{local: *resources, cleanupPending: true}
		}
		result.cleaned = true
	}

	var lastError string
	switch {
	case desired.Status == PEERING_STATUS_QUEUED_FOR_DELETE:
		result.local.Status = PEERING_STATUS_DELETED
	case validationErr != nil:
		result.local.Status = PEERING_STATUS_TEARDOWN
		lastError = fmt.Sprintf("invalid configuration: %s", validationErr)
	case active:
		result.cleaned = false
		result.local.Status = PEERING_STATUS_ENABLED
		if err := configure(&desired); err != nil {
			result.local.Status = PEERING_STATUS_PROBLEM
			lastError = err.Error()
			log.Printf("[SyncSessions] Configuring %s failed: %v", desired.UUID, err)
		}
	}

	if active || desired.Status == PEERING_STATUS_QUEUED_FOR_DELETE {
		result.report = &SessionModifyRequest{
			Session: desired.UUID, Revision: desired.Revision, ExpectedStatus: desired.Status,
			Status: result.local.Status, LastError: lastError,
		}
	}
	return result
}

// mainSessionTask is the main function for session management
func mainSessionTask(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()

	syncInterval := cfg.PeerAPI.SyncInterval
	if syncInterval <= 0 {
		syncInterval = 300
	}
	ticker := time.NewTicker(time.Duration(syncInterval) * time.Second)
	defer ticker.Stop()

	// Sync sessions immediately on startup
	syncSessions()

	for {
		select {
		case <-ctx.Done():
			shutdownStart := time.Now()
			log.Println("[SessionSync] Shutting down session synchronization task...")

			// Perform any session-specific cleanup
			sessionMutex.RLock()
			sessionCount := len(localSessions)
			sessionMutex.RUnlock()
			log.Printf("[SessionSync] Cleaning up %d managed BGP sessions", sessionCount)

			log.Printf("[SessionSync] Session synchronization task shutdown completed in %v", time.Since(shutdownStart))
			return
		case <-ticker.C:
			syncSessions()
		}
	}
}

// syncSessions synchronizes local sessions with the PeerAPI server
func syncSessions() {
	if !syncSessionsRunning.CompareAndSwap(false, true) {
		return
	}
	defer syncSessionsRunning.Store(false)

	remoteSessions, err := getBgpSessions()
	if err != nil {
		log.Printf("[SyncSessions] Failed to get remote sessions: %v", err)
		return
	}

	sessionReconcileMutex.Lock()
	defer sessionReconcileMutex.Unlock()

	log.Printf("[SyncSessions] Syncing %d remote sessions with %d local sessions", len(remoteSessions), len(sessionStates))
	remoteIDs := make(map[string]bool, len(remoteSessions))
	for _, session := range remoteSessions {
		remoteIDs[session.UUID] = true
	}

	// Keep the resource identity for any teardown that fails, even if the server
	// has already forgotten that session.
	for id, previous := range sessionStates {
		if remoteIDs[id] {
			continue
		}
		if !previous.cleaned {
			if err := deleteSession(&previous.local); err != nil {
				log.Printf("[SyncSessions] Cleanup failed for missing session %s (will retry): %v", id, err)
				previous.cleanupPending = true
				sessionStates[id] = previous
				continue
			}
		}
		delete(sessionStates, id)
	}

	nextLocal := make(map[string]BgpSession, len(remoteSessions))
	for _, session := range remoteSessions {
		state := reconcileSession(session, sessionStates[session.UUID], configureSession, deleteSession)
		if state.report != nil {
			if err := reportNewStatusToCenter(state.report); err != nil {
				log.Printf("[SyncSessions] Status update failed for %s: %v", session.UUID, err)
			} else {
				state.report = nil
			}
		}
		sessionStates[session.UUID] = state
		if !state.cleanupPending && state.local.Status != PEERING_STATUS_DELETED {
			nextLocal[session.UUID] = state.local
		}
	}

	sessionMutex.Lock()
	localSessions = nextLocal
	sessionMutex.Unlock()
}

// validateInterfaceName validates network interface names
func validateInterfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name cannot be empty")
	}

	if len(name) > 15 {
		return fmt.Errorf("interface name too long (max 15 characters)")
	}

	if !interfaceNameRegex.MatchString(name) {
		return fmt.Errorf("invalid characters in interface name")
	}

	return nil
}

// validateIPAddress validates IPv4 and IPv6 addresses
func validateIPAddressIfGiven(ipStr string) error {
	if ipStr == "" {
		return nil // Empty IP is allowed in some contexts
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid IP address format")
	}

	return nil
}

// validateWireGuardPublicKey validates WireGuard public keys
func validateWireGuardPublicKey(key string) error {
	if key == "" {
		return fmt.Errorf("WireGuard public key cannot be empty")
	}

	if !base64Regex.MatchString(key) {
		return fmt.Errorf("invalid WireGuard public key format, expected base64 encoded string")
	}

	return nil
}

// validateEndpoint validates endpoint addresses (IP:port or hostname:port)
func validateEndpoint(endpoint, sessionType string) error {
	if endpoint == "" {
		if sessionType == "wireguard" || isSharedPhysicalType(sessionType) {
			return nil // WireGuard can work without endpoint for incoming connections; direct Ethernet and IX use pre-configured interfaces
		}
		return fmt.Errorf("endpoint is required for this session type")
	}

	// GRE / IP6GRE / direct / IX endpoints are bare IPs (no port)
	if isSharedPhysicalType(sessionType) {
		if net.ParseIP(endpoint) == nil {
			return fmt.Errorf("invalid direct/IX endpoint (expected valid IP address)")
		}
		return nil
	}
	switch sessionType {
	case "gre":
		ip := net.ParseIP(endpoint)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid GRE endpoint (expected valid IPv4 address)")
		}
		return nil
	case "ip6gre":
		ip := net.ParseIP(endpoint)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("invalid IP6GRE endpoint (expected valid IPv6 address)")
		}
		return nil
	}

	// Parse endpoint to separate host and port (WireGuard, etc.)
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint format (expected host:port)")
	}

	// Validate port
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("invalid endpoint port number")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("endpoint port number out of valid range (1-65535)")
	}

	// Validate host (can be IP or hostname)
	if ip := net.ParseIP(host); ip == nil {
		// It's a hostname
		if len(host) > 253 {
			return fmt.Errorf("endpoint hostname too long (max 253 characters)")
		}
		if !hostnameRegex.MatchString(host) {
			return fmt.Errorf("invalid endpoint hostname format")
		}
	}

	return nil
}

// validateMTU validates MTU values
func validateMTU(mtu int) error {
	if mtu < MIN_MTU || mtu > MAX_MTU {
		return fmt.Errorf("MTU <%d> must be between %d and %d", mtu, MIN_MTU, MAX_MTU)
	}
	return nil
}

// validateSessionInputs performs comprehensive validation of all session inputs
func validateSessionInputs(session *BgpSession) error {
	// Validate interface name
	if err := validateInterfaceName(session.Interface); err != nil {
		return err
	}

	// Validate IP addresses and enforce address family + link-local scope
	if session.IPv4 != "" {
		ip := net.ParseIP(session.IPv4)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid IPv4 address format")
		}
	}
	if session.IPv6 != "" {
		ip := net.ParseIP(session.IPv6)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("invalid IPv6 address format")
		}
		if ip.IsLinkLocalUnicast() {
			return fmt.Errorf("IPv6 ULA cannot be a link-local address")
		}
	}
	if session.IPv6LinkLocal != "" {
		ip := net.ParseIP(session.IPv6LinkLocal)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("invalid IPv6 link-local address format")
		}
		if !ip.IsLinkLocalUnicast() {
			return fmt.Errorf("IPv6 link-local address must be in fe80::/10")
		}
	}

	// Validate endpoint
	if err := validateEndpoint(session.Endpoint, session.Type); err != nil {
		return err
	}

	// Validate credentials based on session type
	switch session.Type {
	case "wireguard":
		if err := validateWireGuardPublicKey(session.Credential); err != nil {
			return err
		}
	case "gre", "ip6gre", "direct":
		// GRE/IP6GRE/direct sessions do not require credentials, so we skip validation
	default:
		if isIXType(session.Type) {
			// Syntax is valid; missing [[ix]] config is handled during configureIXInterface
			// as recoverable PROBLEM rather than irreversible TEARDOWN.
		} else {
			return fmt.Errorf("unsupported session type")
		}
	}

	// Validate MTU
	if err := validateMTU(session.MTU); err != nil {
		return err
	}

	// Validate ASN (basic range check)
	if session.ASN == 0 || session.ASN > ASN_MAX {
		return fmt.Errorf("invalid ASN value: %s", strconv.FormatUint(uint64(session.ASN), 10))
	}

	return nil
}
