// *******************************************************************
// src/ix.go
//
// Copyright (C) 2026 Luochancy
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package main

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

const ixTypePrefix = "ix:"

var ixIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)

// ixHeartbeatInfo is the public/admin metadata reported in agent heartbeats for each configured IX.
type ixHeartbeatInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Interface     string `json:"interface"`
	IPv4          string `json:"ipv4,omitempty"`
	IPv6          string `json:"ipv6,omitempty"`
	IPv6LinkLocal string `json:"ipv6LinkLocal,omitempty"`
	DefaultMTU    int    `json:"defaultMTU"`
	Subnet4       string `json:"subnet4,omitempty"`
	Subnet6       string `json:"subnet6,omitempty"`
	ManagePeerIP  bool   `json:"managePeerIP,omitempty"`
	Note          string `json:"note,omitempty"`
}

// isIXType returns true when sessionType has the form "ix:<valid-id>".
func isIXType(sessionType string) bool {
	_, ok := extractIXID(sessionType)
	return ok
}

// extractIXID parses the "<id>" part from "ix:<id>" and validates its format.
func extractIXID(sessionType string) (string, bool) {
	if !strings.HasPrefix(sessionType, ixTypePrefix) {
		return "", false
	}
	id := sessionType[len(ixTypePrefix):]
	if !ixIDRegex.MatchString(id) {
		return "", false
	}
	return id, true
}

// isSharedPhysicalType returns true for session types backed by a pre-configured shared interface
// (direct Ethernet or an IX interface), where multiple peers share one OS interface.
func isSharedPhysicalType(sessionType string) bool {
	return sessionType == "direct" || isIXType(sessionType)
}

// findIXConfig looks up a configured [[ix]] entry matching "ix:<id>" (or bare "<id>" via prefix check).
func findIXConfig(sessionType string) (*ixConfig, bool) {
	if cfg == nil {
		return nil, false
	}
	id, ok := extractIXID(sessionType)
	if !ok {
		return nil, false
	}
	for i := range cfg.IX {
		if cfg.IX[i].ID == id {
			return &cfg.IX[i], true
		}
	}
	return nil, false
}

// normalizeAndValidateIXConfigs cleans up and validates all [[ix]] sections loaded from config.toml.
func normalizeAndValidateIXConfigs(c *config) error {
	seenIDs := make(map[string]struct{}, len(c.IX))
	seenIfaces := make(map[string]string, len(c.IX))
	directIface := strings.TrimSpace(c.Direct.DefaultInterface)
	for i := range c.IX {
		ix := &c.IX[i]
		ix.ID = strings.TrimSpace(ix.ID)
		ix.Name = strings.TrimSpace(ix.Name)
		ix.Interface = strings.TrimSpace(ix.Interface)
		ix.LocalIPv4 = strings.TrimSpace(ix.LocalIPv4)
		ix.LocalIPv6 = strings.TrimSpace(ix.LocalIPv6)
		ix.LocalIPv6LinkLocal = strings.TrimSpace(ix.LocalIPv6LinkLocal)
		ix.Subnet4 = strings.TrimSpace(ix.Subnet4)
		ix.Subnet6 = strings.TrimSpace(ix.Subnet6)
		ix.Note = strings.TrimSpace(ix.Note)

		if !ixIDRegex.MatchString(ix.ID) {
			return fmt.Errorf("invalid [[ix]] id %q: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$", ix.ID)
		}
		if _, dup := seenIDs[ix.ID]; dup {
			return fmt.Errorf("duplicate [[ix]] id %q", ix.ID)
		}
		seenIDs[ix.ID] = struct{}{}

		if err := validateInterfaceName(ix.Interface); err != nil {
			return fmt.Errorf("invalid [[ix]] (%s) interface %q: %w", ix.ID, ix.Interface, err)
		}
		if prevID, dupIface := seenIfaces[ix.Interface]; dupIface {
			return fmt.Errorf("duplicate [[ix]] interface %q shared by %q and %q", ix.Interface, prevID, ix.ID)
		}
		if directIface != "" && ix.Interface == directIface {
			return fmt.Errorf("[[ix]] (%s) interface %q conflicts with [direct].defaultInterface", ix.ID, ix.Interface)
		}
		seenIfaces[ix.Interface] = ix.ID

		if ix.Name == "" {
			ix.Name = ix.ID
		}
		if ix.DefaultMTU == 0 {
			ix.DefaultMTU = 1500
		} else if err := validateMTU(ix.DefaultMTU); err != nil {
			return fmt.Errorf("invalid [[ix]] (%s) defaultMTU: %w", ix.ID, err)
		}
		if ix.DN42BandwidthCommunity == 0 {
			if c.Direct.DN42BandwidthCommunity > 0 {
				ix.DN42BandwidthCommunity = c.Direct.DN42BandwidthCommunity
			} else {
				ix.DN42BandwidthCommunity = 24
			}
		}
		if ix.DN42InterfaceSecurityCommunity == 0 {
			if c.Direct.DN42InterfaceSecurityCommunity > 0 {
				ix.DN42InterfaceSecurityCommunity = c.Direct.DN42InterfaceSecurityCommunity
			} else {
				ix.DN42InterfaceSecurityCommunity = 34
			}
		}

		var parsedLocalV4, parsedLocalV6 net.IP
		if ix.LocalIPv4 != "" {
			ip := net.ParseIP(stripCIDRSuffix(ix.LocalIPv4))
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid [[ix]] (%s) localIPv4 %q: expected IPv4 address", ix.ID, ix.LocalIPv4)
			}
			parsedLocalV4 = ip
		}
		if ix.LocalIPv6 != "" {
			ip := net.ParseIP(stripCIDRSuffix(ix.LocalIPv6))
			if ip == nil || ip.To4() != nil || ip.IsLinkLocalUnicast() {
				return fmt.Errorf("invalid [[ix]] (%s) localIPv6 %q: expected non-link-local IPv6 address", ix.ID, ix.LocalIPv6)
			}
			parsedLocalV6 = ip
		}
		if ix.LocalIPv6LinkLocal != "" {
			ip := net.ParseIP(stripCIDRSuffix(ix.LocalIPv6LinkLocal))
			if ip == nil || ip.To4() != nil || !ip.IsLinkLocalUnicast() {
				return fmt.Errorf("invalid [[ix]] (%s) localIPv6LinkLocal %q: expected IPv6 link-local (fe80::/10)", ix.ID, ix.LocalIPv6LinkLocal)
			}
		}
		if !ix.ManagePeerIP && ix.LocalIPv4 == "" && ix.LocalIPv6 == "" && ix.LocalIPv6LinkLocal == "" {
			return fmt.Errorf("[[ix]] (%s) must configure at least one of localIPv4, localIPv6, or localIPv6LinkLocal when managePeerIP is false", ix.ID)
		}

		if ix.Subnet4 != "" {
			ip, ipNet, err := net.ParseCIDR(ix.Subnet4)
			if err != nil || ip.To4() == nil {
				return fmt.Errorf("invalid [[ix]] (%s) subnet4 %q: expected IPv4 CIDR", ix.ID, ix.Subnet4)
			}
			if parsedLocalV4 != nil && !ipNet.Contains(parsedLocalV4) {
				return fmt.Errorf("[[ix]] (%s) localIPv4 %q is outside subnet4 %q", ix.ID, ix.LocalIPv4, ix.Subnet4)
			}
		}
		if ix.Subnet6 != "" {
			ip, ipNet, err := net.ParseCIDR(ix.Subnet6)
			if err != nil || ip.To4() != nil {
				return fmt.Errorf("invalid [[ix]] (%s) subnet6 %q: expected IPv6 CIDR", ix.ID, ix.Subnet6)
			}
			if parsedLocalV6 != nil && !ipNet.Contains(parsedLocalV6) {
				return fmt.Errorf("[[ix]] (%s) localIPv6 %q is outside subnet6 %q", ix.ID, ix.LocalIPv6, ix.Subnet6)
			}
		}
	}
	return nil
}

// resolveIXLocalIPs returns effective local IPs for an IX config, falling back to cfg.IP.* only when managePeerIP is true.
func resolveIXLocalIPs(ix *ixConfig) (string, string, string) {
	if ix == nil {
		return "", "", ""
	}
	v4, v6, v6ll := ix.LocalIPv4, ix.LocalIPv6, ix.LocalIPv6LinkLocal
	if ix.ManagePeerIP && cfg != nil {
		if v4 == "" {
			v4 = cfg.IP.IPv4
		}
		if v6 == "" {
			v6 = cfg.IP.IPv6
		}
		if v6ll == "" {
			v6ll = cfg.IP.IPv6LinkLocal
		}
	}
	return v4, v6, v6ll
}

// getIXSummaryList builds the heartbeat metadata list for all configured IX interfaces.
// Returns an empty non-nil slice when no IX is configured so JSON encodes as [] instead of null.
func getIXSummaryList() []ixHeartbeatInfo {
	if cfg == nil || len(cfg.IX) == 0 {
		return []ixHeartbeatInfo{}
	}
	list := make([]ixHeartbeatInfo, 0, len(cfg.IX))
	for i := range cfg.IX {
		ix := &cfg.IX[i]
		v4, v6, v6ll := resolveIXLocalIPs(ix)
		list = append(list, ixHeartbeatInfo{
			ID:            ix.ID,
			Name:          ix.Name,
			Interface:     ix.Interface,
			IPv4:          v4,
			IPv6:          v6,
			IPv6LinkLocal: v6ll,
			DefaultMTU:    ix.DefaultMTU,
			Subnet4:       ix.Subnet4,
			Subnet6:       ix.Subnet6,
			ManagePeerIP:  ix.ManagePeerIP,
			Note:          ix.Note,
		})
	}
	return list
}

// validateIXPeerIP verifies a peer's IP address on an IX interface:
// - when managePeerIP=false, rejects address families that have no local IP configured on this IX
// - rejects addresses identical to our own IX local IP
// - if a peering LAN subnet CIDR is configured for that family, enforces membership in that subnet
// - otherwise falls back to standard validateInterfaceIP checks
func validateIXPeerIP(peerIPStr, localIPStr, subnetCIDR, label string, managePeerIP bool) error {
	if peerIPStr == "" {
		return nil
	}
	if !managePeerIP && strings.TrimSpace(localIPStr) == "" {
		return fmt.Errorf("IX does not support %s peering (no local %s configured)", label, label)
	}
	peerIP := net.ParseIP(peerIPStr)
	if peerIP == nil {
		return fmt.Errorf("invalid %s address %q", label, peerIPStr)
	}
	if localClean := stripCIDRSuffix(localIPStr); localClean != "" {
		if localIP := net.ParseIP(localClean); localIP != nil && localIP.Equal(peerIP) {
			return fmt.Errorf("%s address %s cannot match local IX address", label, peerIPStr)
		}
	}
	if subnetCIDR != "" {
		_, ipNet, err := net.ParseCIDR(subnetCIDR)
		if err != nil {
			return fmt.Errorf("invalid IX %s subnet %q: %w", label, subnetCIDR, err)
		}
		if !ipNet.Contains(peerIP) {
			return fmt.Errorf("%s address %s is outside IX peering subnet %s", label, peerIPStr, subnetCIDR)
		}
		return nil
	}
	if allowed, err := validateInterfaceIP(peerIPStr); !allowed {
		return fmt.Errorf("%s address %s validation failed: %v", label, peerIPStr, err)
	}
	return nil
}
