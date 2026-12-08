// *******************************************************************
// src/ix_test.go
//
// Copyright (C) 2026 Luochancy
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExtractAndFindIXConfig(t *testing.T) {
	origCfg := cfg
	defer func() { cfg = origCfg }()

	c := &config{
		Direct: directConfig{
			DefaultInterface:               "eth0",
			DN42BandwidthCommunity:         25,
			DN42InterfaceSecurityCommunity: 34,
		},
		IX: []ixConfig{
			{
				ID:        "dn42ix-hk",
				Name:      "DN42 IX HK",
				Interface: "ix-dn42hk",
				LocalIPv4: "172.23.10.1",
				LocalIPv6: "fd42:10::1",
				Subnet4:   "172.23.10.0/24",
				Subnet6:   "fd42:10::/64",
			},
			{
				ID:           "moeix",
				Interface:    "eth1.100",
				ManagePeerIP: true,
			},
		},
	}
	if err := normalizeAndValidateIXConfigs(c); err != nil {
		t.Fatalf("normalizeAndValidateIXConfigs failed: %v", err)
	}
	cfg = c

	if id, ok := extractIXID("ix:dn42ix-hk"); !ok || id != "dn42ix-hk" {
		t.Fatalf("expected dn42ix-hk, got (%q, %v)", id, ok)
	}
	if _, ok := extractIXID("ix:bad/id"); ok {
		t.Fatalf("expected invalid ix id to be rejected")
	}
	if isIXType("direct") {
		t.Fatalf("direct should not be classified as IX")
	}

	ix1, ok := findIXConfig("ix:dn42ix-hk")
	if !ok || ix1.Interface != "ix-dn42hk" || ix1.DefaultMTU != 1500 || ix1.DN42BandwidthCommunity != 25 {
		t.Fatalf("unexpected ix1: %+v (ok=%v)", ix1, ok)
	}
	ix2, ok := findIXConfig("ix:moeix")
	if !ok || ix2.Name != "moeix" {
		t.Fatalf("expected ix2 name to default to ID, got %+v", ix2)
	}

	session := &BgpSession{
		UUID:      "11111111-2222-3333-4444-555555abcdef",
		ASN:       4242421234,
		Type:      "ix:dn42ix-hk",
		Interface: "ix-dn42hk",
		IPv4:      "172.23.10.2",
		IPv6:      "fd42:10::2",
		MTU:       1500,
	}
	if err := validateSessionInputs(session); err != nil {
		t.Fatalf("validateSessionInputs rejected valid IX session: %v", err)
	}
	if name := birdSessionName(session); !strings.HasSuffix(name, "_abcdef") {
		t.Fatalf("expected unique UUID suffix in BIRD session name, got %s", name)
	}
	if v4, v6, _ := getSessionLocalIPs(session); v4 != "172.23.10.1" || v6 != "fd42:10::1" {
		t.Fatalf("unexpected IX local IPs: v4=%q v6=%q", v4, v6)
	}
	if bw, sec := getCommunityValues(session.Type); bw != 25 || sec != 34 {
		t.Fatalf("unexpected IX communities: bw=%d sec=%d", bw, sec)
	}

	// Missing [[ix]] config should NOT fail validateSessionInputs (avoid irreversible TEARDOWN);
	// instead configureIXInterface handles it as recoverable PROBLEM.
	missingCfgSession := *session
	missingCfgSession.Type = "ix:nonexistent"
	if err := validateSessionInputs(&missingCfgSession); err != nil {
		t.Fatalf("expected syntactically valid ix:<id> to pass validateSessionInputs (recoverable PROBLEM), got: %v", err)
	}
	badSyntaxSession := *session
	badSyntaxSession.Type = "ix:bad/id"
	if err := validateSessionInputs(&badSyntaxSession); err == nil {
		t.Fatalf("expected invalid IX syntax to fail validateSessionInputs")
	}

	// PeerProbe route management must skip shared L2 IX/direct interfaces
	cfg.PeerProbe.Enabled = true
	cfg.PeerAPI.ProbeServerIPv6 = "fd42::99"
	if shouldManagePeerProbeRoute(session) {
		t.Fatalf("expected shouldManagePeerProbeRoute to be false for shared IX session")
	}
	directSession := *session
	directSession.Type = "direct"
	if shouldManagePeerProbeRoute(&directSession) {
		t.Fatalf("expected shouldManagePeerProbeRoute to be false for direct session")
	}
}

func TestGetIXSummaryListEncodesEmptyArray(t *testing.T) {
	origCfg := cfg
	defer func() { cfg = origCfg }()

	cfg = &config{}
	list := getIXSummaryList()
	if list == nil {
		t.Fatalf("expected non-nil empty slice when no IX configured")
	}
	encoded, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if string(encoded) != "[]" {
		t.Fatalf("expected [], got %s", string(encoded))
	}
}

func TestValidateIXPeerIP(t *testing.T) {
	if err := validateIXPeerIP("172.23.10.5", "172.23.10.1", "172.23.10.0/24", "IPv4", false); err != nil {
		t.Fatalf("valid peer IP inside IX subnet rejected: %v", err)
	}
	if err := validateIXPeerIP("172.23.10.1", "172.23.10.1/24", "172.23.10.0/24", "IPv4", false); err == nil {
		t.Fatalf("peer IP matching local IX IP should be rejected")
	}
	if err := validateIXPeerIP("172.23.99.5", "172.23.10.1", "172.23.10.0/24", "IPv4", false); err == nil {
		t.Fatalf("peer IP outside IX subnet should be rejected")
	}
	if err := validateIXPeerIP("fd42:10::5", "fd42:10::1", "fd42:10::/64", "IPv6", false); err != nil {
		t.Fatalf("valid IPv6 peer IP inside IX subnet rejected: %v", err)
	}
	// Family with no local IP configured must be rejected when managePeerIP=false
	if err := validateIXPeerIP("fe80::2", "", "", "IPv6 Link Local", false); err == nil {
		t.Fatalf("peer IPv6 link-local should be rejected when IX has no localIPv6LinkLocal")
	}
	if err := validateIXPeerIP("172.23.10.5", "", "", "IPv4", false); err == nil {
		t.Fatalf("peer IPv4 should be rejected on IPv6-only IX when managePeerIP=false")
	}
}

func TestNormalizeIXConfigsRejectsInvalid(t *testing.T) {
	dup := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.1.1"},
			{ID: "ix1", Interface: "eth2", LocalIPv4: "172.23.2.1"},
		},
	}
	if err := normalizeAndValidateIXConfigs(dup); err == nil {
		t.Fatalf("expected duplicate IX id to fail")
	}
	dupIface := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.1.1"},
			{ID: "ix2", Interface: "eth1", LocalIPv4: "172.23.2.1"},
		},
	}
	if err := normalizeAndValidateIXConfigs(dupIface); err == nil {
		t.Fatalf("expected duplicate IX interface to fail")
	}
	directConflict := &config{
		Direct: directConfig{DefaultInterface: "eth1"},
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.1.1"},
		},
	}
	if err := normalizeAndValidateIXConfigs(directConflict); err == nil {
		t.Fatalf("expected IX interface conflicting with [direct].defaultInterface to fail")
	}
	noLocalIP := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1"},
		},
	}
	if err := normalizeAndValidateIXConfigs(noLocalIP); err == nil {
		t.Fatalf("expected IX with no local IPs and managePeerIP=false to fail")
	}
	badSubnet := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.1.1", Subnet4: "fd42::/64"},
		},
	}
	if err := normalizeAndValidateIXConfigs(badSubnet); err == nil {
		t.Fatalf("expected IPv6 CIDR in subnet4 to fail")
	}
	localOutsideSubnet := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.99.1", Subnet4: "172.23.1.0/24"},
		},
	}
	if err := normalizeAndValidateIXConfigs(localOutsideSubnet); err == nil {
		t.Fatalf("expected localIPv4 outside subnet4 to fail")
	}
	badMTU := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv4: "172.23.1.1", DefaultMTU: 500},
		},
	}
	if err := normalizeAndValidateIXConfigs(badMTU); err == nil {
		t.Fatalf("expected out-of-range defaultMTU to fail")
	}
	badLinkLocal := &config{
		IX: []ixConfig{
			{ID: "ix1", Interface: "eth1", LocalIPv6LinkLocal: "fd42::1"},
		},
	}
	if err := normalizeAndValidateIXConfigs(badLinkLocal); err == nil {
		t.Fatalf("expected non-fe80 localIPv6LinkLocal to fail")
	}
}
