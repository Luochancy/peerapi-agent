// *******************************************************************
// src/session.go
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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"log"
	"net"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func sanitizeBirdSymbol(iface string) string {
	s := strings.ReplaceAll(iface, "-", "_")
	s = strings.ReplaceAll(s, ".", "_")
	return s
}

func shortSessionID(uuid string) string {
	clean := strings.ReplaceAll(uuid, "-", "")
	if len(clean) > 6 {
		return clean[len(clean)-6:]
	}
	return clean
}

func birdSessionName(session *BgpSession) string {
	sanitized := sanitizeBirdSymbol(session.Interface)
	if isSharedPhysicalType(session.Type) && session.UUID != "" {
		return fmt.Sprintf("DN42_%d_%s_%s", session.ASN, sanitized, shortSessionID(session.UUID))
	}
	return fmt.Sprintf("DN42_%d_%s", session.ASN, sanitized)
}

func birdPeerConfPath(session *BgpSession) string {
	sanitized := sanitizeBirdSymbol(session.Interface)
	if isSharedPhysicalType(session.Type) && session.UUID != "" {
		return path.Join(cfg.Bird.BGPPeerConfDir, fmt.Sprintf("%s_%d_%s.conf", sanitized, session.ASN, shortSessionID(session.UUID)))
	}
	return path.Join(cfg.Bird.BGPPeerConfDir, sanitized+".conf")
}

func getSessionLocalIPs(session *BgpSession) (string, string, string) {
	if session != nil {
		if ixCfg, ok := findIXConfig(session.Type); ok {
			return resolveIXLocalIPs(ixCfg)
		}
		if session.Type == "direct" {
			v4 := cfg.Direct.LocalIPv4
			if v4 == "" {
				v4 = cfg.IP.IPv4
			}
			v6 := cfg.Direct.LocalIPv6
			if v6 == "" {
				v6 = cfg.IP.IPv6
			}
			v6ll := cfg.Direct.LocalIPv6LinkLocal
			if v6ll == "" {
				v6ll = cfg.IP.IPv6LinkLocal
			}
			return v4, v6, v6ll
		}
	}
	return cfg.IP.IPv4, cfg.IP.IPv6, cfg.IP.IPv6LinkLocal
}

func writeBirdConfAtomically(confPath string, content []byte, mode os.FileMode) error {
	tmpPath := confPath + ".tmp"
	if err := os.WriteFile(tmpPath, content, mode); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to write temporary BIRD config %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, confPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to atomically replace BIRD config %s: %w", confPath, err)
	}
	return nil
}

type birdConfigChange struct {
	path    string
	content []byte
	mode    os.FileMode
	remove  bool
}

func (change birdConfigChange) write() error {
	if !change.remove {
		return writeBirdConfAtomically(change.path, change.content, change.mode)
	}
	if err := os.Remove(change.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// applyBirdConfig runs under sessionReconcileMutex so another task cannot load a partial change.
func applyBirdConfig(changes []birdConfigChange, reload func() error) error {
	if len(changes) == 0 {
		return nil
	}
	var backups []birdConfigChange
	restore := func() error {
		var restoreErr error
		for i := len(backups) - 1; i >= 0; i-- {
			if err := backups[i].write(); err != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s: %w", backups[i].path, err))
			}
		}
		return restoreErr
	}
	for _, change := range changes {
		backup := birdConfigChange{path: change.path}
		info, err := os.Stat(change.path)
		switch {
		case err == nil:
			backup.mode = info.Mode().Perm()
			backup.content, err = os.ReadFile(change.path)
			if err != nil {
				return errors.Join(err, restore())
			}
			change.mode = backup.mode
		case os.IsNotExist(err):
			backup.remove = true
		default:
			return errors.Join(err, restore())
		}
		if err := change.write(); err != nil {
			return errors.Join(fmt.Errorf("update %s: %w", change.path, err), restore())
		}
		backups = append(backups, backup)
	}
	if err := reload(); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		// Reapply the restored files even after an ambiguous socket error.
		if restoreErr := reload(); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("reload restored BIRD configuration: %w", restoreErr))
		}
		return err
	}
	return nil
}

func reloadBirdConfig() error {
	ok, err := birdPool.Configure()
	if err != nil {
		return fmt.Errorf("reload BIRD: %w", err)
	}
	if !ok {
		return fmt.Errorf("BIRD configuration reload failed")
	}
	return nil
}

// SessionData holds the parsed JSON from the session.Data field
type SessionData struct {
	Passthrough string `json:"passthrough"`
	Info        string `json:"info"`
}

// BirdTemplateData holds the data needed to render a BIRD configuration template
type BirdTemplateData struct {
	SessionName       string
	Interface         string
	InterfaceAddr     string
	SourceAddress     string
	ASN               uint
	IPv4ShouldImport  bool
	IPv4ShouldExport  bool
	IPv6ShouldImport  bool
	IPv6ShouldExport  bool
	ExtendedNextHopOn bool
	FilterParamsIPv4  string
	FilterParamsIPv6  string
}

// configureSession sets up both the network interface and BIRD configuration for a BGP session.
func configureSession(session *BgpSession) error {
	if err := configureInterface(session); err != nil {
		return fmt.Errorf("interface configuration failed: %w", err)
	}

	// Try to install peer probe route, but don't fail the entire session setup if it fails
	// (it may succeed later when the interface is fully up)
	if err := ensurePeerProbeIPv6Route(session); err != nil {
		log.Printf("Warning: peer probe route installation failed for session %s: %v (will retry later)", session.UUID, err)
	}

	if err := configureBird(session); err != nil {
		// Roll back interface/probe route so failed BIRD configuration does not leave orphaned state
		_ = removePeerProbeIPv6Route(session)
		if session.Type == "direct" {
			if cleanupErr := cleanupDirectInterface(session); cleanupErr != nil {
				log.Printf("Warning: rollback cleanupDirectInterface failed for %s: %v", session.Interface, cleanupErr)
			}
		} else if isIXType(session.Type) {
			if cleanupErr := cleanupIXInterface(session); cleanupErr != nil {
				log.Printf("Warning: rollback cleanupIXInterface failed for %s: %v", session.Interface, cleanupErr)
			}
		} else {
			if cleanupErr := deleteInterface(session.Interface); cleanupErr != nil {
				log.Printf("Warning: rollback deleteInterface failed for %s: %v", session.Interface, cleanupErr)
			}
		}
		return fmt.Errorf("BIRD configuration failed: %w", err)
	}

	return nil
}

// deleteSession tears down a BGP session by removing both the interface and BIRD configuration.
func deleteSession(session *BgpSession) error {
	if err := validateInterfaceName(session.Interface); err != nil {
		return err
	}
	if err := deleteBird(session); err != nil {
		return err
	}
	routeErr := removePeerProbeIPv6Route(session)
	switch {
	case session.Type == "direct":
		return errors.Join(routeErr, cleanupDirectInterface(session))
	case isIXType(session.Type):
		return errors.Join(routeErr, cleanupIXInterface(session))
	default:
		return errors.Join(routeErr, deleteInterface(session.Interface))
	}
}

// configureInterface sets up network interfaces based on the BGP session parameters.
func configureInterface(session *BgpSession) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	log.Printf("Configuring interface for session %s (asn: %d, type: %s, interface: %s)",
		session.UUID, session.ASN, session.Type, session.Interface)

	switch session.Type {
	case "wireguard":
		return configureWireguardInterface(ctx, session)
	case "gre", "ip6gre":
		return configureGreInterface(ctx, session)
	case "direct":
		return configureDirectInterface(ctx, session)
	default:
		if isIXType(session.Type) {
			return configureIXInterface(ctx, session)
		}
		return fmt.Errorf("unsupported session type: %s", session.Type)
	}
}

func configureWireguardInterface(ctx context.Context, session *BgpSession) error {
	if session.Credential == "" {
		return fmt.Errorf("empty credential (used as publickey) specified")
	}

	if err := deleteInterface(session.Interface); err != nil {
		log.Printf("Warning: Failed to delete existing interface %s: %v", session.Interface, err)
	}

	if output, err := runIPWithCtx(ctx, "link", "add", "dev", session.Interface, "type", "wireguard"); err != nil {
		return fmt.Errorf("failed to create wireguard interface: %v (output: \"%s\")", err, output)
	}

	success := false
	defer func() {
		if !success {
			if err := deleteInterface(session.Interface); err != nil {
				log.Printf("Warning: rollback failed to delete wireguard interface %s: %v", session.Interface, err)
			}
		}
	}()

	port, err := parseWireguardListenPort(session)
	if err != nil {
		return err
	}

	if err := programWireguardPeer(ctx, session, port); err != nil {
		return err
	}

	if err := configureWireguardAddresses(ctx, session); err != nil {
		return err
	}

	if err := setInterfaceMTU(ctx, session.Interface, session.MTU, "MTU"); err != nil {
		return err
	}

	if err := bringUpInterface(ctx, session); err != nil {
		return fmt.Errorf("failed to bring up %s interface: %v", session.Type, err)
	}

	success = true
	log.Printf("Successfully configured WireGuard interface %s for session %s",
		session.Interface, session.UUID)
	return nil
}

func programWireguardPeer(ctx context.Context, session *BgpSession, port int) error {
	args := []string{"set", session.Interface, "private-key", cfg.WireGuard.PrivateKeyPath}
	if port != 0 {
		args = append(args, "listen-port", strconv.Itoa(port))
	}

	args = append(args,
		"peer", session.Credential,
		"persistent-keepalive", strconv.Itoa(cfg.WireGuard.PersistentKeepaliveInterval),
		"allowed-ips", cfg.WireGuard.AllowedIPs,
	)

	if session.Endpoint != "" {
		if _, _, err := net.SplitHostPort(session.Endpoint); err != nil {
			return fmt.Errorf("failed to parse wireguard endpoint \"%s\" : %v", session.Endpoint, err)
		}
		args = append(args, "endpoint", session.Endpoint)
	}

	if output, err := runCommandWithOutput(ctx, cfg.WireGuard.WGCommandPath, args...); err != nil {
		return fmt.Errorf("failed to configure wireguard: %v (output: \"%s\")", err, output)
	}

	return nil
}

func configureGreInterface(ctx context.Context, session *BgpSession) error {
	if err := deleteInterface(session.Interface); err != nil {
		log.Printf("Warning: Failed to delete existing interface %s: %v", session.Interface, err)
	}

	isIPv6 := session.Type == "ip6gre"
	if isIPv6 {
		log.Printf("Creating IPv6 GRE tunnel: %s with local: %s remote: %s",
			session.Interface, cfg.GRE.LocalEndpointHost6, session.Endpoint)
	} else {
		log.Printf("Creating IPv4 GRE tunnel: %s with local: %s remote: %s",
			session.Interface, cfg.GRE.LocalEndpointHost4, session.Endpoint)
	}

	if err := createGRETunnel(ctx, session, isIPv6); err != nil {
		return err
	}

	success := false
	defer func() {
		if !success {
			if err := deleteInterface(session.Interface); err != nil {
				log.Printf("Warning: rollback failed to delete %s interface %s: %v", session.Type, session.Interface, err)
			}
		}
	}()

	if err := configureIPAddresses(ctx, session); err != nil {
		return err
	}

	if err := setInterfaceMTU(ctx, session.Interface, session.MTU, "GRE MTU"); err != nil {
		return err
	}

	if err := bringUpInterface(ctx, session); err != nil {
		return fmt.Errorf("failed to bring up %s interface: %v", session.Type, err)
	}

	success = true
	log.Printf("Successfully configured %s interface %s for session %s",
		session.Type, session.Interface, session.UUID)
	return nil
}

// configureDirectInterface configures an existing physical interface for direct Ethernet peering.
// Unlike wireguard/gre, no tunnel is created — the interface must already exist.
func configureDirectInterface(ctx context.Context, session *BgpSession) error {
	// Defense in depth: if defaultInterface is configured, only allow direct sessions on that interface
	if cfg.Direct.DefaultInterface != "" && session.Interface != cfg.Direct.DefaultInterface {
		return fmt.Errorf("interface %s is not permitted for direct Ethernet (expected %s)", session.Interface, cfg.Direct.DefaultInterface)
	}

	// Verify the interface exists
	exists, err := interfaceExists(session.Interface)
	if err != nil {
		return fmt.Errorf("failed to check interface %s: %v", session.Interface, err)
	}
	if !exists {
		return fmt.Errorf("interface %s does not exist — for direct Ethernet, the physical interface must be pre-configured", session.Interface)
	}

	if err := configureDirectIPAddresses(ctx, session); err != nil {
		return err
	}

	// Do not mutate MTU on a shared physical interface, as it affects all peers on that NIC.
	if err := bringUpInterface(ctx, session); err != nil {
		return fmt.Errorf("failed to bring up direct interface: %v", err)
	}

	log.Printf("Successfully configured direct interface %s for session %s",
		session.Interface, session.UUID)
	return nil
}

// configureIXInterface verifies a pre-configured IX interface for BGP peering.
// By default (managePeerIP=false), it does NOT mutate interface IP addresses or routes
// because the IX interface already holds its peering LAN subnet.
func configureIXInterface(ctx context.Context, session *BgpSession) error {
	ixCfg, ok := findIXConfig(session.Type)
	if !ok {
		return fmt.Errorf("IX %s is not configured on this agent", session.Type)
	}

	// Defense in depth: only allow sessions on the authoritative configured interface for this IX
	if session.Interface != ixCfg.Interface {
		return fmt.Errorf("interface %s is not permitted for IX %s (expected %s)", session.Interface, ixCfg.ID, ixCfg.Interface)
	}

	exists, err := interfaceExists(session.Interface)
	if err != nil {
		return fmt.Errorf("failed to check IX interface %s: %v", session.Interface, err)
	}
	if !exists {
		return fmt.Errorf("IX interface %s does not exist — the IX interface must be pre-configured", session.Interface)
	}

	// Validate peer IPs against IX peering LAN subnets and configured address families
	if err := validateIXPeerIP(session.IPv4, ixCfg.LocalIPv4, ixCfg.Subnet4, "IPv4", ixCfg.ManagePeerIP); err != nil {
		return err
	}
	if err := validateIXPeerIP(session.IPv6, ixCfg.LocalIPv6, ixCfg.Subnet6, "IPv6", ixCfg.ManagePeerIP); err != nil {
		return err
	}
	if err := validateIXPeerIP(session.IPv6LinkLocal, ixCfg.LocalIPv6LinkLocal, "", "IPv6 Link Local", ixCfg.ManagePeerIP); err != nil {
		return err
	}

	if ixCfg.ManagePeerIP {
		if err := configureDirectIPAddresses(ctx, session); err != nil {
			return err
		}
		if err := bringUpInterface(ctx, session); err != nil {
			return fmt.Errorf("failed to bring up IX interface: %v", err)
		}
	} else {
		// Ensure interface is admin-up without mutating its existing peering LAN subnet or routes
		if output, err := runIPWithCtx(ctx, "link", "set", "up", "dev", session.Interface); err != nil {
			return fmt.Errorf("failed to bring up IX interface %s: %v (output: \"%s\")", session.Interface, err, output)
		}
	}

	log.Printf("Successfully prepared IX interface %s (%s) for session %s (managePeerIP=%v)",
		session.Interface, ixCfg.Name, session.UUID, ixCfg.ManagePeerIP)
	return nil
}

// cleanupIXInterface preserves the shared IX interface and only removes peer-scoped IPs when managePeerIP=true.
func cleanupIXInterface(session *BgpSession) error {
	ixCfg, ok := findIXConfig(session.Type)
	if ok && ixCfg.ManagePeerIP {
		return cleanupDirectInterface(session)
	}
	log.Printf("Preserving shared IX interface %s for session %s (managePeerIP=false)", session.Interface, session.UUID)
	return nil
}

func configureDirectIPAddresses(ctx context.Context, session *BgpSession) error {
	ipAddresses := []struct {
		value string
		label string
	}{
		{session.IPv4, "IPv4"},
		{session.IPv6, "IPv6"},
		{session.IPv6LinkLocal, "IPv6 Link Local"},
	}

	for _, ipAddr := range ipAddresses {
		if allowed, err := validateInterfaceIP(ipAddr.value); !allowed {
			return fmt.Errorf("%s address %s validation failed: %v", ipAddr.label, ipAddr.value, err)
		}
	}

	localIPv4, localIPv6, localIPv6LL := getSessionLocalIPs(session)

	// Only program families where this peer actually has an address, using idempotent `ip addr replace`
	if session.IPv4 != "" && localIPv4 != "" {
		if err := replaceInterfaceAddress(ctx, session.Interface, localIPv4, session.IPv4, 32, "IPv4"); err != nil {
			return err
		}
	}
	if session.IPv6LinkLocal != "" && localIPv6LL != "" {
		if err := replaceInterfaceAddress(ctx, session.Interface, localIPv6LL, session.IPv6LinkLocal, 64, "IPv6 link-local"); err != nil {
			return err
		}
	}
	if session.IPv6 != "" && localIPv6 != "" {
		if err := replaceInterfaceAddress(ctx, session.Interface, localIPv6, session.IPv6, 128, "IPv6"); err != nil {
			return err
		}
	}

	return nil
}

func createGRETunnel(ctx context.Context, session *BgpSession, ipv6 bool) error {
	var args []string
	if ipv6 {
		args = []string{"-6", "tunnel", "add", session.Interface,
			"mode", "ip6gre",
			"local", cfg.GRE.LocalEndpointHost6,
			"remote", session.Endpoint,
			"ttl", "255",
			"encaplimit", "none"}
	} else {
		args = []string{"tunnel", "add", session.Interface,
			"mode", "gre",
			"local", cfg.GRE.LocalEndpointHost4,
			"remote", session.Endpoint,
			"ttl", "255"}
	}

	if output, err := runIPWithCtx(ctx, args...); err != nil {
		return fmt.Errorf("failed to create %s tunnel: %v (output: \"%s\")", session.Type, err, output)
	}

	return nil
}

func configureIPAddresses(ctx context.Context, session *BgpSession) error {
	ipAddresses := []struct {
		value string
		label string
	}{
		{session.IPv4, "IPv4"},
		{session.IPv6, "IPv6"},
		{session.IPv6LinkLocal, "IPv6 Link Local"},
	}

	for _, ipAddr := range ipAddresses {
		if allowed, err := validateInterfaceIP(ipAddr.value); !allowed {
			return fmt.Errorf("%s address %s validation failed: %v", ipAddr.label, ipAddr.value, err)
		}
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv4, session.IPv4, 32, "IPv4"); err != nil {
		return err
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv6LinkLocal, session.IPv6LinkLocal, 64, "IPv6 link-local"); err != nil {
		return err
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv6, session.IPv6, 128, "IPv6"); err != nil {
		return err
	}

	return nil
}

func configureWireguardAddresses(ctx context.Context, session *BgpSession) error {
	// Validate peer-supplied IP addresses against blacklist/public policy (not local cfg.IP.*)
	ipAddresses := []struct {
		value string
		label string
	}{
		{session.IPv4, "IPv4"},
		{session.IPv6, "IPv6"},
		{session.IPv6LinkLocal, "IPv6 Link Local"},
	}

	for _, ipAddr := range ipAddresses {
		if allowed, err := validateInterfaceIP(ipAddr.value); !allowed {
			return fmt.Errorf("%s address %s validation failed: %v", ipAddr.label, ipAddr.value, err)
		}
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv4, session.IPv4, 32, "IPv4"); err != nil {
		return err
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv6LinkLocal, "", 64, "IPv6 link-local"); err != nil {
		return err
	}

	if err := addInterfaceAddress(ctx, session.Interface, cfg.IP.IPv6, session.IPv6, 128, "IPv6"); err != nil {
		return err
	}

	return nil
}

func setIPv6InterfaceRoute(ctx context.Context, session *BgpSession) error {
	dest := ensureCIDR(session.IPv6, 128)
	if dest == "" {
		return fmt.Errorf("invalid IPv6 address for session %s", session.UUID)
	}

	if output, err := runIPWithCtx(ctx, "-6", "route", "replace", dest, "dev", session.Interface); err != nil {
		return fmt.Errorf("failed to add IPv6 route: %v (output: \"%s\")", err, output)
	}

	return nil
}

func applySysctlSettings(ctx context.Context, interfaceName string) {
	boolToStr := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}

	// Linux sysctl uses "/" instead of "." inside interface names (e.g. VLAN eth0.100 -> eth0/100)
	sysctlIface := strings.ReplaceAll(interfaceName, ".", "/")
	sysctlParams := map[string]struct {
		value string
		desc  string
	}{
		fmt.Sprintf("net.ipv4.conf.%s.forwarding", sysctlIface):   {boolToStr(cfg.Sysctl.IfaceIPForwarding), "IPv4 forwarding"},
		fmt.Sprintf("net.ipv6.conf.%s.forwarding", sysctlIface):   {boolToStr(cfg.Sysctl.IfaceIP6Forwarding), "IPv6 forwarding"},
		fmt.Sprintf("net.ipv6.conf.%s.accept_ra", sysctlIface):    {boolToStr(cfg.Sysctl.IfaceIP6AcceptRA), "IPv6 Router Advertisement acceptance"},
		fmt.Sprintf("net.ipv6.conf.%s.autoconf", sysctlIface):     {boolToStr(cfg.Sysctl.IfaceIP6AutoConfig), "IPv6 autoconfiguration"},
		fmt.Sprintf("net.ipv4.conf.%s.rp_filter", sysctlIface):    {strconv.Itoa(cfg.Sysctl.IfaceRPFilter), "Reverse Path Filter"},
		fmt.Sprintf("net.ipv4.conf.%s.accept_local", sysctlIface): {boolToStr(cfg.Sysctl.IfaceAcceptLocal), "Accept local traffic"},
	}

	for param, config := range sysctlParams {
		cmd := exec.CommandContext(ctx, cfg.Sysctl.CommandPath, "-w", fmt.Sprintf("%s=%s", param, config.value))
		if output, err := cmd.CombinedOutput(); err != nil {
			log.Printf("[applySysctlSettings] Warning: Failed to set %s for interface %s: %v (output: \"%s\")",
				config.desc, interfaceName, err, strings.TrimSpace(string(output)))
		}
	}
}

func bringUpInterface(ctx context.Context, session *BgpSession) error {
	if output, err := runIPWithCtx(ctx, "link", "set", "up", "dev", session.Interface); err != nil {
		return fmt.Errorf("failed to bring up interface %s: %v (output: \"%s\")", session.Interface, err, output)
	}

	if session.Type != "wireguard" && session.IPv6 != "" {
		if err := setIPv6InterfaceRoute(ctx, session); err != nil {
			return fmt.Errorf("failed to set IPv6 dev route for interface: %v", err)
		}
	}

	applySysctlSettings(ctx, session.Interface)
	return nil
}

func deleteInterface(iface string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	exist, err := interfaceExists(iface)
	if err != nil {
		log.Printf("Warning: Failed to check if interface %s exists: %v", iface, err)
	}
	if err == nil && !exist {
		return nil
	}

	if output, err := runIPWithCtx(ctx, "link", "set", "down", "dev", iface); err != nil {
		log.Printf("Warning: Failed to bring down interface %s: %v (output: \"%s\")", iface, err, output)
	}

	if output, err := runIPWithCtx(ctx, "link", "del", "dev", iface); err != nil {
		return fmt.Errorf("failed to delete interface %s: %v (output: \"%s\")", iface, err, output)
	}

	log.Printf("Successfully deleted interface %s", iface)
	return nil
}

// cleanupDirectInterface removes only peer-scoped IP addresses and routes added by this session.
// Unlike deleteInterface, this preserves the physical interface and shared local IPs for other sessions.
func cleanupDirectInterface(session *BgpSession) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	localIPv4, localIPv6, localIPv6LL := getSessionLocalIPs(session)
	addresses := []struct {
		local     string
		peer      string
		prefixLen int
		label     string
	}{
		{localIPv4, session.IPv4, 32, "IPv4"},
		{localIPv6LL, session.IPv6LinkLocal, 64, "IPv6 link-local"},
		{localIPv6, session.IPv6, 128, "IPv6"},
	}

	var cleanupErrors []error
	for _, addr := range addresses {
		// Never delete bare local IPs without a peer scope — doing so removes the router's shared IP!
		if addr.local == "" || addr.peer == "" {
			continue
		}
		args := []string{"addr", "del", "dev", session.Interface, ensureCIDR(addr.local, addr.prefixLen), "peer", ensureCIDR(addr.peer, addr.prefixLen)}
		if output, err := runIPWithCtx(ctx, args...); err != nil {
			if !isIgnorableRouteError(output) && !strings.Contains(output, "Cannot assign requested address") {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("remove %s address from %s: %w (%s)",
					addr.label, session.Interface, err, output))
			}
		}
	}

	// Clean up the /128 IPv6 device route installed by bringUpInterface
	if session.IPv6 != "" {
		dest := ensureCIDR(session.IPv6, 128)
		if dest != "" {
			if output, err := runIPWithCtx(ctx, "-6", "route", "del", dest, "dev", session.Interface); err != nil {
				if !isIgnorableRouteError(output) {
					cleanupErrors = append(cleanupErrors, fmt.Errorf("remove IPv6 route %s from %s: %w (%s)",
						dest, session.Interface, err, output))
				}
			}
		}
	}

	return errors.Join(cleanupErrors...)
}

func configureBird(session *BgpSession) error {
	content, err := renderBirdConfig(session, 0)
	if err != nil {
		return err
	}
	return applyBirdConfig([]birdConfigChange{{path: birdPeerConfPath(session), content: content, mode: 0644}}, reloadBirdConfig)
}

func renderBirdConfig(session *BgpSession, latency int) ([]byte, error) {
	if cfg.Bird.BGPPeerConfTemplate == nil {
		return nil, fmt.Errorf("BIRD peer configuration template is not initialized")
	}

	ifBwCommunity, ifSecCommunity := getCommunityValues(session.Type)
	mpBGP := slices.Contains(session.Extensions, "mp-bgp")
	extendedNexthop := slices.Contains(session.Extensions, "extended-nexthop")

	sessionName := birdSessionName(session)

	var rendered bytes.Buffer
	var err error
	if mpBGP {
		err = generateMPBGPConfig(&rendered, session, sessionName, extendedNexthop, latency, ifBwCommunity, ifSecCommunity)
	} else {
		err = generateTraditionalBGPConfig(&rendered, session, sessionName, extendedNexthop, latency, ifBwCommunity, ifSecCommunity)
	}
	return rendered.Bytes(), err
}

func getCommunityValues(sessionType string) (int, int) {
	ifBwCommunity := 0
	ifSecCommunity := 0

	switch sessionType {
	case "wireguard":
		ifBwCommunity = cfg.WireGuard.DN42BandwidthCommunity
		ifSecCommunity = cfg.WireGuard.DN42InterfaceSecurityCommunity
	case "gre", "ip6gre":
		ifBwCommunity = cfg.GRE.DN42BandwidthCommunity
		ifSecCommunity = cfg.GRE.DN42InterfaceSecurityCommunity
	case "direct":
		ifBwCommunity = cfg.Direct.DN42BandwidthCommunity
		ifSecCommunity = cfg.Direct.DN42InterfaceSecurityCommunity
	default:
		if ixCfg, ok := findIXConfig(sessionType); ok {
			ifBwCommunity = ixCfg.DN42BandwidthCommunity
			ifSecCommunity = ixCfg.DN42InterfaceSecurityCommunity
		}
	}

	return ifBwCommunity, ifSecCommunity
}

func generateMPBGPConfig(out *bytes.Buffer, session *BgpSession, sessionName string, extendedNexthop bool, latency, ifBwCommunity, ifSecCommunity int) error {
	interfaceAddr, neighborFamily, err := getNeighborAddressAndFamily(session)
	if err != nil {
		return err
	}
	sourceAddr := getBirdSourceAddress(session, neighborFamily)

	filterParamsIPv4 := composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv4))
	filterParamsIPv6 := composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv6))

	templateData := BirdTemplateData{
		SessionName:       sessionName,
		Interface:         session.Interface,
		InterfaceAddr:     interfaceAddr,
		SourceAddress:     sourceAddr,
		ASN:               session.ASN,
		IPv4ShouldImport:  true,
		IPv4ShouldExport:  true,
		IPv6ShouldImport:  true,
		IPv6ShouldExport:  true,
		ExtendedNextHopOn: extendedNexthop,
		FilterParamsIPv4:  filterParamsIPv4,
		FilterParamsIPv6:  filterParamsIPv6,
	}

	if err := cfg.Bird.BGPPeerConfTemplate.Execute(out, templateData); err != nil {
		return fmt.Errorf("failed to generate MP-BGP config: %v", err)
	}

	return nil
}

func generateTraditionalBGPConfig(out *bytes.Buffer, session *BgpSession, sessionName string, extendedNexthop bool, latency, ifBwCommunity, ifSecCommunity int) error {
	if session.IPv6LinkLocal != "" || session.IPv6 != "" {
		var interfaceAddr string
		var neighborFamily string
		if session.IPv6LinkLocal != "" {
			interfaceAddr = fmt.Sprintf("%s%%'%s'", session.IPv6LinkLocal, session.Interface)
			neighborFamily = "ipv6ll"
		} else {
			interfaceAddr = session.IPv6
			neighborFamily = "ipv6"
		}
		sourceAddr := getBirdSourceAddress(session, neighborFamily)

		templateData := BirdTemplateData{
			SessionName:       sessionName + "_v6",
			Interface:         session.Interface,
			InterfaceAddr:     interfaceAddr,
			SourceAddress:     sourceAddr,
			ASN:               session.ASN,
			IPv4ShouldImport:  false,
			IPv4ShouldExport:  false,
			IPv6ShouldImport:  true,
			IPv6ShouldExport:  true,
			ExtendedNextHopOn: extendedNexthop,
			FilterParamsIPv4:  composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv4)),
			FilterParamsIPv6:  composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv6)),
		}

		if err := cfg.Bird.BGPPeerConfTemplate.Execute(out, templateData); err != nil {
			return fmt.Errorf("failed to generate IPv6 BGP config: %v", err)
		}
	}

	if session.IPv4 != "" {
		sourceAddr := getBirdSourceAddress(session, "ipv4")
		templateData := BirdTemplateData{
			SessionName:       sessionName + "_v4",
			Interface:         session.Interface,
			InterfaceAddr:     session.IPv4,
			SourceAddress:     sourceAddr,
			ASN:               session.ASN,
			IPv4ShouldImport:  true,
			IPv4ShouldExport:  true,
			IPv6ShouldImport:  false,
			IPv6ShouldExport:  false,
			ExtendedNextHopOn: extendedNexthop,
			FilterParamsIPv4:  composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv4)),
			FilterParamsIPv6:  composeFilterParams(latency, ifBwCommunity, ifSecCommunity, session.Policy, probeStatusFlag(session.UUID, probeFamilyIPv6)),
		}

		if err := cfg.Bird.BGPPeerConfTemplate.Execute(out, templateData); err != nil {
			return fmt.Errorf("failed to generate IPv4 BGP config: %v", err)
		}
	}

	return nil
}

func getNeighborAddressAndFamily(session *BgpSession) (string, string, error) {
	if session.IPv6LinkLocal != "" {
		return fmt.Sprintf("%s%%'%s'", session.IPv6LinkLocal, session.Interface), "ipv6ll", nil
	}
	if session.IPv6 != "" {
		return session.IPv6, "ipv6", nil
	}
	if session.IPv4 != "" {
		return session.IPv4, "ipv4", nil
	}

	return "", "", fmt.Errorf("no valid interface addresses for peering session %s", session.UUID)
}

func getBirdSourceAddress(session *BgpSession, neighborFamily string) string {
	localIPv4, localIPv6, localIPv6LL := getSessionLocalIPs(session)
	switch neighborFamily {
	case "ipv4":
		return stripCIDRSuffix(localIPv4)
	case "ipv6ll":
		return stripCIDRSuffix(localIPv6LL)
	case "ipv6":
		return stripCIDRSuffix(localIPv6)
	default:
		return ""
	}
}

func deleteBird(session *BgpSession) error {
	// Reload even if the file is absent. BIRD may still be running an older configuration.
	return applyBirdConfig([]birdConfigChange{{path: birdPeerConfPath(session), remove: true}}, reloadBirdConfig)
}

func ensurePeerProbeIPv6Route(session *BgpSession) error {
	if !shouldManagePeerProbeRoute(session) {
		return nil
	}

	nextHop := sessionIPv6NextHop(session)
	if nextHop == "" {
		return fmt.Errorf("session %s has no IPv6 next hop for probe route", session.UUID)
	}

	_, rawLocalIPv6, _ := getSessionLocalIPs(session)
	localIPv6 := stripCIDRSuffix(rawLocalIPv6)
	if localIPv6 == "" {
		return fmt.Errorf("ipConfig.ipv6 is required for probe route setup")
	}

	dest := cfg.PeerAPI.ProbeServerIPv6Prefix
	if dest == "" || !strings.Contains(dest, "/") {
		return fmt.Errorf("probeServerIPv6Prefix is required for probe route setup")
	}

	metricStr := strconv.FormatUint(uint64(peerProbeRouteMetric(session)), 10)
	args := []string{"-6", "route", "replace", dest, "via", nextHop, "src", localIPv6, "dev", session.Interface, "metric", metricStr}
	if output, err := runIPCommand(args...); err != nil {
		return fmt.Errorf("failed to install peer probe route for session %s (metric %s): %v (output: \"%s\")", session.UUID, metricStr, err, output)
	}

	return nil
}

func removePeerProbeIPv6Route(session *BgpSession) error {
	if !shouldManagePeerProbeRoute(session) {
		return nil
	}

	nextHop := sessionIPv6NextHop(session)
	if nextHop == "" {
		return nil
	}

	_, rawLocalIPv6, _ := getSessionLocalIPs(session)
	localIPv6 := stripCIDRSuffix(rawLocalIPv6)
	dest := cfg.PeerAPI.ProbeServerIPv6Prefix
	if localIPv6 == "" || dest == "" || !strings.Contains(dest, "/") {
		return nil
	}

	metricStr := strconv.FormatUint(uint64(peerProbeRouteMetric(session)), 10)
	if output, err := runIPCommand("-6", "route", "del", dest, "via", nextHop, "src", localIPv6, "dev", session.Interface, "metric", metricStr); err != nil {
		if isIgnorableRouteError(output) {
			return nil
		}
		return fmt.Errorf("failed to remove peer probe route for session %s: %v (output: \"%s\")", session.UUID, err, output)
	}

	return nil
}

func shouldManagePeerProbeRoute(session *BgpSession) bool {
	if session == nil || !cfg.PeerProbe.Enabled {
		return false
	}
	// Shared multi-peer L2 interfaces (direct / IX) cannot install per-peer routes
	// to the same probe prefix on one dev without routing collisions across peers.
	if isSharedPhysicalType(session.Type) {
		return false
	}
	_, rawLocalIPv6, _ := getSessionLocalIPs(session)
	if cfg.PeerAPI.ProbeServerIPv6 == "" || stripCIDRSuffix(rawLocalIPv6) == "" {
		return false
	}
	if session.Interface == "" {
		return false
	}
	return sessionIPv6NextHop(session) != ""
}

func sessionIPv6NextHop(session *BgpSession) string {
	if session == nil {
		return ""
	}
	if nh := stripCIDRSuffix(session.IPv6LinkLocal); nh != "" {
		return nh
	}
	return stripCIDRSuffix(session.IPv6)
}

func addInterfaceAddress(ctx context.Context, iface, local, peer string, prefixLen int, label string) error {
	if local == "" {
		return nil
	}

	args := []string{"addr", "add", "dev", iface, ensureCIDR(local, prefixLen)}
	if peer != "" {
		args = append(args, "peer", ensureCIDR(peer, prefixLen))
	}

	if output, err := runIPWithCtx(ctx, args...); err != nil {
		return fmt.Errorf("failed to add %s: %v (output: \"%s\")", label, err, output)
	}
	return nil
}

func replaceInterfaceAddress(ctx context.Context, iface, local, peer string, prefixLen int, label string) error {
	if local == "" {
		return nil
	}

	args := []string{"addr", "replace", "dev", iface, ensureCIDR(local, prefixLen)}
	if peer != "" {
		args = append(args, "peer", ensureCIDR(peer, prefixLen))
	}

	if output, err := runIPWithCtx(ctx, args...); err != nil {
		return fmt.Errorf("failed to replace %s: %v (output: \"%s\")", label, err, output)
	}
	return nil
}

func setInterfaceMTU(ctx context.Context, iface string, mtu int, label string) error {
	if output, err := runIPWithCtx(ctx, "link", "set", "mtu", strconv.Itoa(mtu), "dev", iface); err != nil {
		return fmt.Errorf("failed to set %s: %v (output: \"%s\")", label, err, output)
	}
	return nil
}

func parseWireguardListenPort(session *BgpSession) (int, error) {
	if len(session.Data) == 0 {
		return 0, nil
	}

	var sessionData SessionData
	if err := json.Unmarshal(session.Data, &sessionData); err != nil {
		log.Printf("Warning: Failed to parse session data: %v", err)
		return 0, nil
	}

	if sessionData.Passthrough == "" {
		return 0, nil
	}
	if cfg.PeerAPI.SessionPassthroughJwtSecert == "" {
		return 0, fmt.Errorf("sessionPassthroughJwtSecert is empty")
	}

	token, err := jwt.Parse(sessionData.Passthrough, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(cfg.PeerAPI.SessionPassthroughJwtSecert), nil
	})
	if err != nil {
		return 0, fmt.Errorf("failed to decode session passthrough data: %v", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return 0, nil
	}

	// Verify ASN claim matches session ASN if present
	if asnClaim, hasAsn := claims["asn"]; hasAsn {
		var claimAsn uint
		switch v := asnClaim.(type) {
		case float64:
			if v >= 0 {
				claimAsn = uint(v)
			}
		case int:
			if v >= 0 {
				claimAsn = uint(v)
			}
		case json.Number:
			if n, err := v.Int64(); err == nil && n >= 0 {
				claimAsn = uint(n)
			}
		}
		if claimAsn != 0 && claimAsn != session.ASN {
			return 0, fmt.Errorf("passthrough token ASN %d does not match session ASN %d", claimAsn, session.ASN)
		}
	}

	portValue, exists := claims["port"]
	if !exists {
		return 0, nil
	}

	var port int
	switch v := portValue.(type) {
	case float64:
		port = int(v)
	case int:
		port = v
	case json.Number:
		if p, err := v.Int64(); err == nil {
			port = int(p)
		} else {
			return 0, fmt.Errorf("failed to decode port(current value: %v) for wireguard: %v", claims, err)
		}
	default:
		return 0, fmt.Errorf("unexpected port value type(current value: %v) for wireguard", claims)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("wireguard listen port %d out of valid range (1-65535)", port)
	}
	return port, nil
}

func runCommandWithOutput(ctx context.Context, binary string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func runIPWithCtx(ctx context.Context, args ...string) (string, error) {
	return runCommandWithOutput(ctx, cfg.Bird.IPCommandPath, args...)
}

func runIPCommand(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return runIPWithCtx(ctx, args...)
}

func ensureCIDR(addr string, prefixLen int) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.Contains(addr, "/") {
		return addr
	}
	return fmt.Sprintf("%s/%d", addr, prefixLen)
}

func stripCIDRSuffix(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if idx := strings.Index(addr, "/"); idx >= 0 {
		return addr[:idx]
	}
	return addr
}

func isIgnorableRouteError(output string) bool {
	switch {
	case strings.Contains(output, "No such process"),
		strings.Contains(output, "Cannot find device"),
		strings.Contains(output, "No such file or directory"):
		return true
	default:
		return false
	}
}

func peerProbeRouteMetric(session *BgpSession) uint32 {
	data := session.UUID
	if data == "" {
		data = session.Interface
	}
	if data == "" {
		data = nextHopFallbackKey(session)
	}

	hash := crc32.ChecksumIEEE([]byte(data))
	if hash == 0 || hash < 10000 {
		hash = 10000
	}
	return hash
}

func nextHopFallbackKey(session *BgpSession) string {
	nh := sessionIPv6NextHop(session)
	if nh != "" {
		return nh
	}
	if session.Interface != "" {
		return session.Interface
	}
	return "peer-probe-route"
}
