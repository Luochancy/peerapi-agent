// *******************************************************************
// src/lg_network.go
//
// Copyright (C) 2026 Luochancy
//
// Licensed under the GNU General Public License v3.0.
// See LICENSE in the project root.
// *******************************************************************

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	errInvalidTarget = errors.New("invalid target")
	errLGTooBusy     = errors.New("too many concurrent network tool requests")
	lgNetSem         = make(chan struct{}, 8)
)

// PingResult represents the parsed output of a ping command
type PingResult struct {
	Target    string  `json:"target"`
	PacketsTx int     `json:"packets_tx"`
	PacketsRx int     `json:"packets_rx"`
	LossPct   float64 `json:"loss_pct"`
	MinRTT    float64 `json:"min_rtt_ms,omitempty"`
	AvgRTT    float64 `json:"avg_rtt_ms,omitempty"`
	MaxRTT    float64 `json:"max_rtt_ms,omitempty"`
}

// TraceHop represents a single hop in a traceroute
type TraceHop struct {
	Hop  int     `json:"hop"`
	IP   string  `json:"ip,omitempty"`
	RTT  float64 `json:"rtt_ms,omitempty"`
	Loss bool    `json:"loss"`
}

// TracerouteResult represents the parsed output of a traceroute command
type TracerouteResult struct {
	Target string     `json:"target"`
	Hops   []TraceHop `json:"hops"`
}

var (
	// Matches both "4 packets transmitted, 4 received, 0% packet loss" and "4 packets transmitted, 0 received, +4 errors, 100% packet loss"
	pingStatsRe = regexp.MustCompile(`(\d+) packets transmitted, (\d+) received,(?:\s+\+\d+\s+\w+,)?\s+(\d+(?:\.\d+)?)% packet loss`)
	pingRTTRe   = regexp.MustCompile(`rtt min/avg/max/mdev = (\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)`)
	// traceroute hop: " 1  10.0.0.1  1.234 ms" or " 1  * * *"
	traceHopRe  = regexp.MustCompile(`^\s*(\d+)\s+(.+)$`)
	traceRTTRe  = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*ms`)
	traceStarRe = regexp.MustCompile(`^\s*\d+\s+\*`)
)

// isValidTarget checks that a target string is a valid IP address or RFC-1123 hostname (never a CLI flag)
func isValidTarget(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "-") || len(target) > 253 {
		return false
	}
	if net.ParseIP(target) != nil {
		return true
	}
	return hostnameRegex.MatchString(target)
}

func acquireLGSlot(ctx context.Context) error {
	select {
	case lgNetSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return errLGTooBusy
	}
}

// runPing executes ping and returns parsed result
func runPing(parentCtx context.Context, target string) (*PingResult, error) {
	target = strings.TrimSpace(target)
	if !isValidTarget(target) {
		return nil, fmt.Errorf("%w: %s", errInvalidTarget, target)
	}

	if err := acquireLGSlot(parentCtx); err != nil {
		return nil, err
	}
	defer func() { <-lgNetSem }()

	ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
	defer cancel()

	pingBin := cfg.Metric.PingCommandPath
	if pingBin == "" {
		pingBin = "ping"
	}

	cmd := exec.CommandContext(ctx, pingBin, "-c", "4", "-W", "2", "--", target)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, fmt.Errorf("ping failed: %w", err)
	}

	result := &PingResult{Target: target}
	out := string(output)
	matchedStats := false

	if m := pingStatsRe.FindStringSubmatch(out); len(m) > 3 {
		result.PacketsTx, _ = strconv.Atoi(m[1])
		result.PacketsRx, _ = strconv.Atoi(m[2])
		result.LossPct, _ = strconv.ParseFloat(m[3], 64)
		matchedStats = true
	}

	if m := pingRTTRe.FindStringSubmatch(out); len(m) > 4 {
		result.MinRTT, _ = strconv.ParseFloat(m[1], 64)
		result.AvgRTT, _ = strconv.ParseFloat(m[2], 64)
		result.MaxRTT, _ = strconv.ParseFloat(m[3], 64)
	}

	if err != nil && !matchedStats {
		return nil, fmt.Errorf("ping failed: %s", strings.TrimSpace(out))
	}

	return result, nil
}

// runTraceroute executes traceroute and returns parsed result
func runTraceroute(parentCtx context.Context, target string) (*TracerouteResult, error) {
	target = strings.TrimSpace(target)
	if !isValidTarget(target) {
		return nil, fmt.Errorf("%w: %s", errInvalidTarget, target)
	}

	if err := acquireLGSlot(parentCtx); err != nil {
		return nil, err
	}
	defer func() { <-lgNetSem }()

	ctx, cancel := context.WithTimeout(parentCtx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "traceroute", "-n", "-w", "2", "-q", "1", "-m", "30", "--", target)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, fmt.Errorf("traceroute failed: %w", err)
	}

	result := &TracerouteResult{Target: target}
	out := string(output)
	lines := strings.Split(out, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "traceroute to") {
			continue
		}

		m := traceHopRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}

		hopNum, _ := strconv.Atoi(m[1])
		rest := strings.TrimSpace(m[2])

		hop := TraceHop{Hop: hopNum}

		if traceStarRe.MatchString(line) || strings.Contains(rest, "*") {
			hop.Loss = true
		} else {
			// Extract IP and RTT: "10.0.0.1  1.234 ms" (handles trailing ICMP flags like !N, !H)
			parts := strings.Fields(rest)
			if len(parts) >= 1 && !strings.Contains(parts[0], "*") {
				hop.IP = parts[0]
			}
			if rttMatch := traceRTTRe.FindStringSubmatch(rest); len(rttMatch) > 1 {
				hop.RTT, _ = strconv.ParseFloat(rttMatch[1], 64)
			}
		}

		result.Hops = append(result.Hops, hop)
	}

	if err != nil && len(result.Hops) == 0 {
		return nil, fmt.Errorf("traceroute failed: %s", strings.TrimSpace(out))
	}

	return result, nil
}
