// *******************************************************************
// src/task_filter_params_updater.go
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
// This file focuses on DN42 BGP Community management based on RTT metrics,
// and updating BIRD filter parameters accordingly

package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"math"
	"os"
	"sync"
	"time"
)

// DN42 latency community values based on latency ranges (in milliseconds):
// (64511, 1) :: latency ∈ (0, 2.7ms]
// (64511, 2) :: latency ∈ (2.7ms, 7.3ms]
// (64511, 3) :: latency ∈ (7.3ms, 20ms]
// (64511, 4) :: latency ∈ (20ms, 55ms]
// (64511, 5) :: latency ∈ (55ms, 148ms]
// (64511, 6) :: latency ∈ (148ms, 403ms]
// (64511, 7) :: latency ∈ (403ms, 1097ms]
// (64511, 8) :: latency ∈ (1097ms, 2981ms]
// (64511, 9) :: latency > 2981ms
// (64511, x) :: latency ∈ [exp(x-1), exp(x)] ms (for x < 10)

// calculateEffectiveRTT calculates an effective RTT value from the metric array
// considering loss penalty and historical measurements
func calculateEffectiveRTT(tracker *RTTTracker) int {
	if len(tracker.Metric) == 0 {
		return tracker.LastRTT
	}

	// Calculate average RTT from successful measurements only (0 ms is a valid sub-ms ping)
	var validRTTs []int
	for _, rtt := range tracker.Metric {
		if rtt >= 0 {
			validRTTs = append(validRTTs, rtt)
		}
	}

	if len(validRTTs) == 0 {
		return -1 // No successful measurements
	}

	// Calculate average RTT from valid measurements
	var sum int
	for _, rtt := range validRTTs {
		sum += rtt
	}
	avgRTT := float64(sum) / float64(len(validRTTs))

	// Apply loss penalty: increase effective RTT based on packet loss rate
	// Loss penalty formula: effective_RTT = avg_RTT * (1 + loss_rate * penalty_factor)
	// Higher loss rates result in higher effective RTT values
	lossPenaltyFactor := 2.0 // Adjustable penalty factor
	lossRate := tracker.AvgLoss
	effectiveRTT := avgRTT * (1.0 + lossRate*lossPenaltyFactor)

	return int(effectiveRTT)
}

// getLatencyCommunityValue calculates the appropriate latency community value
// based on the RTT in milliseconds
func getLatencyCommunityValue(rtt int) int {
	if rtt == -1 {
		// If ping failed or timed out, default to 0 (no community)
		return 0
	}

	if rtt == 0 {
		// If RTT is 0, it is likely directly connected or nearby network path,
		// which is considered very low latency
		// Treat as community value 1
		return 1
	}

	// For values 1-9, we use the exponential formula
	// latency ∈ [exp(x-1), exp(x)] ms (for x < 10)
	latencyMs := float64(rtt)

	// Handle the special case for value 9 (latency > 2981ms)
	if latencyMs > 2981 {
		return 9
	}

	// For values 1-8, use the logarithmic formula
	// If latency is in [exp(x-1), exp(x)] ms, then community value is x
	// Solving for x: x = ln(latency) + 1
	communityValue := int(math.Log(latencyMs)) + 1

	// Ensure the value is in valid range
	if communityValue < 1 {
		communityValue = 1
	} else if communityValue > 9 {
		communityValue = 9
	}

	return communityValue
}

func composeFilterParams(latencyCommunity, ifBwCommunity, ifSecCommunity, policy, probeFlag int) string {
	return fmt.Sprintf("%d,%d,%d,%d,%d", latencyCommunity, ifBwCommunity, ifSecCommunity, policy, probeFlag)
}

// updateFilterParams updates the filter parameters for all active BGP sessions
func updateFilterParams() {
	sessionReconcileMutex.Lock()
	defer sessionReconcileMutex.Unlock()

	sessionMutex.RLock()
	sessions := make([]BgpSession, 0, len(localSessions))
	for _, session := range localSessions {
		if session.Status == PEERING_STATUS_ENABLED {
			sessions = append(sessions, session)
		}
	}
	sessionMutex.RUnlock()

	rttMutex.RLock()
	effectiveRTTValues := make(map[string]int, len(rttTrackers))
	for uuid, tracker := range rttTrackers {
		effectiveRTTValues[uuid] = calculateEffectiveRTT(tracker)
	}
	rttMutex.RUnlock()

	var changes []birdConfigChange
	for _, session := range sessions {
		rtt, exists := effectiveRTTValues[session.UUID]
		if !exists {
			rtt = -1
			metricMutex.RLock()
			if metric, ok := localMetrics[session.UUID]; ok {
				rtt = metric.RTT.Current
			}
			metricMutex.RUnlock()
		}
		path := birdPeerConfPath(&session)
		previous, err := os.ReadFile(path)
		if err != nil {
			log.Printf("[FilterParamsUpdater] Skipped %s: %v", session.UUID, err)
			continue
		}
		content, err := renderBirdConfig(&session, getLatencyCommunityValue(rtt))
		if err != nil {
			log.Printf("[FilterParamsUpdater] Failed to render %s: %v", session.UUID, err)
			continue
		}
		if !bytes.Equal(previous, content) {
			changes = append(changes, birdConfigChange{path: path, content: content, mode: 0644})
		}
	}
	if err := applyBirdConfig(changes, reloadBirdConfig); err != nil {
		log.Printf("[FilterParamsUpdater] Failed to apply BIRD filter changes: %v", err)
	}
}

// filterParamsUpdaterTask periodically updates the BGP communities based on RTT metrics
func filterParamsUpdaterTask(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	// Wait 120 seconds before the first run to allow RTT measurements to be collected
	select {
	case <-ctx.Done():
		shutdownStart := time.Now()
		log.Println("[FilterParamsUpdater] Shutting down DN42 BGP Community update task before initial run")
		log.Printf("[FilterParamsUpdater] Task shutdown completed in %v", time.Since(shutdownStart))
		return
	case <-time.After(120 * time.Second):
		// Continue with execution
	}

	// Use configured interval, default to 60 minutes (3600 seconds) if not set
	interval := 3600
	if cfg.Metric.FilterParamsUpdateInterval > 0 {
		interval = cfg.Metric.FilterParamsUpdateInterval
	}

	log.Printf("[FilterParamsUpdater] Running with update interval of %d seconds", interval)
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	// Run an initial update
	updateFilterParams()

	for {
		select {
		case <-ctx.Done():
			shutdownStart := time.Now()
			log.Println("[FilterParamsUpdater] Shutting down DN42 BGP Community update task...")

			// Perform any DN42 BGP Community-specific cleanup
			log.Println("[FilterParamsUpdater] Ensuring Bird filter parameters are in a consistent state")

			log.Printf("[FilterParamsUpdater] Task shutdown completed in %v", time.Since(shutdownStart))
			return
		case <-ticker.C:
			updateFilterParams()
		}
	}
}
