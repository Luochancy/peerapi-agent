// *******************************************************************
// src/main.go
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
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iedon/peerapi-agent/bird"
	"github.com/oschwald/geoip2-golang"
)

var (
	cfg      *config
	birdPool *bird.BirdPool
	geoDB    *geoip2.Reader // Global GeoIP database reader
)

// Global state variables for session management task/metric task/monitoring task
var localSessions = make(map[string]BgpSession)
var localMetrics = make(map[string]SessionMetric)
var localTrafficRate = make(map[string]TrafficRate)

// Dedicated mutexes for different data structures to reduce contention
var sessionMutex sync.RWMutex // Protects localSessions
var metricMutex sync.RWMutex  // Protects localMetrics
var trafficMutex sync.RWMutex // Protects localTrafficRate

// Global map to track RTT measurement information for sessions
var rttTrackers = make(map[string]*RTTTracker) // Key is session.UUID
var rttMutex sync.RWMutex                      // Dedicated mutex for RTT-related operations

// restartChan triggers a graceful shutdown followed by execve restart into the updated binary path.
var restartChan = make(chan string, 1)

func main() {
	configFile := flag.String("c", "config/config.toml", "Path to the TOML configuration file")
	help := flag.Bool("h", false, "Print this message")
	showVersion := flag.Bool("version", false, "Print version information and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(SERVER_SIGNATURE)
		return
	}

	if *help {
		fmt.Fprintln(os.Stderr, "Usage:", os.Args[0], "[-c config_file]")
		flag.PrintDefaults()
		return
	}

	// Generate default config if not exists
	if err := ensureConfig(*configFile); err != nil {
		log.Fatalf("Failed to create default config: %v\n", err)
	}

	// Create a root context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var err error
	cfg, err = loadConfig(*configFile)
	if err != nil {
		log.Fatalf("Failed to load config: %v\n", err)
	}

	if cfg.PeerAPI.MetricInterval < 60 {
		log.Fatalf("Invalid configuration: MetricInterval must be at least 60 seconds, got %d", cfg.PeerAPI.MetricInterval)
		return
	}

	// Initialize the custom logger
	initLogger(&cfg.Logger)
	// Close the logger when the application exits
	defer func() {
		if logger != nil {
			logger.Close()
		}
	}()

	if cfg.Metric.MaxMindGeoLiteCountryMmdbPath != "" {
		db, err := geoip2.Open(cfg.Metric.MaxMindGeoLiteCountryMmdbPath)
		if err != nil {
			log.Fatalf("Failed to load MaxMind GeoLiteCountry MMDB: %v\n", err)
		}
		geoDB = db
		// Ensure cleanup of the database if main exits before cleanupResources
		defer func() {
			if geoDB != nil {
				geoDB.Close()
				geoDB = nil
			}
		}()
	}

	// Initialize managers
	log.Printf("Initializing BIRD connection pool using control socket %s", cfg.Bird.ControlSocket)
	if err := initBirdConnectionPool(); err != nil {
		log.Fatalf("Failed to initialize bird connection pool: %v\n", err)
	}
	log.Printf("BIRD connection pool initialized")
	defer func() {
		if birdPool != nil {
			birdPool.Close()
			birdPool = nil
		}
	}() // Ensure bird pool is closed on exit

	// Set up HTTP server with router and middleware
	handler := initRouter(http.NewServeMux())

	// Set default listener type if not specified
	listenerType := cfg.Server.ListenerType
	if listenerType == "" {
		listenerType = "tcp" // Default to TCP
	}

	// Log server configuration
	log.Printf("%s\n\n", SERVER_SIGNATURE)
	log.Printf("HTTP Server Configuration:\n")
	log.Printf("  - Listener Type: %s\n", listenerType)
	log.Printf("  - Listen: %s\n", cfg.Server.Listen)
	log.Printf("  - Debug: %v\n", cfg.Server.Debug)
	log.Printf("  - Body Limit: %d bytes\n", cfg.Server.BodyLimit)
	log.Printf("  - Read Timeout: %ds\n", cfg.Server.ReadTimeout)
	log.Printf("  - Write Timeout: %ds\n", cfg.Server.WriteTimeout)
	log.Printf("  - Idle Timeout: %ds\n", cfg.Server.IdleTimeout)
	log.Printf("  - Read Buffer Size: %d bytes\n", cfg.Server.ReadBufferSize)
	log.Printf("  - Write Buffer Size: %d bytes\n", cfg.Server.WriteBufferSize)
	log.Printf("  - Trusted Proxies: %v\n\n", cfg.Server.TrustedProxies)

	// Create custom listener with buffer size configurations
	listener, err := createHTTPListener(listenerType, cfg.Server.Listen)
	if err != nil {
		log.Fatalf("Failed to create custom listener: %v", err)
	}

	server := &http.Server{
		Handler:      handler,
		ReadTimeout:  time.Duration(cfg.Server.ReadTimeout) * time.Second,
		WriteTimeout: time.Duration(cfg.Server.WriteTimeout) * time.Second,
		IdleTimeout:  time.Duration(cfg.Server.IdleTimeout) * time.Second,
	}

	// Create a WaitGroup to track all running background tasks
	var wg sync.WaitGroup

	// Start background tasks with context and waitgroup
	backgroundTaskCount := 9
	wg.Add(backgroundTaskCount)
	go heartbeatTask(ctx, &wg)
	go mainSessionTask(ctx, &wg)
	go metricTask(ctx, &wg)
	go batchRTTTask(ctx, &wg)
	go bandwidthMonitorTask(ctx, &wg)
	go filterParamsUpdaterTask(ctx, &wg)
	go geoCheckTask(ctx, &wg)
	go wireGuardDNSTask(ctx, &wg)
	go peerProbeTask(ctx, &wg)

	// Set up signal handling for graceful shutdown
	shutdownChan := make(chan os.Signal, 1)
	signal.Notify(shutdownChan, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)

	// Start the HTTP server in a goroutine
	serverShutdown := make(chan error, 1)
	go func() {
		log.Printf("HTTP server starting on %s", cfg.Server.Listen)
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			serverShutdown <- err
		}
	}()

	// Wait for shutdown signal, server error, or remote update restart trigger
	var restartExePath string
	select {
	case sig := <-shutdownChan:
		log.Printf("Shutdown signal received: %v", sig)
	case err := <-serverShutdown:
		log.Printf("HTTP server error: %v", err)
	case exePath := <-restartChan:
		log.Printf("Remote update ready, initiating graceful restart into %s", exePath)
		restartExePath = exePath
	}

	// Initiate graceful shutdown
	log.Println("Initiating graceful shutdown sequence...")

	// Set a timeout for graceful shutdown
	shutdownTimeout := 30 * time.Second
	log.Printf("Using shutdown timeout of %v", shutdownTimeout)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer shutdownCancel()

	// First, cancel the context to notify all background tasks
	log.Println("Signaling all background tasks to stop...")
	cancel()

	// Then shut down the HTTP server
	log.Println("Shutting down HTTP server...")
	serverShutdownStart := time.Now()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("Error shutting down HTTP server: %v", err)
	} else {
		log.Printf("HTTP server shut down successfully in %v", time.Since(serverShutdownStart))
	}

	// Wait for all background tasks to complete with timeout
	log.Printf("Waiting for %d background tasks to complete...", backgroundTaskCount)
	taskShutdownStart := time.Now()

	waitChan := make(chan struct{})
	go func() {
		wg.Wait()
		close(waitChan)
	}()

	select {
	case <-waitChan:
		log.Printf("All background tasks completed gracefully in %v", time.Since(taskShutdownStart))
	case <-shutdownCtx.Done():
		log.Printf("Shutdown timeout of %v reached, some tasks may not have completed", shutdownTimeout)
	}

	// Perform final resource cleanup
	cleanupResources()

	if restartExePath != "" {
		log.Printf("Executing updated binary %s...", restartExePath)
		if logger != nil {
			logger.Close()
			logger = nil
		}
		reExecAfterUpdate(restartExePath)
		return
	}

	log.Println("Server gracefully stopped")
}

func initBirdConnectionPool() error {
	var err error
	birdPool, err = bird.NewBirdPool(cfg.Bird.ControlSocket, cfg.Bird.PoolSize, cfg.Bird.PoolSizeMax, cfg.Bird.ConnectionMaxRetries, cfg.Bird.ConnectionRetryDelayMs)
	if err != nil {
		return fmt.Errorf("failed to initialize bird manager: %v", err)
	}

	return nil
}

// cleanupResources handles the cleanup of all application resources
func cleanupResources() {
	log.Println("Performing final resource cleanup...")

	// Clean up Unix socket file if it was used
	if strings.ToLower(cfg.Server.ListenerType) == "unix" && cfg.Server.Listen != "" {
		log.Printf("Removing Unix socket file: %s", cfg.Server.Listen)
		if err := removeUnixSocketIfExists(cfg.Server.Listen); err != nil {
			log.Printf("Warning: Failed to remove Unix socket file %s: %v", cfg.Server.Listen, err)
		}
	}

	// Close the GeoIP database if it was opened
	if geoDB != nil {
		log.Println("Closing GeoIP database...")
		geoDB.Close()
		geoDB = nil
	}

	// Close the Bird connection pool
	if birdPool != nil {
		log.Println("Closing Bird connection pool...")
		birdPool.Close()
		birdPool = nil
	}

	// Clear global data structures
	log.Println("Clearing global data structures...")

	sessionMutex.Lock()
	for k := range localSessions {
		delete(localSessions, k)
	}
	sessionMutex.Unlock()

	metricMutex.Lock()
	for k := range localMetrics {
		delete(localMetrics, k)
	}
	metricMutex.Unlock()

	trafficMutex.Lock()
	for k := range localTrafficRate {
		delete(localTrafficRate, k)
	}
	trafficMutex.Unlock()

	rttMutex.Lock()
	for k := range rttTrackers {
		delete(rttTrackers, k)
	}
	rttMutex.Unlock()

	log.Println("Resource cleanup completed")
}
