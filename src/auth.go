// *******************************************************************
// src/auth.go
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
	"errors"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	bearerScheme  = "Bearer\x20"
	maxBcryptCost = 14
)

// verifyBearerToken verifies if the request has a valid bearer token
// The token must be a bcrypt hash of agentSecret+routerUuid
func verifyBearerToken(r *http.Request) bool {
	if cfg.PeerAPI.AgentSecret == "" || cfg.PeerAPI.RouterUUID == "" {
		return false
	}

	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, bearerScheme) {
		return false
	}

	tokenStr := authHeader[len(bearerScheme):]
	if tokenStr == "" {
		return false
	}

	// Reject malformed hashes or abusive cost factors before running bcrypt
	cost, err := bcrypt.Cost([]byte(tokenStr))
	if err != nil || cost > maxBcryptCost {
		return false
	}

	err = bcrypt.CompareHashAndPassword([]byte(tokenStr), []byte(cfg.PeerAPI.AgentSecret+cfg.PeerAPI.RouterUUID))
	return err == nil
}

// generateToken generates a bcrypt token for outbound requests
func generateToken() (string, error) {
	if cfg.PeerAPI.Secret == "" || cfg.PeerAPI.RouterUUID == "" {
		return "", errors.New("missing PeerAPI secret or router UUID in config")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.PeerAPI.Secret+cfg.PeerAPI.RouterUUID), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}

	return string(hash), nil
}

// withAuth wraps handlers with bearer token authentication
func withAuth(handler func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !verifyBearerToken(r) {
			sendJSONResponse(w, http.StatusUnauthorized, "Unauthorized", nil)
			return
		}
		handler(w, r)
	}
}
