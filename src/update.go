// *******************************************************************
// src/update.go
//
// Copyright (C) 2026 Luochancy
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxUpdateBinarySize = 128 * 1024 * 1024 // 128 MiB
	updateDownloadLimit = 90 * time.Second
	updateSelfTestLimit = 5 * time.Second
)

var (
	updateInProgress   atomic.Bool
	updateTagRe        = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
	updateSHA256Re     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	updateRelayTokenRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,128}$`)
	updateRepoRe       = regexp.MustCompile(`^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$`)
)

// RemoteUpdateRequest is the payload sent by the API center to POST /update.
type RemoteUpdateRequest struct {
	Tag         string `json:"tag"`
	Version     string `json:"version"`
	Commit      string `json:"commit"`
	SHA256      string `json:"sha256"`
	Mode        string `json:"mode"`        // "direct" (default) or "relay"
	DownloadURL string `json:"downloadUrl"` // optional in direct mode (must match allowedHosts)
	RelayToken  string `json:"relayToken"`  // required in relay mode
}

func isAllowedUpdateHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return false
	}

	allowed := cfg.Update.AllowedHosts
	if len(allowed) == 0 {
		allowed = []string{
			"github.com",
			"objects.githubusercontent.com",
			"release-assets.githubusercontent.com",
		}
	}

	for _, candidate := range allowed {
		if strings.EqualFold(host, strings.TrimSpace(candidate)) {
			return true
		}
	}
	return false
}

func resolveUpdateDownloadRequest(req *RemoteUpdateRequest) (targetURL string, authToken string, mode string, err error) {
	mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "direct"
	}

	assetName := fmt.Sprintf("peerapi-agent_%s_%s", runtime.GOOS, runtime.GOARCH)

	switch mode {
	case "direct":
		if strings.TrimSpace(req.DownloadURL) != "" {
			u, parseErr := url.Parse(strings.TrimSpace(req.DownloadURL))
			if parseErr != nil || u.Scheme != "https" || !isAllowedUpdateHost(u.Hostname()) {
				return "", "", mode, errors.New("downloadUrl must use https and an allowed host")
			}
			if strings.Contains(u.Path, "..") || !strings.HasSuffix(u.Path, "/"+assetName) {
				return "", "", mode, fmt.Errorf("downloadUrl path must target asset %s", assetName)
			}
			return u.String(), "", mode, nil
		}

		repo := strings.TrimSpace(cfg.Update.GitHubRepo)
		if repo == "" {
			repo = "Luochancy/peerapi-agent"
		}
		if !updateRepoRe.MatchString(repo) {
			return "", "", mode, errors.New("configured update.githubRepo is invalid")
		}
		canonical := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, req.Tag, assetName)
		return canonical, "", mode, nil

	case "relay":
		if !updateRelayTokenRe.MatchString(req.RelayToken) {
			return "", "", mode, errors.New("invalid or missing relayToken")
		}
		apiBase := strings.TrimRight(strings.TrimSpace(cfg.PeerAPI.APIURL), "/")
		if apiBase == "" || cfg.PeerAPI.RouterUUID == "" {
			return "", "", mode, errors.New("peerApiCenter.apiUrl and routerUuid must be configured for relay mode")
		}
		token, tokenErr := generateToken()
		if tokenErr != nil {
			return "", "", mode, fmt.Errorf("failed to generate agent auth token: %w", tokenErr)
		}
		relayURL := fmt.Sprintf("%s/agent/%s/update-binary?token=%s",
			apiBase,
			url.PathEscape(cfg.PeerAPI.RouterUUID),
			url.QueryEscape(req.RelayToken),
		)
		return relayURL, token, mode, nil

	default:
		return "", "", mode, fmt.Errorf("unsupported update mode: %s", mode)
	}
}

func remoteUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		sendJSONResponse(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}

	if !cfg.Update.Enabled {
		sendJSONResponse(w, http.StatusForbidden, "Remote update is disabled on this agent", nil)
		return
	}

	// Extend write deadline for this handler so downloading and verifying larger binaries does not time out
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(120 * time.Second))

	var req RemoteUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSONResponse(w, http.StatusBadRequest, "Invalid update request format", nil)
		return
	}

	req.Tag = strings.TrimSpace(req.Tag)
	req.SHA256 = strings.TrimSpace(req.SHA256)
	req.Commit = strings.TrimSpace(req.Commit)
	req.Version = strings.TrimSpace(req.Version)
	req.RelayToken = strings.TrimSpace(req.RelayToken)

	if !updateTagRe.MatchString(req.Tag) {
		sendJSONResponse(w, http.StatusBadRequest, "Invalid release tag", nil)
		return
	}
	if !updateSHA256Re.MatchString(req.SHA256) {
		sendJSONResponse(w, http.StatusBadRequest, "Invalid or missing SHA-256 checksum", nil)
		return
	}

	targetURL, authToken, mode, err := resolveUpdateDownloadRequest(&req)
	if err != nil {
		sendJSONResponse(w, http.StatusBadRequest, err.Error(), nil)
		return
	}

	if !updateInProgress.CompareAndSwap(false, true) {
		sendJSONResponse(w, http.StatusConflict, "An update is already in progress", nil)
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		updateInProgress.Store(false)
		sendJSONResponse(w, http.StatusInternalServerError, fmt.Sprintf("Failed to resolve executable path: %v", err), nil)
		return
	}
	if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil {
		exePath = resolved
	}
	exeDir := filepath.Dir(exePath)

	log.Printf("[RemoteUpdate] Starting %s update to tag=%s commit=%s (current=%s)",
		mode, req.Tag, req.Commit, GIT_COMMIT)

	downloadCtx, cancel := context.WithTimeout(r.Context(), updateDownloadLimit)
	tmpPath, written, err := downloadAndVerifyUpdateBinary(downloadCtx, targetURL, authToken, mode, req.SHA256, exeDir)
	cancel()
	if err != nil {
		updateInProgress.Store(false)
		log.Printf("[RemoteUpdate] Failed to download/verify update: %v", err)
		sendJSONResponse(w, http.StatusBadGateway, fmt.Sprintf("Update verification failed: %v", err), nil)
		return
	}

	if err := installUpdatedBinary(tmpPath, exePath); err != nil {
		_ = os.Remove(tmpPath)
		updateInProgress.Store(false)
		log.Printf("[RemoteUpdate] Failed to replace binary %s: %v", exePath, err)
		sendJSONResponse(w, http.StatusInternalServerError, fmt.Sprintf("Failed to install updated binary: %v", err), nil)
		return
	}

	log.Printf("[RemoteUpdate] Installed %s (%d bytes) -> %s, scheduling graceful restart",
		req.Tag, written, exePath)

	sendJSONResponse(w, 0, "Update installed, restarting", map[string]any{
		"status":          "restarting",
		"tag":             req.Tag,
		"version":         req.Version,
		"commit":          req.Commit,
		"previousVersion": SERVER_VERSION,
		"previousCommit":  GIT_COMMIT,
		"mode":            mode,
		"restartMode":     cfg.Update.RestartMode,
		"size":            written,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	go func(path string) {
		time.Sleep(1 * time.Second)
		select {
		case restartChan <- path:
		default:
		}
	}(exePath)
}

func downloadAndVerifyUpdateBinary(ctx context.Context, targetURL, authToken, mode, expectedSHA256, destDir string) (string, int64, error) {
	client := &http.Client{
		Timeout: updateDownloadLimit,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if mode == "relay" {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || !isAllowedUpdateHost(req.URL.Hostname()) {
				return fmt.Errorf("redirect to disallowed host %q rejected", req.URL.Hostname())
			}
			req.Header.Set("User-Agent", SERVER_SIGNATURE)
			return nil
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	setHTTPClientHeader(httpReq, authToken, false)

	resp, err := client.Do(httpReq)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download endpoint returned HTTP %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp(destDir, ".peerapi-agent-update-*")
	if err != nil {
		return "", 0, fmt.Errorf("failed to create temporary file in %s: %w", destDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxUpdateBinarySize+1))
	if err != nil {
		cleanupTmp()
		return "", 0, fmt.Errorf("failed to read update binary: %w", err)
	}
	if written == 0 {
		cleanupTmp()
		return "", 0, errors.New("downloaded binary is empty")
	}
	if written > maxUpdateBinarySize {
		cleanupTmp()
		return "", 0, errors.New("downloaded binary exceeds maximum allowed size")
	}

	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return "", 0, fmt.Errorf("failed to sync temporary binary: %w", err)
	}

	actualSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA256, expectedSHA256) {
		cleanupTmp()
		return "", 0, fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedSHA256, actualSHA256)
	}

	if runtime.GOOS == "linux" {
		magic := make([]byte, 4)
		if _, err := tmpFile.ReadAt(magic, 0); err != nil || !bytes.Equal(magic, []byte{0x7f, 'E', 'L', 'F'}) {
			cleanupTmp()
			return "", 0, errors.New("downloaded binary is not a valid Linux ELF executable")
		}
	}

	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, err
	}

	if err := os.Chmod(tmpPath, 0755); err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("failed to chmod updated binary: %w", err)
	}

	// Pre-flight self-test before replacing the running binary
	testCtx, cancel := context.WithTimeout(context.Background(), updateSelfTestLimit)
	defer cancel()
	out, err := exec.CommandContext(testCtx, tmpPath, "-version").CombinedOutput()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("new binary failed -version self-test: %w (output: %q)", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), SERVER_NAME) {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("unexpected -version output from new binary: %q", strings.TrimSpace(string(out)))
	}

	return tmpPath, written, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}
