//go:build !windows

// *******************************************************************
// src/update_unix.go
//
// Copyright (C) 2026 Luochancy
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
)

func installUpdatedBinary(tmpPath, exePath string) error {
	bakPath := exePath + ".bak"
	_ = os.Remove(bakPath)

	// Hardlink preserves the current inode as a zero-copy backup; fall back to copy if cross-fs/unsupported
	if err := os.Link(exePath, bakPath); err != nil {
		if copyErr := copyFile(exePath, bakPath, 0755); copyErr != nil {
			log.Printf("[RemoteUpdate] Warning: failed to create backup %s: %v", bakPath, copyErr)
		}
	}

	if err := os.Rename(tmpPath, exePath); err != nil {
		return fmt.Errorf("atomic rename %s -> %s failed: %w", tmpPath, exePath, err)
	}
	return nil
}

func reExecAfterUpdate(exePath string) {
	if strings.EqualFold(strings.TrimSpace(cfg.Update.RestartMode), "exit") {
		log.Println("[RemoteUpdate] restartMode=exit; exiting cleanly for service manager restart")
		return
	}

	if err := syscall.Exec(exePath, os.Args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "[RemoteUpdate] execve(%s) failed: %v; attempting backup restore\n", exePath, err)
		bakPath := exePath + ".bak"
		if _, statErr := os.Stat(bakPath); statErr == nil {
			_ = os.Rename(bakPath, exePath)
		}
		os.Exit(1)
	}
}
