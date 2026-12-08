//go:build windows

// *******************************************************************
// src/update_windows.go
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
)

func installUpdatedBinary(tmpPath, exePath string) error {
	bakPath := exePath + ".bak"
	_ = os.Remove(bakPath)

	if err := os.Rename(exePath, bakPath); err != nil {
		return fmt.Errorf("failed to move running binary to backup: %w", err)
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Rename(bakPath, exePath)
		return fmt.Errorf("failed to move updated binary into place: %w", err)
	}
	return nil
}

func reExecAfterUpdate(exePath string) {
	log.Printf("[RemoteUpdate] Updated binary installed at %s; exiting for service manager restart", exePath)
}
