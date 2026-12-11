package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iedon/peerapi-agent/bird"
)

func TestBirdConfigRollback(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
	}{
		{"new file", "", "new config"},
		{"replace file", "old config", "new config"},
		{"delete file", "old config", ""},
		{"delete already missing file", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "peer.conf")
			if tc.before != "" {
				if err := os.WriteFile(path, []byte(tc.before), 0644); err != nil {
					t.Fatal(err)
				}
			}
			checkFile := func(want string) {
				t.Helper()
				content, err := os.ReadFile(path)
				if want == "" && os.IsNotExist(err) {
					return
				}
				if err != nil || string(content) != want || want == "" {
					t.Fatalf("file = %q, %v; want %q", content, err, want)
				}
			}
			failure := errors.New("failed to reload")
			attempts := 0
			reload := func() error {
				attempts++
				if attempts == 1 {
					checkFile(tc.after)
					return failure
				}
				checkFile(tc.before)
				return nil
			}
			err := applyBirdConfig([]birdConfigChange{{path: path, content: []byte(tc.after), mode: 0644, remove: tc.after == ""}}, reload)
			if !errors.Is(err, failure) || attempts != 2 {
				t.Fatalf("apply error = %v with %d reload attempts, want original error and rollback reload", err, attempts)
			}
			checkFile(tc.before)
		})
	}
}

func TestBirdConfigRollbackWithDaemon(t *testing.T) {
	binary := os.Getenv("PEERHUB_TEST_BIRD")
	if binary == "" {
		t.Skip("set PEERHUB_TEST_BIRD to the BIRD binary to run the daemon test")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "bird.ctl")
	main := filepath.Join(dir, "bird.conf")
	peer := filepath.Join(dir, "peer-test.conf")
	old := []byte("protocol static test_peer { ipv4; route 192.0.2.0/24 blackhole; }\n")
	if err := os.WriteFile(peer, old, 0644); err != nil {
		t.Fatal(err)
	}
	mainConfig := fmt.Sprintf("router id 192.0.2.1;\nprotocol device {}\ninclude %q;\n", filepath.Join(dir, "peer-*.conf"))
	if err := os.WriteFile(main, []byte(mainConfig), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "-f", "-c", main, "-s", socket, "-P", filepath.Join(dir, "bird.pid"))
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = command.Wait() }()
	for deadline := time.Now().Add(3 * time.Second); ; {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("BIRD did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	pool, err := bird.NewBirdPool(socket, 1, 1, 2, 20)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reload := func() error {
		_, err := pool.Configure()
		return err
	}
	if err := applyBirdConfig([]birdConfigChange{{path: peer, content: []byte("invalid configuration")}}, reload); err == nil {
		t.Fatal("BIRD accepted invalid configuration")
	}
	got, err := os.ReadFile(peer)
	if err != nil || string(got) != string(old) {
		t.Fatalf("peer configuration was not restored: %q, %v", got, err)
	}
	protocols, err := pool.ShowProtocols()
	if err != nil || !strings.Contains(protocols, "test_peer") {
		t.Fatalf("old protocol was not restored: %q, %v", protocols, err)
	}
	if err := applyBirdConfig([]birdConfigChange{{path: peer, remove: true}}, reload); err != nil {
		t.Fatal(err)
	}
	protocols, err = pool.ShowProtocols()
	if err != nil || strings.Contains(protocols, "test_peer") {
		t.Fatalf("old protocol was not removed: %q, %v", protocols, err)
	}
}
