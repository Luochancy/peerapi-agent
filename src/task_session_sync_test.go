package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestDecodeSessionSnapshot(t *testing.T) {
	router := "342f05e0-1deb-4e8f-a572-b926f72da015"
	entry := fmt.Sprintf(`{"uuid":"3c3130c1-056e-4649-a626-b6d23a7fd33b","router":%q,"revision":"00000000-0000-0000-0000-000000000000","status":2,"interface":"wg1","type":"wireguard","asn":4242422189}`, router)
	for _, tc := range []struct {
		name, body string
		count      int
	}{
		{"valid", `{"code":0,"data":{"bgpSessions":[` + entry + `]}}`, 1},
		{"explicitly empty", `{"code":0,"data":{"bgpSessions":[]}}`, 0},
		{"missing code", `{"data":{"bgpSessions":[]}}`, -1},
		{"missing data", `{"code":0}`, -1},
		{"null data", `{"code":0,"data":null}`, -1},
		{"missing array", `{"code":0,"data":{}}`, -1},
		{"null array", `{"code":0,"data":{"bgpSessions":null}}`, -1},
		{"unusable item", `{"code":0,"data":{"bgpSessions":[null,` + entry + `]}}`, -1},
		{"duplicate", `{"code":0,"data":{"bgpSessions":[` + entry + `,` + entry + `]}}`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessions, err := decodeSessionSnapshot([]byte(tc.body), router)
			if tc.count < 0 {
				if err == nil || sessions != nil {
					t.Fatalf("invalid snapshot accepted: %+v, %v", sessions, err)
				}
				return
			}
			if err != nil || len(sessions) != tc.count {
				t.Fatalf("snapshot = %+v, %v; expected %d sessions", sessions, err, tc.count)
			}
		})
	}
}

func TestSessionDeletionWaitsForCleanup(t *testing.T) {
	old := BgpSession{UUID: "session", Revision: "old", Interface: "wg0", Status: PEERING_STATUS_ENABLED}
	desired := BgpSession{UUID: old.UUID, Revision: "new", Interface: "wg1", Status: PEERING_STATUS_QUEUED_FOR_DELETE}
	configure := func(*BgpSession) error { t.Fatal("configured a session queued for deletion"); return nil }
	for _, initial := range []sessionSyncState{{local: old}, {}} {
		wantInterface := desired.Interface
		if initial.local.UUID != "" {
			wantInterface = old.Interface
		}
		attempts := 0
		cleanup := func(session *BgpSession) error {
			attempts++
			if session.Interface != wantInterface {
				t.Fatalf("cleaning %q, want %q", session.Interface, wantInterface)
			}
			if attempts == 1 {
				return errors.New("temporary cleanup failure")
			}
			return nil
		}
		state := reconcileSession(desired, initial, configure, cleanup)
		if state.report != nil || !state.cleanupPending {
			t.Fatalf("cleanup failure was acknowledged: %+v", state)
		}
		state = reconcileSession(desired, state, configure, cleanup)
		if !state.cleaned || state.report == nil || state.report.Status != PEERING_STATUS_DELETED || state.report.Revision != desired.Revision {
			t.Fatalf("cleanup success was not acknowledged: %+v", state)
		}
		state = reconcileSession(desired, state, configure, cleanup)
		if attempts != 2 || state.report == nil {
			t.Fatal("retrying the acknowledgement should leave completed cleanup alone")
		}
	}
}

func TestNewSessionIntentSupersedesUnsentResult(t *testing.T) {
	old := BgpSession{UUID: "session", Revision: "old", Type: "direct", Interface: "eth1", IPv6: "fd00::2", ASN: 4242422189, MTU: 1500, Status: PEERING_STATUS_QUEUED_FOR_SETUP}
	configureCalls := 0
	cleanupCalls := 0
	configure := func(*BgpSession) error { configureCalls++; return nil }
	cleanup := func(*BgpSession) error { cleanupCalls++; return nil }
	state := reconcileSession(old, sessionSyncState{}, configure, cleanup)
	state = reconcileSession(old, state, configure, cleanup)
	if configureCalls != 1 || state.report == nil || state.report.ExpectedStatus != old.Status {
		t.Fatalf("expected to retry the same setup result: %+v", state)
	}
	desired := old
	desired.Revision = "new"
	desired.Status = PEERING_STATUS_DISABLED
	state = reconcileSession(desired, state, configure, cleanup)
	if cleanupCalls != 1 || state.report != nil || state.local.Status != PEERING_STATUS_DISABLED {
		t.Fatalf("new disable intent was not applied: %+v", state)
	}
}
