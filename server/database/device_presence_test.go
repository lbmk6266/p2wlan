package database

import (
	"path/filepath"
	"testing"
	"time"
)

func newPresenceTestDB(t *testing.T) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "presence.db")
	db, err := New(path)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func setPresence(t *testing.T, db *DB, deviceID string, lastSeen int64, online bool) {
	t.Helper()
	onlineFlag := 0
	if online {
		onlineFlag = 1
	}
	if _, err := db.Exec(`UPDATE devices SET last_seen = ?, online = ? WHERE id = ?`, lastSeen, onlineFlag, deviceID); err != nil {
		t.Fatalf("Failed to set presence for %s: %v", deviceID, err)
	}
}

func TestMarkStaleDevicesOfflineConvergesStoredFlag(t *testing.T) {
	db := newPresenceTestDB(t)
	user, err := db.CreateUser("presence@ttl.test", "account-password")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	device, err := db.CreateDevice(user.ID, "default", "pubkey-presence", "presence-host", "linux", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}

	now := time.Now().Unix()
	setPresence(t, db, device.ID, now, true)
	converged, err := db.MarkStaleDevicesOffline(DeviceOnlineTTL)
	if err != nil {
		t.Fatalf("MarkStaleDevicesOffline failed: %v", err)
	}
	if converged != 0 {
		t.Fatalf("fresh heartbeat must not be cleared, swept %d rows", converged)
	}
	fresh, err := db.GetDevice(device.ID)
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}
	if !fresh.Online {
		t.Fatal("fresh device must stay online")
	}

	setPresence(t, db, device.ID, now-DeviceOnlineTTL-5, true)
	converged, err = db.MarkStaleDevicesOffline(DeviceOnlineTTL)
	if err != nil {
		t.Fatalf("MarkStaleDevicesOffline failed: %v", err)
	}
	if converged != 1 {
		t.Fatalf("expected one converged device, got %d", converged)
	}
	stale, err := db.GetDevice(device.ID)
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}
	if stale.Online {
		t.Fatal("stored online flag must converge to offline after the heartbeat lease expires")
	}

	// A device that never heartbeated must not keep online=1 forever.
	setPresence(t, db, device.ID, 0, true)
	converged, err = db.MarkStaleDevicesOffline(DeviceOnlineTTL)
	if err != nil {
		t.Fatalf("MarkStaleDevicesOffline failed: %v", err)
	}
	if converged != 1 {
		t.Fatalf("expected never-seen device to be converged, got %d", converged)
	}
}

func TestListReapableDeviceIDsKeepsLiveAndWakeTargets(t *testing.T) {
	db := newPresenceTestDB(t)
	user, err := db.CreateUser("reap@ttl.test", "account-password")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	now := time.Now().Unix()

	active, err := db.CreateDevice(user.ID, "default", "pubkey-active", "HONOR MTN-AN00", "android", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	ghost, err := db.CreateDevice(user.ID, "default", "pubkey-ghost", "HONOR MTN-AN00", "android", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	lone, err := db.CreateDevice(user.ID, "default", "pubkey-lone", "Office PC", "windows", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	wakeable, err := db.CreateDevice(user.ID, "default", "pubkey-wake", "NAS", "linux", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	retired, err := db.CreateDevice(user.ID, "default", "pubkey-retired", "Old Laptop", "windows", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}

	if _, err := db.Exec(`INSERT INTO wake_targets
		(id, network_id, owner_user_id, kind, device_id, name, mac, nic, preferred_agent_device_id, enabled, created_at, updated_at)
		VALUES (?, ?, ?, 'device', ?, ?, ?, '', '', 1, ?, ?)`,
		"wake-target-1", "default", user.ID, wakeable.ID, "NAS", "AA:BB:CC:DD:EE:FF", now, now); err != nil {
		t.Fatalf("Failed to seed wake target: %v", err)
	}

	setPresence(t, db, active.ID, now, true)
	setPresence(t, db, ghost.ID, now-600, false)
	setPresence(t, db, lone.ID, now-600, false)
	setPresence(t, db, wakeable.ID, now-600, false)
	setPresence(t, db, retired.ID, now-DeviceRetiredGraceSeconds-60, false)

	ids, err := db.ListReapableDeviceIDs(time.Unix(now, 0), 10)
	if err != nil {
		t.Fatalf("ListReapableDeviceIDs failed: %v", err)
	}
	if len(ids) != 1 || ids[0] != retired.ID {
		t.Fatalf("only the retired identity may be reaped yet, got %v", ids)
	}

	setPresence(t, db, ghost.ID, now-DeviceDuplicateGraceSeconds-60, false)
	ids, err = db.ListReapableDeviceIDs(time.Unix(now, 0), 10)
	if err != nil {
		t.Fatalf("ListReapableDeviceIDs failed: %v", err)
	}
	want := map[string]bool{ghost.ID: true, retired.ID: true}
	if len(ids) != len(want) {
		t.Fatalf("expected the superseded duplicate and the retired identity, got %v", ids)
	}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("unexpected reapable device %s (lone offline devices and wake targets must survive)", id)
		}
	}
}

func TestReapRetiredDevicesRemovesDependentsAndFreesAddress(t *testing.T) {
	db := newPresenceTestDB(t)
	user, err := db.CreateUser("reap2@ttl.test", "account-password")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	now := time.Now().Unix()
	device, err := db.CreateDevice(user.ID, "default", "pubkey-reap", "Old Phone", "android", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO tunnels (id, device_id, protocol, local_port, remote_port, created_at)
		VALUES (?, ?, 'tcp', 8080, 9080, ?)`, "tunnel-reap", device.ID, now); err != nil {
		t.Fatalf("Failed to seed tunnel: %v", err)
	}
	setPresence(t, db, device.ID, now-DeviceRetiredGraceSeconds-60, false)

	reaped, err := db.ReapRetiredDevices(time.Unix(now, 0), 10)
	if err != nil {
		t.Fatalf("ReapRetiredDevices failed: %v", err)
	}
	if len(reaped) != 1 || reaped[0] != device.ID {
		t.Fatalf("expected the retired device to be reaped, got %v", reaped)
	}
	if _, err := db.GetDevice(device.ID); err == nil {
		t.Fatal("reaped device must be gone")
	}
	var tunnels int
	if err := db.QueryRow(`SELECT COUNT(*) FROM tunnels WHERE device_id = ?`, device.ID).Scan(&tunnels); err != nil {
		t.Fatalf("Failed to count tunnels: %v", err)
	}
	if tunnels != 0 {
		t.Fatalf("reaping must remove dependent tunnels, %d left", tunnels)
	}

	// The freed virtual address is reusable by the next registration.
	replacement, err := db.CreateDevice(user.ID, "default", "pubkey-replacement", "New Phone", "android", "")
	if err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}
	if replacement.VirtualIP != device.VirtualIP {
		t.Fatalf("expected the reclaimed address %s, got %s", device.VirtualIP, replacement.VirtualIP)
	}
}
