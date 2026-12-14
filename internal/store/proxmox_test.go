package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMigration34PreservesSingleTargetAndMachines(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), DBFile)

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 33; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 33`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	for _, kv := range [][2]string{
		{"proxmox.endpoint", "https://192.168.5.131:8006"},
		{"proxmox.token_id", "terraform@pve!infra"},
		{"proxmox.insecure", "true"},
		{"proxmox.discovery", `{"version":"8.2.4"}`},
	} {
		if _, err := rawDB.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)`, kv[0], kv[1]); err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	if _, err := rawDB.Exec(`INSERT INTO machines (
		name, kind, node, vm_id, cores, memory_mb, disk_gb,
		storage, bridge, template, ip_mode, ip_cidr, gateway,
		auto_configure, group_ids, ip_resolved, extra_json, applied_spec, applied_at, pending_delete, created_at
	) VALUES ('ct-legacy', 'lxc', 'pve', 101, 1, 512, 8, 'local-lvm', 'vmbr0', 'local:vztmpl/d.tar.zst', 'dhcp', '', '', 0, '[]', '192.168.5.50', '', '1:512:8', ?, 0, ?)`, now, now); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}

	tgt, err := GetProxmoxTarget(db, 1)
	if err != nil {
		t.Fatalf("migrated target: %v", err)
	}
	if tgt.Name != "default" || tgt.Endpoint != "https://192.168.5.131:8006" ||
		tgt.TokenID != "terraform@pve!infra" || !tgt.Insecure || !tgt.IsDefault ||
		tgt.DiscoveryJSON != `{"version":"8.2.4"}` {
		t.Fatalf("unexpected migrated target: %+v", tgt)
	}

	m, err := GetMachineByName(db, "ct-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if m.TargetID != 1 {
		t.Fatalf("legacy machine target_id = %d, want 1", m.TargetID)
	}
}

func TestProxmoxTargetsLifecycle(t *testing.T) {
	t.Parallel()
	db := openTestDB(t, filepath.Join(t.TempDir(), DBFile))
	now := time.Now()

	t1, err := CreateProxmoxTarget(db, ProxmoxTarget{
		Name:     "homelab-pve",
		Endpoint: "https://192.168.1.10:8006",
		TokenID:  "terraform@pve!homelab",
		Insecure: true,
		Defaults: ProxmoxDefaults{
			DefaultPoolID:  "homelab",
			DefaultStorage: "local-lvm",
			NamingPrefix:   "hl-",
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !t1.IsDefault {
		t.Error("first target should automatically become default")
	}

	t2, err := CreateProxmoxTarget(db, ProxmoxTarget{
		Name:     "lab-kampus",
		Endpoint: "https://10.10.0.5:8006",
		TokenID:  "student@pve!lab",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if t2.IsDefault {
		t.Error("second target should not steal default unless requested")
	}

	// Duplicate name is rejected.
	if _, err := CreateProxmoxTarget(db, ProxmoxTarget{
		Name:     "lab-kampus",
		Endpoint: "https://10.10.0.6:8006",
		TokenID:  "student@pve!lab2",
	}, now); !errors.Is(err, ErrTargetNameTaken) {
		t.Errorf("duplicate name err = %v, want ErrTargetNameTaken", err)
	}

	// Switch default to t2.
	if err := SetProxmoxTargetDefault(db, t2.ID); err != nil {
		t.Fatal(err)
	}
	def, err := GetDefaultProxmoxTarget(db)
	if err != nil || def.ID != t2.ID {
		t.Fatalf("default = %+v (%v), want %d", def, err, t2.ID)
	}

	// Assigning a machine to t1 blocks deleting t1.
	m, err := CreateMachine(db, Machine{
		TargetID: t1.ID, Name: "hl-web-1", Node: "pve", Cores: 1, MemoryMB: 512, DiskGB: 8,
		Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/d.tar.zst", IPMode: "dhcp",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := DeleteProxmoxTarget(db, t1.ID); !errors.Is(err, ErrTargetInUse) {
		t.Errorf("delete target with machine err = %v, want ErrTargetInUse", err)
	}
	if err := DeleteMachine(db, m.ID); err != nil {
		t.Fatal(err)
	}

	// Deleting default target t2 promotes t1 back to default.
	if err := DeleteProxmoxTarget(db, t2.ID); err != nil {
		t.Fatal(err)
	}
	def, err = GetDefaultProxmoxTarget(db)
	if err != nil || def.ID != t1.ID || !def.IsDefault {
		t.Fatalf("promoted default = %+v (%v), want t1", def, err)
	}
}
