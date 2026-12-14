package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsAndMachinesLifecycle(t *testing.T) {
	t.Parallel()
	db := openTestDB(t, filepath.Join(t.TempDir(), DBFile))
	now := time.Now()

	if err := SetSetting(db, "proxmox.endpoint", "https://192.168.1.10:8006"); err != nil {
		t.Fatal(err)
	}
	if err := SetSetting(db, "proxmox.endpoint", "https://192.168.1.11:8006"); err != nil {
		t.Fatal(err)
	}
	if all, err := GetSettings(db, "proxmox."); err != nil || all["proxmox.endpoint"] != "https://192.168.1.11:8006" {
		t.Fatalf("settings: %+v %v", all, err)
	}

	m, err := CreateMachine(db, Machine{
		Name: "web-1", Node: "pve", Cores: 2, MemoryMB: 1024, DiskGB: 16,
		Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/debian-12.tar.zst",
		IPMode: "static", IPCIDR: "10.0.0.50/24", Gateway: "10.0.0.1",
		AutoConfigure: true, GroupIDs: []int64{3, 7},
	}, now)
	if err != nil || !m.HasPendingChange() || m.StaticIP() != "10.0.0.50" || len(m.GroupIDs) != 2 {
		t.Fatalf("create: %+v %v", m, err)
	}

	if err := MachineConflict(db, "web-1", "10.0.0.99"); !errors.Is(err, ErrMachineNameTaken) {
		t.Errorf("same name: %v", err)
	}
	if err := MachineConflict(db, "web-2", "10.0.0.50"); !errors.Is(err, ErrMachineIPTaken) {
		t.Errorf("same IP: %v", err)
	}
	if err := HostConflict(db, "web-1", "10.0.0.99", 22, 0); !errors.Is(err, ErrNameIsMachine) {
		t.Errorf("host taking machine name: %v", err)
	}
	if _, err := CreateGroup(db, "web-1", now); !errors.Is(err, ErrNameIsMachine) {
		t.Errorf("group taking machine name: %v", err)
	}

	if err := MarkMachineApplied(db, m.ID, 101, "10.0.0.50", m.SizeSpec(), now); err != nil {
		t.Fatal(err)
	}
	if err := UpdateMachineSize(db, m.ID, 4, 2048, 32); err != nil {
		t.Fatal(err)
	}
	m, _ = GetMachine(db, m.ID)
	if !m.HasPendingChange() || m.MemoryMB != 2048 {
		t.Fatalf("resized: %+v", m)
	}
	if err := RevertMachine(db, m.ID); err != nil {
		t.Fatal(err)
	}
	m, _ = GetMachine(db, m.ID)
	if m.HasPendingChange() || m.MemoryMB != 1024 {
		t.Fatalf("reverted: %+v", m)
	}

	h, err := CreateHost(db, Host{Name: "web-1", Address: "10.0.0.50", Port: 22, User: "root", SudoOK: true, Status: "online"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetMachineHost(db, m.ID, h.ID, "10.0.0.50"); err != nil {
		t.Fatal(err)
	}
	if byHost, err := HostMachineMap(db); err != nil || byHost[h.ID].Name != "web-1" {
		t.Fatalf("HostMachineMap: %+v %v", byHost, err)
	}
	if err := HostConflict(db, "web-1", "10.0.0.50", 22, h.ID); err != nil {
		t.Errorf("own host edit conflicted: %v", err)
	}
}

func TestVMMachinesAndMigration32PreservesExistingLXC(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), DBFile)

	// Simulate an existing v31 database with a pre-existing LXC row before migration 32.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 31; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 31`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := rawDB.Exec(`INSERT INTO machines (
		name, node, vm_id, cores, memory_mb, disk_gb,
		storage, bridge, template, ip_mode, ip_cidr, gateway,
		auto_configure, group_ids, ip_resolved, applied_spec, applied_at, pending_delete, created_at
	) VALUES ('legacy-ct', 'pve', 101, 1, 512, 8, 'local-lvm', 'vmbr0', 'local:vztmpl/debian-12.tar.zst', 'dhcp', '', '', 0, '[]', '10.0.0.10', '1:512:8', ?, 0, ?)`, now, now); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	// Re-open with OpenDB to apply migration 32 and verify backward compatibility.
	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}
	legacy, err := GetMachineByName(db, "legacy-ct")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Kind != MachineKindLXC || legacy.EffectiveKind() != MachineKindLXC || legacy.EffectiveSSHUser() != "root" || legacy.HasPendingChange() {
		t.Fatalf("legacy LXC row corrupted after migration 32: %+v", legacy)
	}

	// Create a QEMU VM machine with extra_json metadata.
	vm, err := CreateMachine(db, Machine{
		Name:     "app-vm",
		Kind:     MachineKindVM,
		Node:     "pve",
		Cores:    2,
		MemoryMB: 2048,
		DiskGB:   20,
		Storage:  "local-lvm",
		Bridge:   "vmbr0",
		Template: "vm-template:9000",
		IPMode:   "static",
		IPCIDR:   "10.0.0.60/24",
		Gateway:  "10.0.0.1",
		Extra: MachineExtra{
			Blueprint:     "web_app_node",
			VMSource:      "clone",
			TemplateVMID:  9000,
			SSHUser:       "ubuntu",
			VLANID:        20,
			DiskInterface: "scsi0",
			DNSServers:    []string{"1.1.1.1"},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := GetMachine(db, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.EffectiveKind() != MachineKindVM || got.EffectiveSSHUser() != "ubuntu" ||
		got.Extra.VMSource != "clone" || got.Extra.TemplateVMID != 9000 ||
		got.Extra.VLANID != 20 || len(got.Extra.DNSServers) != 1 || got.Extra.DNSServers[0] != "1.1.1.1" {
		t.Fatalf("loaded VM mismatch: %+v", got)
	}
	if err := MarkMachineApplied(db, got.ID, 120, "10.0.0.60", got.SizeSpec(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := UpdateMachineSize(db, got.ID, 4, 4096, 40); err != nil {
		t.Fatal(err)
	}
	if err := RevertMachine(db, got.ID); err != nil {
		t.Fatal(err)
	}
	reverted, _ := GetMachine(db, got.ID)
	if reverted.Cores != 2 || reverted.MemoryMB != 2048 || reverted.DiskGB != 20 || reverted.HasPendingChange() {
		t.Fatalf("reverted VM mismatch: %+v (appliedSpec=%q)", reverted, fmt.Sprintf("%d:%d:%d", reverted.Cores, reverted.MemoryMB, reverted.DiskGB))
	}
}
