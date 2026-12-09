package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStage8FoundryRulesAndRequestsCRUD(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now()
	swap := 256
	nesting := true
	bp, err := CreateCustomBlueprint(db, CustomBlueprint{
		Name:        "lab-lxc",
		Title:       "Lab Container",
		Description: "Constrained student LXC",
		Kind:        MachineKindLXC,
		TargetID:    1,
		Schema: BlueprintSchema{
			Defaults: BlueprintDefaults{
				Cores: 2, MemoryMB: 1024, DiskGB: 10, SwapMB: &swap,
				PoolID: "labs", Storage: "local-lvm", Bridge: "vmbr0",
				Template: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
				Nesting:  &nesting,
			},
			LockedFields: []string{"pool_id", "storage"},
			MaxCores:     4,
		},
	}, now)
	if err != nil {
		t.Fatalf("CreateCustomBlueprint: %v", err)
	}
	if _, err := CreateCustomBlueprint(db, bp, now); !errors.Is(err, ErrBlueprintNameTaken) {
		t.Fatalf("expected ErrBlueprintNameTaken, got %v", err)
	}
	byName, err := GetCustomBlueprintByName(db, "lab-lxc")
	if err != nil || byName.ID != bp.ID || len(byName.Schema.LockedFields) != 2 {
		t.Fatalf("GetCustomBlueprintByName: %+v %v", byName, err)
	}
	bp.Title = "Lab LXC v2"
	updatedBP, err := UpdateCustomBlueprint(db, bp, now.Add(time.Minute))
	if err != nil || updatedBP.Title != "Lab LXC v2" {
		t.Fatalf("UpdateCustomBlueprint: %+v %v", updatedBP, err)
	}

	rule, err := CreateGuardrailRule(db, GuardrailRule{
		Name: "require-pool", Kind: "all", Field: "pool_id", Op: "required", Action: "warn", Enabled: true,
	}, now)
	if err != nil {
		t.Fatalf("CreateGuardrailRule: %v", err)
	}
	if _, err := CreateGuardrailRule(db, rule, now); !errors.Is(err, ErrGuardrailRuleTaken) {
		t.Fatalf("expected ErrGuardrailRuleTaken, got %v", err)
	}
	rule.Action = "block"
	if ur, err := UpdateGuardrailRule(db, rule); err != nil || ur.Action != "block" {
		t.Fatalf("UpdateGuardrailRule: %+v %v", ur, err)
	}

	mr, err := CreateMachineRequest(db, MachineRequest{
		RequestedBy: "otto", TargetID: 1, Name: "lab-web", Kind: MachineKindLXC,
		PayloadJSON: `{"name":"lab-web"}`, Note: "For class demo", Warnings: []string{"missing prefix"},
	}, now)
	if err != nil || mr.Status != "pending" {
		t.Fatalf("CreateMachineRequest: %+v %v", mr, err)
	}
	resolved, err := ResolveMachineRequest(db, mr.ID, "approved", "ada", "Looks good", 42, now.Add(time.Second))
	if err != nil || resolved.Status != "approved" || resolved.MachineID != 42 {
		t.Fatalf("ResolveMachineRequest: %+v %v", resolved, err)
	}
	if _, err := ResolveMachineRequest(db, mr.ID, "rejected", "ada", "Too late", 0, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on double resolve, got %v", err)
	}

	if err := DeleteGuardrailRule(db, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := DeleteCustomBlueprint(db, bp.ID); err != nil {
		t.Fatal(err)
	}
}
