package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestProviderTargetsAndStackProviderKind(t *testing.T) {
	t.Parallel()
	db := openTestDB(t, filepath.Join(t.TempDir(), DBFile))
	now := time.Now()

	// Existing Proxmox stack model defaults provider_kind to 'proxmox'.
	pxStack, err := CreateStack(db, TFStack{
		Name:       "px-stack",
		Title:      "PX",
		TargetID:   1,
		HCLContent: `resource "proxmox_virtual_environment_pool" "p" { pool_id = "p" }`,
	}, now)
	if err != nil {
		t.Fatalf("CreateStack proxmox: %v", err)
	}
	if pxStack.ProviderKind != "proxmox" {
		t.Fatalf("expected default provider_kind=proxmox, got %q", pxStack.ProviderKind)
	}

	// First Cloudflare target automatically becomes default for cloudflare.
	cf1, err := CreateProviderTarget(db, ProviderTarget{
		Kind:       "cloudflare",
		Name:       "cf-main",
		ConfigJSON: `{"account_id":"acct-1"}`,
	}, now)
	if err != nil {
		t.Fatalf("CreateProviderTarget cf1: %v", err)
	}
	if !cf1.IsDefault {
		t.Fatalf("expected first cloudflare target to be default")
	}

	// First AWS target independently becomes default for aws.
	aws1, err := CreateProviderTarget(db, ProviderTarget{
		Kind:       "aws",
		Name:       "aws-prod",
		ConfigJSON: `{"region":"us-east-1"}`,
	}, now)
	if err != nil {
		t.Fatalf("CreateProviderTarget aws1: %v", err)
	}
	if !aws1.IsDefault {
		t.Fatalf("expected first aws target to be default")
	}

	// Duplicate name across provider_targets is rejected.
	if _, err := CreateProviderTarget(db, ProviderTarget{
		Kind: "aws",
		Name: "cf-main",
	}, now); !errors.Is(err, ErrProviderTargetNameTaken) {
		t.Fatalf("expected ErrProviderTargetNameTaken, got: %v", err)
	}

	// Second Cloudflare target with is_default=true clears cf1 default without touching aws1.
	cf2, err := CreateProviderTarget(db, ProviderTarget{
		Kind:      "cloudflare",
		Name:      "cf-lab",
		IsDefault: true,
	}, now)
	if err != nil {
		t.Fatalf("CreateProviderTarget cf2: %v", err)
	}
	defCF, err := GetDefaultProviderTarget(db, "cloudflare")
	if err != nil || defCF.ID != cf2.ID {
		t.Fatalf("expected default cloudflare target %d, got %+v (%v)", cf2.ID, defCF, err)
	}
	defAWS, err := GetDefaultProviderTarget(db, "aws")
	if err != nil || defAWS.ID != aws1.ID {
		t.Fatalf("expected aws default to stay %d, got %+v (%v)", aws1.ID, defAWS, err)
	}

	// Binding a stack to cf2 blocks deleting cf2 until stack is deleted.
	cfStack, err := CreateStack(db, TFStack{
		Name:         "cf-dns",
		Title:        "CF DNS",
		ProviderKind: "cloudflare",
		TargetID:     cf2.ID,
		HCLContent:   `resource "cloudflare_dns_record" "r" { zone_id = "z" }`,
	}, now)
	if err != nil {
		t.Fatalf("CreateStack cloudflare: %v", err)
	}
	if _, err := DeleteProviderTarget(db, cf2.ID); !errors.Is(err, ErrProviderTargetInUse) {
		t.Fatalf("expected ErrProviderTargetInUse, got: %v", err)
	}
	if err := DeleteStack(db, cfStack.ID); err != nil {
		t.Fatal(err)
	}
	deletedKind, err := DeleteProviderTarget(db, cf2.ID)
	if err != nil || deletedKind != "cloudflare" {
		t.Fatalf("DeleteProviderTarget cf2: kind=%q err=%v", deletedKind, err)
	}
	// Deleting the default cloudflare target promotes remaining cf1.
	defCF2, err := GetDefaultProviderTarget(db, "cloudflare")
	if err != nil || defCF2.ID != cf1.ID {
		t.Fatalf("expected cf1 to become default after cf2 delete, got %+v (%v)", defCF2, err)
	}
}
