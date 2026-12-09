package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSRecordsAndProviderTargetGuard(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Unix(1700000000, 0)
	tgt, err := CreateProviderTarget(db, ProviderTarget{
		Kind:       "cloudflare",
		Name:       "cf-main",
		ConfigJSON: `{"account_id":"acc-1"}`,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetProviderTargetDiscovery(db, tgt.ID, `{"token_status":"active","zones":[{"id":"z1","name":"example.com"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := SetProviderTargetDefaults(db, tgt.ID, `{"default_zone_id":"z1","default_ttl":1,"default_proxied":true}`); err != nil {
		t.Fatal(err)
	}
	reloaded, err := GetProviderTarget(db, tgt.ID)
	if err != nil || reloaded.DiscoveryJSON == "" || reloaded.DefaultsJSON == "" {
		t.Fatalf("expected persisted discovery & defaults, got %+v (%v)", reloaded, err)
	}

	rec, err := CreateDNSRecord(db, DNSRecord{
		TargetID: tgt.ID,
		ZoneID:   "z1",
		ZoneName: "example.com",
		Name:     "app.example.com",
		Type:     "A",
		Content:  "203.0.113.10",
		TTL:      1,
		Proxied:  true,
		Comment:  "initial",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.HasPendingChange() || rec.TFKey == "" {
		t.Fatalf("expected new DNS record to have tf_key and pending change: %+v", rec)
	}

	if err := DNSRecordConflict(db, tgt.ID, "z1", "app.example.com", "A", "203.0.113.10", 0); !errors.Is(err, ErrDNSRecordDuplicate) {
		t.Fatalf("expected ErrDNSRecordDuplicate, got %v", err)
	}
	if err := DNSRecordConflict(db, tgt.ID, "z1", "app.example.com", "CNAME", "other.example.com", 0); err == nil {
		t.Fatal("expected CNAME vs A conflict error")
	}

	appliedSpec := rec.SpecString()
	if err := MarkDNSRecordApplied(db, rec.ID, "cf-rec-1", appliedSpec, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec, _ = GetDNSRecord(db, rec.ID)
	if rec.HasPendingChange() || rec.CFRecordID != "cf-rec-1" {
		t.Fatalf("expected applied state, got %+v", rec)
	}

	// Edit then revert to previously applied state.
	rec.Content = "203.0.113.99"
	if err := UpdateDNSRecord(db, rec, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	edited, _ := GetDNSRecord(db, rec.ID)
	if !edited.HasPendingChange() {
		t.Fatal("expected edited DNS record to report pending change")
	}
	if err := RevertDNSRecord(db, rec.ID, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	reverted, _ := GetDNSRecord(db, rec.ID)
	if reverted.Content != "203.0.113.10" || reverted.HasPendingChange() {
		t.Fatalf("expected RevertDNSRecord to restore original content, got %+v", reverted)
	}

	if err := SetDNSRecordPendingDelete(db, rec.ID, true); err != nil {
		t.Fatal(err)
	}
	counts, err := CountDNSRecordsByTarget(db)
	if err != nil || counts[tgt.ID] != 1 {
		t.Fatalf("expected DNS count 1, got %v (%v)", counts, err)
	}

	if _, err := DeleteProviderTarget(db, tgt.ID); !errors.Is(err, ErrProviderTargetInUse) {
		t.Fatalf("expected ErrProviderTargetInUse while DNS record exists, got %v", err)
	}

	if err := DeleteDNSRecord(db, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := DeleteProviderTarget(db, tgt.ID); err != nil {
		t.Fatalf("expected DeleteProviderTarget to succeed once DNS record deleted: %v", err)
	}
}
