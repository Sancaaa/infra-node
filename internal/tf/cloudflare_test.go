package tf

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudflareClientDiscoveryAndPagination(t *testing.T) {
	t.Parallel()
	const apiToken = "cf-super-secret-token-value-123456"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok-1","status":"active"}}`))
		case "/zones":
			page := r.URL.Query().Get("page")
			if page == "1" || page == "" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone1","name":"example.com.","status":"active","account":{"id":"acc1","name":"Main"}}],"result_info":{"page":1,"per_page":50,"total_pages":2,"count":1,"total_count":2}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone2","name":"alpha.net","status":"active","account":{"id":"acc1","name":"Main"}}],"result_info":{"page":2,"per_page":50,"total_pages":2,"count":1,"total_count":2}}`))
		case "/zones/zone1/dns_records":
			page := r.URL.Query().Get("page")
			if page == "1" || page == "" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec2","zone_id":"zone1","zone_name":"example.com","name":"www.example.com","type":"A","content":"203.0.113.10","ttl":1,"proxied":true}],"result_info":{"page":1,"per_page":100,"total_pages":2}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec1","zone_id":"zone1","zone_name":"example.com","name":"example.com","type":"MX","content":"mail.example.com","ttl":300,"proxied":false,"priority":10}],"result_info":{"page":2,"per_page":100,"total_pages":2}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewCloudflareClient(CloudflareConfig{APIToken: apiToken, BaseURL: srv.URL})
	disc, err := client.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if disc.TokenStatus != "active" {
		t.Fatalf("TokenStatus = %q, want active", disc.TokenStatus)
	}
	if len(disc.Zones) != 2 || disc.Zones[0].Name != "alpha.net" || disc.Zones[1].Name != "example.com" {
		t.Fatalf("unexpected sorted zones: %+v", disc.Zones)
	}

	recs, err := client.ListDNSRecords(context.Background(), "zone1")
	if err != nil {
		t.Fatalf("ListDNSRecords: %v", err)
	}
	if len(recs) != 2 || recs[0].Type != "MX" || recs[0].Priority != 10 || !recs[1].Proxied {
		t.Fatalf("unexpected DNS records: %+v", recs)
	}

	badClient := NewCloudflareClient(CloudflareConfig{APIToken: "wrong-token-value-123456", BaseURL: srv.URL})
	if _, err := badClient.VerifyToken(context.Background()); err == nil || strings.Contains(err.Error(), "wrong-token-value-123456") {
		t.Fatalf("expected scrubbed auth error, got: %v", err)
	}
}

func TestDNSValidationAndDefaults(t *testing.T) {
	t.Parallel()
	if _, err := CheckCloudflareDefaults(CloudflareDefaults{DefaultTTL: 30}); err == nil {
		t.Fatal("expected TTL 30 to fail")
	}
	proxied := true
	def, err := CheckCloudflareDefaults(CloudflareDefaults{DefaultZoneID: "zone_123", DefaultTTL: 1, DefaultProxied: &proxied})
	if err != nil || def.DefaultZoneID != "zone_123" || def.DefaultTTL != 1 || def.DefaultProxied == nil || !*def.DefaultProxied {
		t.Fatalf("unexpected CheckCloudflareDefaults result: %+v err=%v", def, err)
	}

	validCases := []DNSRecordInput{
		{ZoneID: "z1", ZoneName: "example.com", Name: "@", Type: "a", Content: "203.0.113.5", TTL: 1, Proxied: true},
		{ZoneID: "z1", ZoneName: "example.com", Name: "v6", Type: "AAAA", Content: "2001:db8::1", TTL: 120, Proxied: false},
		{ZoneID: "z1", ZoneName: "example.com", Name: "app", Type: "CNAME", Content: "Target.Example.COM.", TTL: 1, Proxied: true},
		{ZoneID: "z1", ZoneName: "example.com", Name: "_txt", Type: "TXT", Content: "v=spf1 ~all", TTL: 300},
		{ZoneID: "z1", ZoneName: "example.com", Name: "@", Type: "MX", Content: "mail.example.com.", TTL: 600, Priority: 10},
	}
	for _, tc := range validCases {
		got, err := ValidateDNSRecord(tc)
		if err != nil {
			t.Fatalf("ValidateDNSRecord(%+v) unexpected error: %v", tc, err)
		}
		if !strings.Contains(got.Name, "example.com") {
			t.Fatalf("expected normalized FQDN for %+v, got %q", tc, got.Name)
		}
	}

	invalidCases := []DNSRecordInput{
		{ZoneID: "z1", ZoneName: "example.com", Name: "bad host", Type: "A", Content: "203.0.113.5", TTL: 1},
		{ZoneID: "z1", ZoneName: "example.com", Name: "app", Type: "A", Content: "2001:db8::1", TTL: 1},
		{ZoneID: "z1", ZoneName: "example.com", Name: "app", Type: "AAAA", Content: "203.0.113.5", TTL: 1},
		{ZoneID: "z1", ZoneName: "example.com", Name: "app", Type: "CNAME", Content: "203.0.113.5", TTL: 1},
		{ZoneID: "z1", ZoneName: "example.com", Name: "@", Type: "TXT", Content: "ok", TTL: 1, Proxied: true},
		{ZoneID: "z1", ZoneName: "example.com", Name: "@", Type: "MX", Content: "mail.example.com", TTL: 1, Proxied: true},
		{ZoneID: "z1", ZoneName: "example.com", Name: "@", Type: "MX", Content: "mail.example.com", TTL: 1, Priority: 70000},
		{ZoneID: "z1", ZoneName: "example.com", Name: "app", Type: "SRV", Content: "x", TTL: 1},
	}
	for _, tc := range invalidCases {
		if _, err := ValidateDNSRecord(tc); err == nil {
			t.Fatalf("expected ValidateDNSRecord(%+v) to fail", tc)
		}
	}
}

func TestDNSWorkspaceRenderStateAndZipExport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	proxied := true
	prio := 10
	specs := map[string]DNSRecordSpec{
		"r_web": {
			ZoneID:  "z1",
			Name:    "app.example.com",
			Type:    "A",
			Content: "203.0.113.10",
			TTL:     1,
			Proxied: &proxied,
			Comment: "web",
		},
		"r_mx": {
			ZoneID:   "z1",
			Name:     "example.com",
			Type:     "MX",
			Content:  "mail.example.com",
			TTL:      300,
			Priority: &prio,
		},
	}
	files, err := RenderDNS(specs)
	if err != nil {
		t.Fatalf("RenderDNS: %v", err)
	}
	if !strings.Contains(files["main.tf"], `resource "cloudflare_dns_record" "record"`) ||
		!strings.Contains(files["provider.tf"], `provider "cloudflare"`) {
		t.Fatalf("unexpected rendered DNS workspace files")
	}
	if strings.Contains(files["main.tf"], `output "dns_records"`) || !strings.Contains(files["outputs.tf"], `output "dns_records"`) {
		t.Fatalf("expected output dns_records only in outputs.tf (not duplicated in main.tf)")
	}
	if err := WriteDNS(dir, files); err != nil {
		t.Fatalf("WriteDNS: %v", err)
	}
	readFiles, err := ReadDNS(dir)
	if err != nil || len(readFiles) != 6 {
		t.Fatalf("ReadDNS got %d files, err=%v", len(readFiles), err)
	}

	if err := WriteDNSImport(dir, "r_web", "z1", "cfrec_1"); err != nil {
		t.Fatalf("WriteDNSImport: %v", err)
	}
	impRaw, err := os.ReadFile(filepath.Join(dir, "imports.tf"))
	if err != nil || !strings.Contains(string(impRaw), `id = "z1/cfrec_1"`) {
		t.Fatalf("unexpected imports.tf: %s (%v)", string(impRaw), err)
	}
	ClearDNSImport(dir)
	if _, err := os.Stat(filepath.Join(dir, "imports.tf")); !os.IsNotExist(err) {
		t.Fatalf("expected imports.tf to be cleared")
	}

	hclPrev, varsPrev := RenderDNSRecordPreview("r_web", specs["r_web"])
	if !strings.Contains(hclPrev, `resource "cloudflare_dns_record" "r_web"`) || !strings.Contains(varsPrev, "203.0.113.10") {
		t.Fatalf("unexpected preview: hcl=%s vars=%s", hclPrev, varsPrev)
	}

	stateJSON, _ := json.Marshal(map[string]any{
		"values": map[string]any{
			"outputs": map[string]any{
				"dns_records": map[string]any{
					"value": map[string]any{
						"r_web": map[string]any{
							"id": "cfrec_1", "zone_id": "z1", "name": "app.example.com", "type": "A", "content": "203.0.113.10", "ttl": 1, "proxied": true,
						},
					},
				},
			},
		},
	})
	stMap, err := ParseDNSState(stateJSON)
	if err != nil || stMap["r_web"].ID != "cfrec_1" || !stMap["r_web"].Proxied {
		t.Fatalf("unexpected ParseDNSState: %+v (err=%v)", stMap, err)
	}

	if got := PlainSummary(&Plan{
		Changes: []Change{{Address: `cloudflare_dns_record.record["r_web"]`, Action: "create"}},
		Summary: Summary{Add: 1},
	}); got != "1 DNS record will be created." {
		t.Fatalf("PlainSummary = %q", got)
	}

	zipBytes, err := ExportCloudflareDNSBundle("cf-prod", specs)
	if err != nil {
		t.Fatalf("ExportCloudflareDNSBundle: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	found := map[string]bool{}
	for _, f := range zr.File {
		found[f.Name] = true
		rc, _ := f.Open()
		body, _ := io.ReadAll(rc)
		_ = rc.Close()
		if strings.Contains(string(body), "terraform.tfstate") {
			t.Fatalf("unexpected state reference in %s", f.Name)
		}
	}
	for _, wantName := range []string{"README.md", "versions.tf", "provider.tf", "variables.tf", "main.tf", "outputs.tf", "terraform.tfvars.example"} {
		if !found[wantName] {
			t.Fatalf("zip export missing %s", wantName)
		}
	}
}
