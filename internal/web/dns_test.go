package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func installDNSTerraformStub(t *testing.T, a *testApp, wantToken string) {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-dns")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	stubSrc := `package main
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type dnsVarSpec struct {
	ZoneID   string ` + "`json:\"zone_id\"`" + `
	Name     string ` + "`json:\"name\"`" + `
	Type     string ` + "`json:\"type\"`" + `
	Content  string ` + "`json:\"content\"`" + `
	TTL      int    ` + "`json:\"ttl\"`" + `
	Proxied  *bool  ` + "`json:\"proxied\"`" + `
	Priority *int   ` + "`json:\"priority\"`" + `
	Comment  string ` + "`json:\"comment\"`" + `
}

type tfvarsDoc struct {
	DNSRecords map[string]dnsVarSpec ` + "`json:\"dns_records\"`" + `
}

type savedState struct {
	Mode    string                 ` + "`json:\"mode\"`" + `
	Records map[string]dnsVarSpec  ` + "`json:\"records\"`" + `
	StackUp bool                   ` + "`json:\"stack_up\"`" + `
}

func readTFVars() (tfvarsDoc, bool) {
	b, err := os.ReadFile("dns.auto.tfvars.json")
	if err != nil {
		return tfvarsDoc{}, false
	}
	var doc tfvarsDoc
	_ = json.Unmarshal(b, &doc)
	if doc.DNSRecords == nil {
		doc.DNSRecords = map[string]dnsVarSpec{}
	}
	return doc, true
}

func readState(path string) savedState {
	b, err := os.ReadFile(path)
	if err != nil {
		return savedState{Records: map[string]dnsVarSpec{}}
	}
	var st savedState
	_ = json.Unmarshal(b, &st)
	if st.Records == nil {
		st.Records = map[string]dnsVarSpec{}
	}
	return st
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Println("Terraform v1.9.8")
		return
	}
	if got := os.Getenv("CLOUDFLARE_API_TOKEN"); got != ` + "`" + `` + "`" + ` && got != "` + wantToken + `" {
		fmt.Fprintln(os.Stderr, "wrong CLOUDFLARE_API_TOKEN:", got)
		os.Exit(1)
	}
	switch cmd {
	case "init", "validate", "apply", "plan":
		if os.Getenv("CLOUDFLARE_API_TOKEN") != "` + wantToken + `" {
			fmt.Fprintln(os.Stderr, "missing CLOUDFLARE_API_TOKEN")
			os.Exit(1)
		}
	}
	switch cmd {
	case "init":
		if _, err := os.Stat("FAIL_INIT.flag"); err == nil {
			fmt.Fprintln(os.Stderr, "Error: Simulated terraform init failure")
			os.Exit(1)
		}
		_ = os.MkdirAll(".terraform", 0o700)
		fmt.Println("Initialized!")
	case "validate":
		raw, _ := os.ReadFile("main.tf")
		if strings.Contains(string(raw), "BAD_HCL") {
			fmt.Println(` + "`" + `{"valid":false,"error_count":1,"diagnostics":[{"severity":"error","summary":"Invalid HCL","detail":"Unexpected BAD_HCL token"}]}` + "`" + `)
			os.Exit(1)
		}
		fmt.Println(` + "`" + `{"valid":true,"error_count":0,"warning_count":0,"diagnostics":[]}` + "`" + `)
	case "plan":
		var outPath string
		statePath := "terraform.tfstate"
		destroy := false
		refresh := false
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") {
				outPath = strings.TrimPrefix(a, "-out=")
			}
			if strings.HasPrefix(a, "-state=") {
				statePath = strings.TrimPrefix(a, "-state=")
			}
			if a == "-destroy" {
				destroy = true
			}
			if a == "-refresh-only" {
				refresh = true
			}
		}
		vars, isDNS := readTFVars()
		st := readState(statePath)
		if refresh {
			drift := []any{}
			if _, err := os.Stat("DRIFT.flag"); err == nil {
				for k, v := range st.Records {
					after := v
					after.Content = "198.51.100.250"
					drift = append(drift, map[string]any{
						"address": fmt.Sprintf("cloudflare_dns_record.record[%q]", k),
						"change": map[string]any{
							"actions": []string{"update"},
							"before":  map[string]any{"content": v.Content},
							"after":   map[string]any{"content": after.Content},
						},
					})
					break
				}
			}
			b, _ := json.Marshal(map[string]any{"resource_changes": []any{}, "resource_drift": drift})
			_ = os.WriteFile(outPath, b, 0o600)
			return
		}
		if !isDNS {
			if destroy {
				_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"cloudflare_dns_record.custom","change":{"actions":["delete"],"before":{"name":"custom.example.com"},"after":null}}],"resource_drift":[]}` + "`" + `), 0o600)
				_ = os.WriteFile(outPath+".mode", []byte("stack-destroy"), 0o600)
				return
			}
			_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"cloudflare_dns_record.custom","change":{"actions":["create"],"before":null,"after":{"name":"custom.example.com"}}}],"resource_drift":[]}` + "`" + `), 0o600)
			_ = os.WriteFile(outPath+".mode", []byte("stack-apply"), 0o600)
			return
		}
		if _, err := os.Stat("imports.tf"); err == nil {
			_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[],"resource_drift":[]}` + "`" + `), 0o600)
			_ = os.WriteFile(outPath+".mode", []byte("dns-adopt"), 0o600)
			return
		}
		changes := []any{}
		keys := map[string]bool{}
		for k := range vars.DNSRecords {
			keys[k] = true
		}
		for k := range st.Records {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wantRec, hasWant := vars.DNSRecords[k]
			haveRec, hasHave := st.Records[k]
			addr := fmt.Sprintf("cloudflare_dns_record.record[%q]", k)
			switch {
			case hasWant && !hasHave:
				changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"create"}, "before": nil, "after": wantRec}})
			case !hasWant && hasHave:
				changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"delete"}, "before": haveRec, "after": nil}})
			case hasWant && hasHave:
				if wantRec.Name != haveRec.Name || wantRec.Type != haveRec.Type {
					changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"delete", "create"}, "before": haveRec, "after": wantRec}})
				} else if wantRec.Content != haveRec.Content || wantRec.TTL != haveRec.TTL || wantRec.Comment != haveRec.Comment {
					changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"update"}, "before": haveRec, "after": wantRec}})
				}
			}
		}
		b, _ := json.Marshal(map[string]any{"resource_changes": changes, "resource_drift": []any{}})
		_ = os.WriteFile(outPath, b, 0o600)
		_ = os.WriteFile(outPath+".mode", []byte("dns-sync"), 0o600)
	case "show":
		target := ""
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				target = a
			}
		}
		if target != "" {
			b, _ := os.ReadFile(target)
			os.Stdout.Write(b)
			return
		}
		st := readState("terraform.tfstate")
		_, isDNS := readTFVars()
		if !isDNS && st.Mode == "stack" {
			res := []any{}
			if st.StackUp {
				res = append(res, map[string]any{"address": "cloudflare_dns_record.custom", "mode": "managed"})
			}
			b, _ := json.Marshal(map[string]any{"values": map[string]any{"root_module": map[string]any{"resources": res}, "outputs": map[string]any{}}})
			os.Stdout.Write(b)
			return
		}
		outRecs := map[string]any{}
		for k, v := range st.Records {
			prox := false
			if v.Proxied != nil {
				prox = *v.Proxied
			}
			outRecs[k] = map[string]any{
				"id":      "cf_" + k,
				"zone_id": v.ZoneID,
				"name":    v.Name,
				"type":    v.Type,
				"content": v.Content,
				"ttl":     v.TTL,
				"proxied": prox,
			}
		}
		b, _ := json.Marshal(map[string]any{
			"values": map[string]any{
				"outputs": map[string]any{
					"dns_records": map[string]any{"value": outRecs},
				},
			},
		})
		os.Stdout.Write(b)
	case "apply":
		planPath := os.Args[len(os.Args)-1]
		modeBytes, _ := os.ReadFile(planPath + ".mode")
		mode := strings.TrimSpace(string(modeBytes))
		_ = os.Remove(planPath + ".mode")
		switch mode {
		case "stack-destroy":
			b, _ := json.Marshal(savedState{Mode: "stack", StackUp: false})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		case "stack-apply":
			b, _ := json.Marshal(savedState{Mode: "stack", StackUp: true})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		default:
			vars, _ := readTFVars()
			b, _ := json.Marshal(savedState{Mode: "dns", Records: vars.DNSRecords})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		}
		_ = filepath.Base(planPath)
		fmt.Println("Apply complete!")
	}
}`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcFile)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build dns terraform stub: %v\n%s", err, out)
	}
	a.s.tf.Bin = binPath
}

func startFakeCloudflareServer(t *testing.T, wantToken string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Invalid token"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"cf-tok-1","status":"active"}}`))
		case "/zones":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com","status":"active","account":{"id":"acc-1","name":"Ops"}},{"id":"z2","name":"beta.io","status":"active","account":{"id":"acc-1","name":"Ops"}}],"result_info":{"page":1,"per_page":50,"total_pages":1}}`))
		case "/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"live-1","zone_id":"z1","zone_name":"example.com","name":"existing.example.com","type":"A","content":"203.0.113.50","ttl":1,"proxied":true},{"id":"live-adopt","zone_id":"z1","zone_name":"example.com","name":"legacy.example.com","type":"TXT","content":"v=spf1 ~all","ttl":300,"proxied":false,"comment":"imported"}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStage11CloudflareDNSLifecycleAndStackIsolation(t *testing.T) {
	t.Parallel()
	const cfToken = "cf-stage11-never-leak-token-secret-xyz"
	a := newTestApp(t)
	installDNSTerraformStub(t, a, cfToken)
	cfSrv := startFakeCloudflareServer(t, cfToken)
	a.s.cloudflareAPIBase = cfSrv.URL

	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	if _, err := store.CreateHost(a.db, store.Host{Name: "edge-node", Address: "198.51.100.7", Port: 22, User: "root"}, a.s.now()); err != nil {
		t.Fatal(err)
	}

	// 1. Create Cloudflare target + Discovery + Defaults.
	tRec := a.do("POST", "/api/providers/targets", admin, map[string]any{
		"kind":       "cloudflare",
		"name":       "cf-prod",
		"account_id": "acc-1",
		"api_token":  cfToken,
	})
	want(t, tRec, http.StatusCreated)
	var tResp struct {
		Target struct {
			ID int64 `json:"id"`
		} `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tResp)
	tid := tResp.Target.ID
	if strings.Contains(tRec.Body.String(), cfToken) {
		t.Fatal("target creation response leaked Cloudflare API token")
	}

	want(t, a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/test", operator, map[string]any{}), http.StatusForbidden)
	testRec := a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/test", admin, map[string]any{})
	want(t, testRec, http.StatusOK)
	if !strings.Contains(testRec.Body.String(), "example.com") || strings.Contains(testRec.Body.String(), cfToken) {
		t.Fatalf("unexpected discovery output: %s", testRec.Body.String())
	}

	proxTrue := true
	defRec := a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/defaults", admin, map[string]any{
		"default_zone_id": "z1",
		"default_ttl":     300,
		"default_proxied": &proxTrue,
	})
	want(t, defRec, http.StatusOK)

	// 2. RBAC & Initial /api/dns (Host/Machine IP Picker included).
	want(t, a.do("POST", "/api/dns", operator, map[string]any{"name": "app"}), http.StatusForbidden)
	want(t, a.do("GET", "/api/dns/export", viewer, nil), http.StatusForbidden)
	list0 := a.do("GET", "/api/dns", viewer, nil)
	want(t, list0, http.StatusOK)
	if !strings.Contains(list0.Body.String(), "198.51.100.7") {
		t.Fatalf("expected host IP picker candidate in /api/dns, got: %s", list0.Body.String())
	}

	// 3. Preview & Guardrails (SSH proxy warning + Apex/MX warning).
	sshPrev := a.do("POST", "/api/dns/preview", admin, map[string]any{
		"target_id": tid, "zone_id": "z1", "name": "ssh", "type": "A", "content": "198.51.100.7", "ttl": 1, "proxied": true,
	})
	want(t, sshPrev, http.StatusOK)
	if !strings.Contains(sshPrev.Body.String(), `"status":"warning"`) || !strings.Contains(sshPrev.Body.String(), `cloudflare_dns_record`) {
		t.Fatalf("expected SSH proxy warning + HCL preview, got: %s", sshPrev.Body.String())
	}

	// 4. Live-zone conflict check blocks creating a duplicate that already exists in Cloudflare.
	conflictRec := a.do("POST", "/api/dns", admin, map[string]any{
		"target_id": tid, "zone_id": "z1", "name": "existing", "type": "A", "content": "203.0.113.50", "ttl": 1, "proxied": true,
	})
	want(t, conflictRec, http.StatusConflict)

	// 5. Create record inheriting defaults (zone z1, ttl 300, proxied true) -> Plan -> Apply.
	cRec := a.do("POST", "/api/dns", admin, map[string]any{
		"target_id": tid, "name": "web", "type": "A", "content": "198.51.100.7", "comment": "edge web",
	})
	want(t, cRec, http.StatusCreated)
	var createdWrap struct {
		Record store.DNSRecord `json:"record"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &createdWrap)
	recID := createdWrap.Record.ID
	if createdWrap.Record.ZoneID != "z1" || createdWrap.Record.TTL != 300 || !createdWrap.Record.Proxied || createdWrap.Record.Name != "web.example.com" {
		t.Fatalf("expected defaults & FQDN normalization, got: %+v", createdWrap.Record)
	}

	pRec := a.do("POST", "/api/dns/plan", admin, map[string]any{"target_id": tid})
	want(t, pRec, http.StatusOK)
	var pWrap struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Applicable bool `json:"applicable"`
	}
	_ = json.Unmarshal(pRec.Body.Bytes(), &pWrap)
	if !pWrap.Applicable || pWrap.Plan.ID == "" {
		t.Fatalf("expected applicable DNS plan: %s", pRec.Body.String())
	}

	apRec := a.do("POST", "/api/dns/apply", admin, map[string]any{"target_id": tid, "plan_id": pWrap.Plan.ID})
	want(t, apRec, http.StatusOK)
	if strings.Contains(apRec.Body.String(), cfToken) || !strings.Contains(apRec.Body.String(), "web.example.com (A)") {
		t.Fatalf("unexpected DNS apply SSE output: %s", apRec.Body.String())
	}

	// 6. Edit -> Cancel reverts; Edit -> Plan -> Apply updates & creates state backup.
	want(t, a.do("POST", "/api/dns/"+jsonInt(recID)+"/edit", admin, map[string]any{
		"target_id": tid, "zone_id": "z1", "name": "web", "type": "A", "content": "198.51.100.9", "ttl": 300, "proxied": true,
	}), http.StatusOK)
	want(t, a.do("POST", "/api/dns/"+jsonInt(recID)+"/cancel", admin, map[string]any{}), http.StatusNoContent)
	afterCancel, _ := store.GetDNSRecord(a.db, recID)
	if afterCancel.Content != "198.51.100.7" || afterCancel.HasPendingChange() {
		t.Fatalf("expected cancel to revert content, got %+v", afterCancel)
	}

	want(t, a.do("POST", "/api/dns/"+jsonInt(recID)+"/edit", admin, map[string]any{
		"target_id": tid, "zone_id": "z1", "name": "web", "type": "A", "content": "198.51.100.8", "ttl": 600, "proxied": true,
	}), http.StatusOK)
	pRec2 := a.do("POST", "/api/dns/plan", admin, map[string]any{"target_id": tid})
	want(t, pRec2, http.StatusOK)
	_ = json.Unmarshal(pRec2.Body.Bytes(), &pWrap)
	want(t, a.do("POST", "/api/dns/apply", admin, map[string]any{"target_id": tid, "plan_id": pWrap.Plan.ID}), http.StatusOK)

	// State backup should now exist after 2nd apply.
	bRec := a.do("GET", "/api/dns/backups?target_id="+jsonInt(tid), admin, nil)
	want(t, bRec, http.StatusOK)
	if !strings.Contains(bRec.Body.String(), `.tfstate`) {
		t.Fatalf("expected DNS state backup, got: %s", bRec.Body.String())
	}

	// 7. Drift check detects external change cleanly.
	dnsDir := tf.DNSWorkspaceDir(a.s.remote.DataDir(), tid)
	if err := os.WriteFile(filepath.Join(dnsDir, "DRIFT.flag"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	driftRec := a.do("POST", "/api/dns/drift", admin, map[string]any{"target_id": tid})
	want(t, driftRec, http.StatusOK)
	if !strings.Contains(driftRec.Body.String(), "web.example.com (A)") {
		t.Fatalf("expected drift item for web.example.com, got: %s", driftRec.Body.String())
	}
	_ = os.Remove(filepath.Join(dnsDir, "DRIFT.flag"))

	// 8. Adopt existing live record -> clean zero-change plan -> apply saves record and clears imports.tf.
	adoptPrev := a.do("POST", "/api/dns/adopt/preview", admin, map[string]any{
		"target_id":    tid,
		"zone_id":      "z1",
		"zone_name":    "example.com",
		"cf_record_id": "live-adopt",
		"name":         "legacy.example.com",
		"type":         "TXT",
		"content":      "v=spf1 ~all",
		"ttl":          300,
		"proxied":      false,
		"comment":      "imported",
	})
	want(t, adoptPrev, http.StatusOK)
	var adResp struct {
		Ready  bool   `json:"ready"`
		PlanID string `json:"plan_id"`
	}
	_ = json.Unmarshal(adoptPrev.Body.Bytes(), &adResp)
	if !adResp.Ready || adResp.PlanID == "" {
		t.Fatalf("expected adopt preview ready, got: %s", adoptPrev.Body.String())
	}
	want(t, a.do("POST", "/api/dns/apply", admin, map[string]any{"target_id": tid, "plan_id": adResp.PlanID}), http.StatusOK)
	if _, err := os.Stat(filepath.Join(dnsDir, "imports.tf")); !os.IsNotExist(err) {
		t.Fatal("expected imports.tf to be removed after adopt apply")
	}

	// 9. Apex (@) record destruction requires acknowledged guardrail warning.
	apexRec := a.do("POST", "/api/dns", admin, map[string]any{
		"target_id": tid, "zone_id": "z1", "name": "@", "type": "A", "content": "198.51.100.7", "ttl": 300, "proxied": false,
	})
	want(t, apexRec, http.StatusCreated)
	_ = json.Unmarshal(apexRec.Body.Bytes(), &createdWrap)
	apexID := createdWrap.Record.ID
	pApexCreate := a.do("POST", "/api/dns/plan", admin, map[string]any{"target_id": tid})
	_ = json.Unmarshal(pApexCreate.Body.Bytes(), &pWrap)
	want(t, a.do("POST", "/api/dns/apply", admin, map[string]any{"target_id": tid, "plan_id": pWrap.Plan.ID}), http.StatusOK)

	remRec := a.do("POST", "/api/dns/"+jsonInt(apexID)+"/remove", admin, map[string]any{})
	want(t, remRec, http.StatusOK)
	if !strings.Contains(remRec.Body.String(), `"deleted":false`) {
		t.Fatalf("expected pending delete response, got: %s", remRec.Body.String())
	}
	pApexDel := a.do("POST", "/api/dns/plan", admin, map[string]any{"target_id": tid})
	want(t, pApexDel, http.StatusOK)
	var pDelWrap struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
	}
	_ = json.Unmarshal(pApexDel.Body.Bytes(), &pDelWrap)
	if pDelWrap.Guardrails.Status != guardrailStatusWarning {
		t.Fatalf("expected apex delete guardrail warning, got: %+v", pDelWrap.Guardrails)
	}
	want(t, a.do("POST", "/api/dns/apply", admin, map[string]any{"target_id": tid, "plan_id": pDelWrap.Plan.ID}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/dns/apply", admin, map[string]any{
		"target_id":             tid,
		"plan_id":               pDelWrap.Plan.ID,
		"acknowledged_warnings": pDelWrap.Guardrails.Items,
		"confirm_target":        "cf-prod",
	}), http.StatusOK)

	// 10. Export DNS bundle (.zip) never leaks tokens.
	expRec := a.do("GET", "/api/dns/export?target_id="+jsonInt(tid), admin, nil)
	want(t, expRec, http.StatusOK)
	zr, err := zip.NewReader(bytes.NewReader(expRec.Body.Bytes()), int64(expRec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), cfToken) {
			t.Fatalf("DNS export leaked Cloudflare token in %s", f.Name)
		}
	}

	// 11. Cloudflare Custom Stack Plan -> Apply -> Destroy isolated from Guided DNS state.
	stCreate := a.do("POST", "/api/stacks", admin, map[string]any{
		"provider_kind": "cloudflare",
		"target_id":     tid,
		"name":          "cf-custom-dns",
		"title":         "Cloudflare Custom Stack",
		"hcl_content": `resource "cloudflare_dns_record" "custom" {
  zone_id = "z1"
  name    = "custom.example.com"
  type    = "A"
  content = "203.0.113.77"
  ttl     = 1
}`,
	})
	want(t, stCreate, http.StatusCreated)
	var stResp struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(stCreate.Body.Bytes(), &stResp)
	sid := stResp.Stack.ID
	if tf.StackWorkspaceDir(a.s.remote.DataDir(), sid) == dnsDir {
		t.Fatal("Cloudflare Custom Stack must use a separate workspace from Guided DNS")
	}

	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	if !strings.Contains(codeRec.Body.String(), `"terraform_dns"`) ||
		!strings.Contains(codeRec.Body.String(), `"terraform_stacks"`) ||
		strings.Contains(codeRec.Body.String(), cfToken) {
		t.Fatalf("unexpected /api/code output: %s", codeRec.Body.String())
	}

	stPlan := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "plan"})
	want(t, stPlan, http.StatusOK)
	var spWrap struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
	}
	_ = json.Unmarshal(stPlan.Body.Bytes(), &spWrap)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{
		"plan_id":        spWrap.Plan.ID,
		"confirm_target": "cf-custom-dns",
	}), http.StatusOK)

	// Deleting target while Guided DNS records or Stack exist returns 409 Conflict.
	want(t, a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/delete", admin, map[string]any{}), http.StatusConflict)

	stDestroyPlan := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "destroy"})
	want(t, stDestroyPlan, http.StatusOK)
	var sdWrap struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
	}
	_ = json.Unmarshal(stDestroyPlan.Body.Bytes(), &sdWrap)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{
		"plan_id":               sdWrap.Plan.ID,
		"acknowledged_warnings": sdWrap.Guardrails.Items,
		"confirm_target":        "cf-custom-dns",
	}), http.StatusOK)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/delete", admin, map[string]any{}), http.StatusNoContent)

	// Audit log never contains the raw token secret.
	auditRec := a.do("GET", "/api/audit", admin, nil)
	want(t, auditRec, http.StatusOK)
	if strings.Contains(auditRec.Body.String(), cfToken) {
		t.Fatal("audit log leaked Cloudflare API token")
	}

	// Terraform init/plan failures return 422 JSON (not 502, which reverse proxies/Cloudflare may replace with HTML).
	_ = os.RemoveAll(filepath.Join(dnsDir, ".terraform"))
	if err := os.WriteFile(filepath.Join(dnsDir, "FAIL_INIT.flag"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	failPlan := a.do("POST", "/api/dns/plan", admin, map[string]any{"target_id": tid})
	want(t, failPlan, http.StatusUnprocessableEntity)
	if !strings.Contains(failPlan.Body.String(), "Simulated terraform init failure") {
		t.Fatalf("expected JSON error detail on 422, got: %s", failPlan.Body.String())
	}
	_ = os.Remove(filepath.Join(dnsDir, "FAIL_INIT.flag"))
}
