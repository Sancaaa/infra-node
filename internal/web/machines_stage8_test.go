package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"infra-node/internal/store"
)

func TestStage8BlueprintsGuardrailRulesRequestsAndCampaigns(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	const tokenID = "terraform@pve!infra"
	const secret = "stage8-secret-4321"
	fp := startFakeProxmox(t, tokenID, secret)

	tRec := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name": "lab", "endpoint": fp.srv.URL, "token_id": tokenID, "token_secret": secret, "insecure": true, "is_default": true,
	})
	want(t, tRec, http.StatusCreated)
	var tResp struct {
		Target store.ProxmoxTarget `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tResp)
	tid := tResp.Target.ID

	// 1. Custom Blueprints (Mini Foundry): admin creates, operator cannot write (403) but can read (200).
	bpPayload := map[string]any{
		"name": "student-lxc", "title": "Student LXC", "description": "Locked pool & storage",
		"kind": "lxc", "target_id": tid,
		"schema": map[string]any{
			"defaults": map[string]any{
				"cores": 1, "memory_mb": 512, "disk_gb": 8,
				"pool_id": "students", "storage": "local-lvm", "bridge": "vmbr0",
				"template": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
				"ip_mode":  "dhcp", "tags": []string{"student"},
			},
			"locked_fields": []string{"pool_id", "storage", "template"},
			"max_cores":     2,
		},
	}
	want(t, a.do("POST", "/api/blueprints", operator, bpPayload), http.StatusForbidden)
	bpRec := a.do("POST", "/api/blueprints", admin, bpPayload)
	want(t, bpRec, http.StatusCreated)
	var bpResp struct {
		Blueprint store.CustomBlueprint `json:"blueprint"`
	}
	_ = json.Unmarshal(bpRec.Body.Bytes(), &bpResp)
	bpID := bpResp.Blueprint.ID
	want(t, a.do("GET", "/api/blueprints", operator, nil), http.StatusOK)

	// Attempting to bypass locked pool_id or exceed blueprint max_cores fails 400.
	want(t, a.do("POST", "/api/machines", admin, map[string]any{
		"custom_blueprint_id": bpID,
		"name":                "bad-lock",
		"node":                "pve",
		"pool_id":             "wrong-pool",
	}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/machines", admin, map[string]any{
		"custom_blueprint_id": bpID,
		"name":                "too-big",
		"node":                "pve",
		"cores":               4,
	}), http.StatusBadRequest)

	// 2. Structured Guardrail Rules: block rule + warn rule enforced live and on server.
	want(t, a.do("POST", "/api/settings/guardrail-rules", operator, map[string]any{"name": "r1"}), http.StatusForbidden)
	ruleBlock := a.do("POST", "/api/settings/guardrail-rules", admin, map[string]any{
		"name": "cap-cpu", "kind": "lxc", "field": "cores", "op": "lte", "value": "2", "action": "block", "enabled": true,
	})
	want(t, ruleBlock, http.StatusCreated)
	ruleWarn := a.do("POST", "/api/settings/guardrail-rules", admin, map[string]any{
		"name": "require-prod-tag", "kind": "all", "field": "tags", "op": "in", "value": "prod,student", "action": "warn", "enabled": true,
	})
	want(t, ruleWarn, http.StatusCreated)

	// Preview checks rules live (viewer gets 403, operator gets 200).
	want(t, a.do("POST", "/api/machines/preview", viewer, map[string]any{"name": "x"}), http.StatusForbidden)
	prevRec := a.do("POST", "/api/machines/preview", operator, map[string]any{
		"target_id": tid, "kind": "lxc", "name": "demo-ct", "node": "pve", "cores": 4, "memory_mb": 512, "disk_gb": 8,
		"storage": "local-lvm", "bridge": "vmbr0", "template": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", "ip_mode": "dhcp",
	})
	want(t, prevRec, http.StatusOK)
	if !strings.Contains(prevRec.Body.String(), `"status":"blocked"`) || !strings.Contains(prevRec.Body.String(), `cap-cpu`) {
		t.Fatalf("expected live preview blocked by cap-cpu rule: %s", prevRec.Body.String())
	}

	// 3. Operator Draft Machine Requests -> Admin Approve & Reject.
	// Blocking rule also stops invalid operator request.
	want(t, a.do("POST", "/api/machine-requests", operator, map[string]any{
		"target_id": tid, "kind": "lxc", "name": "blocked-req", "node": "pve", "cores": 4, "memory_mb": 512, "disk_gb": 8,
		"storage": "local-lvm", "bridge": "vmbr0", "template": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", "ip_mode": "dhcp",
	}), http.StatusBadRequest)

	reqRec := a.do("POST", "/api/machine-requests", operator, map[string]any{
		"custom_blueprint_id": bpID,
		"name":                "stud-01",
		"node":                "pve",
		"initial_password":    "should-be-stripped-999",
		"note":                "Need sandbox container",
	})
	want(t, reqRec, http.StatusCreated)
	if strings.Contains(reqRec.Body.String(), "should-be-stripped-999") {
		t.Fatalf("machine request leaked initial_password")
	}
	var mrResp struct {
		Request store.MachineRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &mrResp)

	// Operator cannot approve requests; admin approves and creates machine inheriting blueprint pool_id="students".
	want(t, a.do("POST", "/api/machine-requests/"+jsonInt(mrResp.Request.ID)+"/approve", operator, nil), http.StatusForbidden)
	appRec := a.do("POST", "/api/machine-requests/"+jsonInt(mrResp.Request.ID)+"/approve", admin, map[string]any{"decision_note": "Approved"})
	want(t, appRec, http.StatusOK)
	var appResp struct {
		Machine store.Machine `json:"machine"`
	}
	_ = json.Unmarshal(appRec.Body.Bytes(), &appResp)
	if appResp.Machine.Name != "stud-01" || appResp.Machine.Extra.PoolID != "students" {
		t.Fatalf("unexpected approved machine: %+v", appResp.Machine)
	}

	// Second request rejected cleanly.
	req2Rec := a.do("POST", "/api/machine-requests", operator, map[string]any{
		"custom_blueprint_id": bpID, "name": "stud-02", "node": "pve",
	})
	want(t, req2Rec, http.StatusCreated)
	var mr2Resp struct {
		Request store.MachineRequest `json:"request"`
	}
	_ = json.Unmarshal(req2Rec.Body.Bytes(), &mr2Resp)
	want(t, a.do("POST", "/api/machine-requests/"+jsonInt(mr2Resp.Request.ID)+"/reject", admin, map[string]any{"decision_note": "Duplicate"}), http.StatusOK)

	// 4. Policy Campaigns: update target defaults -> scan flags legacy machine -> remediate sets ConfigPending & becomes compliant.
	legacy, err := store.CreateMachine(a.s.db, store.Machine{
		TargetID: tid, Name: "legacy-ct", Kind: store.MachineKindLXC, Node: "pve",
		Cores: 1, MemoryMB: 512, DiskGB: 8, Storage: "local-lvm", Bridge: "vmbr0",
		Template: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", IPMode: "dhcp", GroupIDs: []int64{},
		Extra: store.MachineExtra{Tags: []string{"student"}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMachineApplied(a.s.db, legacy.ID, 120, "10.0.0.120", legacy.SizeSpec(), time.Now()); err != nil {
		t.Fatal(err)
	}
	want(t, a.do("POST", "/api/proxmox/targets/"+jsonInt(tid)+"/defaults", admin, map[string]any{
		"default_pool_id": "prod-pool",
		"default_tags":    "managed",
	}), http.StatusOK)

	scanRec := a.do("GET", "/api/machines/policy-scan", admin, nil)
	want(t, scanRec, http.StatusOK)
	if !strings.Contains(scanRec.Body.String(), `"non_compliant":2`) || !strings.Contains(scanRec.Body.String(), `"can_remediate":true`) {
		t.Fatalf("expected both machines flagged remediable in policy scan: %s", scanRec.Body.String())
	}

	remRec := a.do("POST", "/api/machines/policy-remediate", admin, map[string]any{"machine_ids": []int64{legacy.ID}})
	want(t, remRec, http.StatusOK)
	afterLegacy, _ := store.GetMachine(a.s.db, legacy.ID)
	if afterLegacy.Extra.PoolID != "prod-pool" || !afterLegacy.Extra.ConfigPending || len(afterLegacy.Extra.Tags) < 2 {
		t.Fatalf("expected legacy-ct remediated with pool, tag, and ConfigPending=true, got %+v", afterLegacy.Extra)
	}

	// Policy scan now shows legacy-ct compliant (non_compliant reduced to 1: stud-01).
	scan2Rec := a.do("GET", "/api/machines/policy-scan", admin, nil)
	want(t, scan2Rec, http.StatusOK)
	if !strings.Contains(scan2Rec.Body.String(), `"non_compliant":1`) || !strings.Contains(scan2Rec.Body.String(), `"compliant":1`) {
		t.Fatalf("expected 1 compliant and 1 non_compliant after selective remediation: %s", scan2Rec.Body.String())
	}
}
