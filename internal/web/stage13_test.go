package web

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"infra-node/internal/store"
)

func installStage13AnsibleStubs(t *testing.T, a *testApp) {
	t.Helper()
	binDir := t.TempDir()

	buildBin := func(name, src string) string {
		srcPath := filepath.Join(binDir, name+".go")
		if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		outPath := filepath.Join(binDir, name)
		if runtime.GOOS == "windows" {
			outPath += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", outPath, srcPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build stub %s: %v\n%s", name, err, out)
		}
		return outPath
	}

	ansibleBin := buildBin("ansible", `package main
import (
	"fmt"
	"os"
)
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("ansible [core 2.16.0]")
		return
	}
	target := "host"
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	fmt.Printf("%s | SUCCESS => {\"changed\": false, \"ping\": \"pong\"}\n", target)
}
`)

	playbookBin := buildBin("ansible-playbook", `package main
import (
	"fmt"
	"os"
	"strings"
)
func main() {
	for _, a := range os.Args[1:] {
		if a == "--version" {
			fmt.Println("ansible-playbook [core 2.16.0]")
			return
		}
	}
	limit := ""
	for i := 1; i+1 < len(os.Args); i++ {
		if os.Args[i] == "--limit" {
			limit = os.Args[i+1]
		}
	}
	fmt.Println("PLAY RECAP *********************************************************************")
	for _, h := range strings.Split(limit, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			fmt.Printf("%s : ok=1 changed=0 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0\n", h)
		}
	}
}
`)

	a.s.ansible.Bin = ansibleBin
	a.s.ansible.PlaybookBin = playbookBin
}

func addTestHostDB(t *testing.T, a *testApp, name string, port int, env, notes, jumpHost, jumpUser string, jumpPort int) store.Host {
	t.Helper()
	h, err := store.CreateHost(a.db, store.Host{
		Name:        name,
		Address:     "127.0.0.1",
		Port:        port,
		User:        "root",
		Environment: env,
		Notes:       notes,
		JumpHost:    jumpHost,
		JumpUser:    jumpUser,
		JumpPort:    jumpPort,
	}, time.Now())
	if err != nil {
		t.Fatalf("CreateHost %s: %v", name, err)
	}
	return h
}

func TestStage13TargetLockManagerConcurrencyAndSemaphore(t *testing.T) {
	t.Parallel()
	// 1. Disjoint host sets acquire concurrently and run in parallel.
	mgr := NewTargetLockManager(3)

	unA, ok := mgr.TryAcquire("config.apply", "host a", "alice", []int64{10, 2})
	if !ok {
		t.Fatal("expected initial acquire for [10, 2] to succeed")
	}
	unB, ok := mgr.TryAcquire("config.apply", "host b", "bob", []int64{3, 4})
	if !ok {
		unA()
		t.Fatal("expected disjoint acquire for [3, 4] to succeed concurrently")
	}
	maxConc, runs := mgr.Snapshot()
	if maxConc != 3 || len(runs) != 2 {
		t.Fatalf("expected max=3 and 2 active runs, got max=%d runs=%d", maxConc, len(runs))
	}
	unA()
	unB()

	// 2. Overlapping host sets wait cleanly until released and respect ctx.Done().
	lock1, err := mgr.Acquire(context.Background(), "config.apply", "host 1", "alice", []int64{5, 1})
	if err != nil {
		t.Fatalf("acquire host 1: %v", err)
	}

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer waitCancel()
	if _, err := mgr.Acquire(waitCtx, "patch.apply", "host 1", "bob", []int64{1}); err == nil {
		t.Fatal("expected overlapping acquire to time out while lock held")
	}

	var acquiredAfter atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		u, err := mgr.Acquire(context.Background(), "patch.apply", "group web", "bob", []int64{7, 5})
		if err != nil {
			t.Errorf("waiting acquire failed: %v", err)
			return
		}
		acquiredAfter.Store(true)
		u()
	}()

	time.Sleep(30 * time.Millisecond)
	if acquiredAfter.Load() {
		t.Fatal("overlapping run entered before lock1 was released")
	}
	lock1()
	wg.Wait()
	if !acquiredAfter.Load() {
		t.Fatal("waiting overlapping run did not proceed after lock1 released")
	}

	// 3. Global worker semaphore caps concurrent runs even across disjoint hosts.
	capped := NewTargetLockManager(2)
	s1, err := capped.Acquire(context.Background(), "config.apply", "h1", "alice", []int64{1})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := capped.Acquire(context.Background(), "config.apply", "h2", "bob", []int64{2})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := capped.TryAcquire("config.apply", "h3", "carol", []int64{3}); ok {
		t.Fatal("expected TryAcquire for 3rd disjoint host to fail at semaphore cap=2")
	}

	capCtx, capCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer capCancel()
	if _, err := capped.Acquire(capCtx, "config.apply", "h3", "carol", []int64{3}); err == nil {
		t.Fatal("expected 3rd Acquire to wait and expire at semaphore cap=2")
	}
	s1()
	s3, err := capped.Acquire(context.Background(), "config.apply", "h3", "carol", []int64{3})
	if err != nil {
		t.Fatalf("expected 3rd Acquire to succeed once slot freed: %v", err)
	}
	s2()
	s3()
}

func TestStage13ActiveRunsEndpoint(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	h1 := addTestHostDB(t, a, "alpha", 2201, "staging", "", "", "", 22)
	h2 := addTestHostDB(t, a, "beta", 2202, "prod", "", "", "", 22)

	recG1 := a.do("POST", "/api/groups", admin, map[string]any{"name": "g1", "environment": "staging"})
	want(t, recG1, http.StatusCreated)
	g1 := mustID(t, a.idOf(recG1.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(g1)+"/hosts", admin, map[string]any{"add": []int64{h1.ID}}), http.StatusNoContent)

	scopedOp, opCookie := a.user("op-g1", store.RoleViewer)
	want(t, a.do("POST", "/api/users/"+itoa(scopedOp.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": g1, "role": store.RoleOperator}},
	}), http.StatusOK)

	un1, ok := a.s.lockMgr.TryAcquire("config.apply", "host alpha", "ada", []int64{h1.ID})
	if !ok {
		t.Fatal("lock alpha failed")
	}
	defer un1()
	un2, ok := a.s.lockMgr.TryAcquire("config.apply", "host beta", "ada", []int64{h2.ID})
	if !ok {
		t.Fatal("lock beta failed")
	}
	defer un2()

	admRec := a.do("GET", "/api/runs/active", admin, nil)
	want(t, admRec, http.StatusOK)
	if !strings.Contains(admRec.Body.String(), `"running":2`) || !strings.Contains(admRec.Body.String(), `"host beta"`) {
		t.Fatalf("unexpected admin /api/runs/active: %s", admRec.Body.String())
	}

	opRec := a.do("GET", "/api/runs/active", opCookie, nil)
	want(t, opRec, http.StatusOK)
	if !strings.Contains(opRec.Body.String(), `"running":1`) || !strings.Contains(opRec.Body.String(), `"host alpha"`) || strings.Contains(opRec.Body.String(), `"host beta"`) {
		t.Fatalf("unexpected scoped /api/runs/active: %s", opRec.Body.String())
	}
}

func TestStage13ConcurrencyHTTPDisjointRuns(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	installStage13AnsibleStubs(t, a)
	_, admin := a.user("ada", store.RoleAdmin)
	hA := addTestHostDB(t, a, "disjoint-a", 2203, "staging", "", "", "", 22)
	hB := addTestHostDB(t, a, "disjoint-b", 2204, "staging", "", "", "", 22)

	unlockA, ok := a.s.lockMgr.TryAcquire("config.apply", "host disjoint-a", "ada", []int64{hA.ID})
	if !ok {
		t.Fatal("failed to lock host A")
	}
	defer unlockA()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	recB := a.doCtx(ctx, "POST", "/api/ansible/ping", admin, map[string]any{"host_id": hB.ID})
	want(t, recB, http.StatusOK)

	// Overlapping host A must wait cleanly and time out on deadline if still held.
	ovCtx, ovCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer ovCancel()
	recA := a.doCtx(ovCtx, "POST", "/api/ansible/ping", admin, map[string]any{"host_id": hA.ID})
	want(t, recA, http.StatusRequestTimeout)
}

func TestStage13GroupScopedRBAC(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	installStage13AnsibleStubs(t, a)
	_, admin := a.user("ada", store.RoleAdmin)

	stgHost := addTestHostDB(t, a, "stg-web", 2205, "staging", "staging tier", "bastion.internal", "jump", 2222)
	prdHost := addTestHostDB(t, a, "prd-db", 2206, "prod", "production tier", "", "", 22)

	rGS := a.do("POST", "/api/groups", admin, map[string]any{"name": "web_staging", "environment": "staging", "notes": "safe tier"})
	want(t, rGS, http.StatusCreated)
	stgGroupID := mustID(t, a.idOf(rGS.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(stgGroupID)+"/hosts", admin, map[string]any{"add": []int64{stgHost.ID}}), http.StatusNoContent)

	rGP := a.do("POST", "/api/groups", admin, map[string]any{"name": "db_prod", "environment": "prod"})
	want(t, rGP, http.StatusCreated)
	prdGroupID := mustID(t, a.idOf(rGP.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(prdGroupID)+"/hosts", admin, map[string]any{"add": []int64{prdHost.ID}}), http.StatusNoContent)

	want(t, a.setGroupProfile(admin, itoa(stgGroupID), role("base", nil)), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, itoa(prdGroupID), role("base", nil)), http.StatusNoContent)

	opUser, scopedOp := a.user("scoped-op", store.RoleViewer)
	want(t, a.do("POST", "/api/users/"+itoa(opUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": stgGroupID, "role": store.RoleOperator}},
	}), http.StatusOK)

	// /api/me exposes group_roles.
	meRec := a.do("GET", "/api/me", scopedOp, nil)
	want(t, meRec, http.StatusOK)
	if !strings.Contains(meRec.Body.String(), `"group_roles"`) || !strings.Contains(meRec.Body.String(), `"web_staging"`) {
		t.Fatalf("/api/me missing group_roles: %s", meRec.Body.String())
	}

	// Host & group listing filters strictly to web_staging.
	hList := a.do("GET", "/api/hosts", scopedOp, nil)
	want(t, hList, http.StatusOK)
	if !strings.Contains(hList.Body.String(), `"stg-web"`) || strings.Contains(hList.Body.String(), `"prd-db"`) {
		t.Fatalf("scoped host list leaked out-of-scope host: %s", hList.Body.String())
	}
	if !strings.Contains(hList.Body.String(), `"jump_host":"bastion.internal"`) {
		t.Fatalf("expected host jump_host metadata in listing: %s", hList.Body.String())
	}
	// Group listing remains admin-only (ActionManageGroups) and returns environment/notes metadata.
	gListAdm := a.do("GET", "/api/groups", admin, nil)
	want(t, gListAdm, http.StatusOK)
	if !strings.Contains(gListAdm.Body.String(), `"environment":"staging"`) || !strings.Contains(gListAdm.Body.String(), `"notes":"safe tier"`) {
		t.Fatalf("admin group list missing environment/notes metadata: %s", gListAdm.Body.String())
	}
	want(t, a.do("GET", "/api/groups", scopedOp, nil), http.StatusForbidden)

	// Assigned staging host/group operations succeed.
	want(t, a.do("GET", "/api/hosts/"+itoa(stgHost.ID)+"/profile", scopedOp, nil), http.StatusOK)
	want(t, a.do("GET", "/api/groups/"+itoa(stgGroupID)+"/profile", scopedOp, nil), http.StatusOK)
	want(t, a.do("GET", "/api/groups/"+itoa(stgGroupID)+"/vars", scopedOp, nil), http.StatusOK)
	want(t, a.do("POST", "/api/ansible/ping", scopedOp, map[string]any{"host_id": stgHost.ID}), http.StatusOK)
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{"mode": "apply", "host_id": stgHost.ID}), http.StatusOK)
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{"mode": "apply", "group_id": stgGroupID}), http.StatusOK)

	// Out-of-scope prod host/group returns 403 Forbidden.
	want(t, a.do("GET", "/api/hosts/"+itoa(prdHost.ID)+"/details", scopedOp, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/hosts/"+itoa(prdHost.ID)+"/services", scopedOp, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/hosts/"+itoa(prdHost.ID)+"/profile", scopedOp, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/groups/"+itoa(prdGroupID)+"/profile", scopedOp, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/groups/"+itoa(prdGroupID)+"/vars", scopedOp, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/ansible/ping", scopedOp, map[string]any{"host_id": prdHost.ID}), http.StatusForbidden)
	want(t, a.do("POST", "/api/hosts/"+itoa(prdHost.ID)+"/restart", scopedOp, map[string]any{"unit": "postgres.service", "confirm_target": "prd-db"}), http.StatusForbidden)
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{"mode": "apply", "host_id": prdHost.ID, "confirm_target": "prd-db"}), http.StatusForbidden)
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{"mode": "plan", "group_id": prdGroupID}), http.StatusForbidden)
	want(t, a.do("POST", "/api/patch", scopedOp, map[string]any{"mode": "plan", "group_id": prdGroupID}), http.StatusForbidden)

	// Scoped viewer on web_staging sees only stg-web in /api/hosts, gets 403 on out-of-scope details, and 403 on operator/mutating actions.
	vUser, scopedViewer := a.user("scoped-viewer", store.RoleOperator)
	want(t, a.do("POST", "/api/users/"+itoa(vUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": stgGroupID, "role": store.RoleViewer}},
	}), http.StatusOK)
	vHosts := a.do("GET", "/api/hosts", scopedViewer, nil)
	want(t, vHosts, http.StatusOK)
	if !strings.Contains(vHosts.Body.String(), `"stg-web"`) || strings.Contains(vHosts.Body.String(), `"prd-db"`) {
		t.Fatalf("scoped viewer host list unexpected: %s", vHosts.Body.String())
	}
	want(t, a.do("GET", "/api/hosts/"+itoa(prdHost.ID)+"/details", scopedViewer, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/hosts/"+itoa(stgHost.ID)+"/profile", scopedViewer, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/hosts/"+itoa(stgHost.ID)+"/restart", scopedViewer, map[string]any{"unit": "nginx.service"}), http.StatusForbidden)
	want(t, a.do("POST", "/api/configure", scopedViewer, map[string]any{"mode": "apply", "host_id": stgHost.ID}), http.StatusForbidden)

	// Backward compatibility: non-admin operator with zero rows in user_group_roles keeps global role behavior.
	_, globalOp := a.user("global-op", store.RoleOperator)
	want(t, a.do("GET", "/api/hosts/"+itoa(prdHost.ID)+"/profile", globalOp, nil), http.StatusOK)
	want(t, a.do("POST", "/api/configure", globalOp, map[string]any{"mode": "plan", "group_id": prdGroupID}), http.StatusOK)
}

func TestStage13TypedConfirmationGuardrails(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	installStage13AnsibleStubs(t, a)
	_, admin := a.user("ada", store.RoleAdmin)

	prdHost := addTestHostDB(t, a, "prd-web-1", 2207, "prod", "", "", "", 22)
	stgHost := addTestHostDB(t, a, "stg-web-1", 2208, "staging", "", "", "", 22)

	rGP := a.do("POST", "/api/groups", admin, map[string]any{"name": "prod_web", "environment": "prod"})
	want(t, rGP, http.StatusCreated)
	prdGroupID := mustID(t, a.idOf(rGP.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(prdGroupID)+"/hosts", admin, map[string]any{"add": []int64{prdHost.ID}}), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, itoa(prdGroupID), role("base", nil)), http.StatusNoContent)
	want(t, a.setHostProfileRole(admin, itoa(stgHost.ID), role("base", nil)), http.StatusNoContent)

	// 1. Prod configure/patch/ops reject missing or wrong confirm_target (400) and accept exact match (200).
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": prdHost.ID}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": prdHost.ID, "confirm_target": "wrong"}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": prdHost.ID, "confirm_target": "prd-web-1"}), http.StatusOK)

	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "group_id": prdGroupID}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "group_id": prdGroupID, "confirm_target": "prod_web"}), http.StatusOK)

	want(t, a.do("POST", "/api/patch", admin, map[string]any{"mode": "apply", "host_id": prdHost.ID}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/patch", admin, map[string]any{"mode": "apply", "host_id": prdHost.ID, "confirm_target": "prd-web-1"}), http.StatusOK)

	want(t, a.do("POST", "/api/hosts/"+itoa(prdHost.ID)+"/restart", admin, map[string]any{"unit": "nginx.service"}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/hosts/"+itoa(prdHost.ID)+"/run", admin, map[string]any{"command": "uptime"}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/hosts/"+itoa(prdHost.ID)+"/reboot", admin, nil), http.StatusBadRequest)
	want(t, a.do("POST", "/api/patch/reboot", admin, map[string]any{"host_ids": []int64{prdHost.ID}}), http.StatusBadRequest)

	// Read-only / dry-run operations do NOT require confirm_target even in prod.
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "plan", "host_id": prdHost.ID}), http.StatusOK)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "preview", "host_id": prdHost.ID}), http.StatusOK)

	// Staging configure apply succeeds without confirm_target.
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": stgHost.ID}), http.StatusOK)

	// 2. Terraform stack guardrails: prod stack always requires confirm_target; staging stack requires it when destroy/replace > 0.
	installStackTerraformStub(t, a)
	fp := startFakeProxmox(t, "terraform@pve!infra", "stack-secret")
	want(t, a.do("POST", "/api/proxmox", admin, map[string]any{
		"endpoint": fp.srv.URL, "token_id": "terraform@pve!infra", "token_secret": "stack-secret", "insecure": true,
	}), http.StatusOK)

	hcl := "resource \"proxmox_virtual_environment_pool\" \"lab\" {\n  pool_id = \"lab\"\n}\n"

	// Prod stack: create apply blocked without confirm_target.
	pCreate := a.do("POST", "/api/stacks", admin, map[string]any{
		"name": "prd-stack", "environment": "prod", "provider_kind": "proxmox", "hcl_content": hcl,
	})
	want(t, pCreate, http.StatusCreated)
	var pCreated struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(pCreate.Body.Bytes(), &pCreated)
	pPlan := a.do("POST", "/api/stacks/"+itoa(pCreated.Stack.ID)+"/plan", admin, map[string]any{"mode": "plan"})
	want(t, pPlan, http.StatusOK)
	var planOut struct {
		RequiresConfirm bool `json:"requires_confirm"`
		Plan            struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
	}
	_ = json.Unmarshal(pPlan.Body.Bytes(), &planOut)
	if !planOut.RequiresConfirm {
		t.Fatalf("expected requires_confirm=true for prod stack: %s", pPlan.Body.String())
	}
	want(t, a.do("POST", "/api/stacks/"+itoa(pCreated.Stack.ID)+"/apply", admin, map[string]any{
		"plan_id": planOut.Plan.ID, "confirm_target": "wrong-stack",
	}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/stacks/"+itoa(pCreated.Stack.ID)+"/apply", admin, map[string]any{
		"plan_id": planOut.Plan.ID, "confirm_target": "prd-stack",
	}), http.StatusOK)

	// Non-prod (staging) stack: create apply succeeds WITHOUT confirm_target, while destroy (> 0) REQUIRES confirm_target.
	sCreate := a.do("POST", "/api/stacks", admin, map[string]any{
		"name": "stg-stack", "environment": "staging", "provider_kind": "proxmox", "hcl_content": hcl,
	})
	want(t, sCreate, http.StatusCreated)
	var sCreated struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(sCreate.Body.Bytes(), &sCreated)

	sPlan := a.do("POST", "/api/stacks/"+itoa(sCreated.Stack.ID)+"/plan", admin, map[string]any{"mode": "plan"})
	want(t, sPlan, http.StatusOK)
	_ = json.Unmarshal(sPlan.Body.Bytes(), &planOut)
	if planOut.RequiresConfirm {
		t.Fatalf("expected requires_confirm=false for non-destructive staging stack create: %s", sPlan.Body.String())
	}
	want(t, a.do("POST", "/api/stacks/"+itoa(sCreated.Stack.ID)+"/apply", admin, map[string]any{
		"plan_id": planOut.Plan.ID,
	}), http.StatusOK)

	sDestroyPlan := a.do("POST", "/api/stacks/"+itoa(sCreated.Stack.ID)+"/plan", admin, map[string]any{"mode": "destroy"})
	want(t, sDestroyPlan, http.StatusOK)
	_ = json.Unmarshal(sDestroyPlan.Body.Bytes(), &planOut)
	if !planOut.RequiresConfirm {
		t.Fatalf("expected requires_confirm=true for staging stack destroy plan: %s", sDestroyPlan.Body.String())
	}
	want(t, a.do("POST", "/api/stacks/"+itoa(sCreated.Stack.ID)+"/apply", admin, map[string]any{
		"plan_id": planOut.Plan.ID, "acknowledged_warnings": planOut.Guardrails.Items,
	}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/stacks/"+itoa(sCreated.Stack.ID)+"/apply", admin, map[string]any{
		"plan_id": planOut.Plan.ID, "acknowledged_warnings": planOut.Guardrails.Items, "confirm_target": "stg-stack",
	}), http.StatusOK)
}
