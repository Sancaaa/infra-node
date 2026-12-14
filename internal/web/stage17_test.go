package web

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func installStage17PlaybookStub(t *testing.T, a *testApp) func() string {
	t.Helper()
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "stub-args.log")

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
	fmt.Println("host | SUCCESS => {\"changed\": false, \"ping\": \"pong\"}")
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
	logFile := os.Getenv("STAGE17_STUB_LOG")
	if logFile != "" {
		f, _ := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if f != nil {
			_, _ = f.WriteString("args: " + strings.Join(os.Args[1:], " ") + "\n")
			_ = f.Close()
		}
	}
	limit := ""
	tags := ""
	check := false
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--limit":
			if i+1 < len(os.Args) {
				limit = os.Args[i+1]
				i++
			}
		case "--tags":
			if i+1 < len(os.Args) {
				tags = os.Args[i+1]
				i++
			}
		case "--check":
			check = true
		}
	}
	hosts := []string{}
	for _, h := range strings.Split(limit, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	role := "nginx"
	if tags != "" {
		role = strings.Split(tags, ",")[0]
	}
	fmt.Printf("PLAY [Configure hosts] *********************************************************\n\n")
	fmt.Printf("TASK [%s : Apply the %s role] ******************************************\n", role, role)
	anyFailed := false
	for _, h := range hosts {
		if strings.HasPrefix(h, "bad") {
			anyFailed = true
			fmt.Printf("fatal: [%s]: FAILED! => {\"changed\": false, \"msg\": \"No package matching 'nginx' is available\"}\n", h)
			continue
		}
		if check {
			fmt.Printf("--- before: /etc/nginx/conf.d/%s.conf\n", h)
			fmt.Printf("+++ after: /etc/nginx/conf.d/%s.conf\n", h)
			fmt.Printf("@@ -1 +1 @@\n")
			fmt.Printf("-# old\n")
			fmt.Printf("+written by the stub for %s on %s\n", role, h)
		}
		fmt.Printf("changed: [%s]\n", h)
	}
	fmt.Println("\nPLAY RECAP *********************************************************************")
	for _, h := range hosts {
		if strings.HasPrefix(h, "bad") {
			fmt.Printf("%s : ok=0 changed=0 unreachable=0 failed=1 skipped=0 rescued=0 ignored=0\n", h)
		} else {
			fmt.Printf("%s : ok=1 changed=1 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0\n", h)
		}
	}
	if anyFailed {
		os.Exit(2)
	}
}
`)

	t.Setenv("STAGE17_STUB_LOG", logPath)
	a.s.ansible.Bin = ansibleBin
	a.s.ansible.PlaybookBin = playbookBin
	// Write stub site.yml so runner's stat check passes cleanly.
	if err := os.MkdirAll(filepath.Join(a.s.ansible.Dir, "group_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(a.s.ansible.Dir, "host_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.s.ansible.Dir, "site.yml"), []byte("- hosts: all\n  tasks: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return func() string {
		b, _ := os.ReadFile(logPath)
		return string(b)
	}
}

func jsonID(t *testing.T, body string) int64 {
	t.Helper()
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.ID == 0 {
		t.Fatalf("parse id from %s: err=%v", body, err)
	}
	return out.ID
}

func createGroupEnv(t *testing.T, a *testApp, admin *http.Cookie, name, env string) (string, int64) {
	t.Helper()
	rec := a.do("POST", "/api/groups", admin, map[string]any{
		"name":        name,
		"environment": env,
	})
	want(t, rec, http.StatusCreated)
	gid := jsonID(t, rec.Body.String())
	return itostr(gid), gid
}

func sseResultRunID(t *testing.T, body string) (runID, final string) {
	t.Helper()
	for _, ev := range events(body) {
		switch ev.name {
		case "result":
			var out struct {
				RunID string `json:"run_id"`
			}
			if err := json.Unmarshal([]byte(ev.data), &out); err != nil {
				t.Fatalf("parse SSE result %q: %v", ev.data, err)
			}
			runID = out.RunID
		case "done":
			final = "done: " + ev.data
		case "error":
			final = "error: " + ev.data
		}
	}
	return runID, final
}

func TestStage17TargetedExecutionRBACAndConfirm(t *testing.T) {
	a := newTestApp(t)
	stubLog := installStage17PlaybookStub(t, a)
	_, admin := a.user("ada", store.RoleAdmin)
	scopedUser, scopedOp := a.user("scoped", store.RoleOperator)

	devGroup, devGID := createGroupEnv(t, a, admin, "dev_web", "dev")
	prodGroup, prodGID := createGroupEnv(t, a, admin, "prod_web", "prod")

	portSeed := 2300
	addHostEnv := func(name, _ /* ip */, env string, gid int64) int64 {
		portSeed++
		h := addTestHostDB(t, a, name, portSeed, env, "", "", "", 22)
		want(t, a.do("POST", "/api/groups/"+itostr(gid)+"/hosts", admin, map[string]any{"add": []int64{h.ID}}), http.StatusNoContent)
		return h.ID
	}
	_ = addHostEnv("web-1", "10.17.1.1", "dev", devGID)
	_ = addHostEnv("web-2", "10.17.1.2", "dev", devGID)
	prodHID := addHostEnv("prod-1", "10.17.2.1", "prod", prodGID)

	want(t, a.setGroupProfile(admin, devGroup, role("base", nil), role("nginx", nil)), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, prodGroup, role("base", nil), role("nginx", nil)), http.StatusNoContent)

	// Assign scoped operator strictly to dev_web.
	want(t, a.do("POST", "/api/users/"+itostr(scopedUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": devGID, "role": store.RoleOperator}},
	}), http.StatusOK)

	// Invalid tag syntax rejected with 400.
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{
		"mode":        "preview",
		"environment": "dev",
		"tags_expr":   "--extra-vars=evil",
	}), http.StatusBadRequest)

	// Scoped operator targets dev environment with limit_hosts=["web-1"] & tags_expr="nginx".
	prevRec := a.do("POST", "/api/configure", scopedOp, map[string]any{
		"mode":        "preview",
		"environment": "dev",
		"limit_hosts": []string{"web-1"},
		"tags_expr":   "nginx",
	})
	want(t, prevRec, http.StatusOK)
	var prevOut struct {
		RunID    string              `json:"run_id"`
		Commands []map[string]string `json:"commands"`
		Hosts    []struct {
			Name    string `json:"name"`
			Changes []struct {
				Diff string `json:"diff"`
			} `json:"changes"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prevOut); err != nil {
		t.Fatal(err)
	}
	if prevOut.RunID == "" {
		t.Fatal("expected run_id returned from preview")
	}
	if len(prevOut.Hosts) != 1 || prevOut.Hosts[0].Name != "web-1" {
		t.Fatalf("expected limit_hosts to narrow preview to web-1, got %+v", prevOut.Hosts)
	}
	if len(prevOut.Hosts[0].Changes) == 0 || !strings.Contains(prevOut.Hosts[0].Changes[0].Diff, "+written by the stub for nginx on web-1") {
		t.Fatalf("expected unified diff in preview changes, got %+v", prevOut.Hosts[0].Changes)
	}
	if !strings.Contains(prevOut.Commands[0]["command"], "--limit web-1 --tags nginx --check --diff") {
		t.Fatalf("unexpected command: %+v", prevOut.Commands)
	}

	// Out-of-scope target returns 403 Forbidden for scoped operator.
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{
		"mode":        "preview",
		"host_id":     prodHID,
		"limit_hosts": []string{"prod-1"},
	}), http.StatusForbidden)
	want(t, a.do("POST", "/api/configure", scopedOp, map[string]any{
		"mode":        "preview",
		"environment": "prod",
	}), http.StatusForbidden)

	// Prod targeted apply still requires typed confirm_target, then succeeds with matching target name.
	want(t, a.do("POST", "/api/configure", admin, map[string]any{
		"mode":        "apply",
		"group_id":    prodGID,
		"limit_hosts": []string{"prod-1"},
		"tags_expr":   "nginx",
	}), http.StatusBadRequest)

	prodApply := a.do("POST", "/api/configure", admin, map[string]any{
		"mode":           "apply",
		"group_id":       prodGID,
		"limit_hosts":    []string{"prod-1"},
		"tags_expr":      "nginx",
		"confirm_target": "prod_web",
	})
	want(t, prodApply, http.StatusOK)
	_, final := sseResultRunID(t, prodApply.Body.String())
	if final != "done: ok" {
		t.Fatalf("prod targeted apply failed: %s\n%s", final, prodApply.Body.String())
	}
	if !strings.Contains(stubLog(), "args: site.yml --limit prod-1 --tags nginx\n") {
		t.Fatalf("expected stub args with --limit and --tags, log:\n%s", stubLog())
	}
}

func TestStage17PersistedRunsPermalinksAndRetry(t *testing.T) {
	a := newTestApp(t)
	_ = installStage17PlaybookStub(t, a)
	_, admin := a.user("ada", store.RoleAdmin)
	opDevUser, opDev := a.user("devop", store.RoleOperator)
	opOtherUser, opOther := a.user("otherop", store.RoleOperator)

	devGroup, devGID := createGroupEnv(t, a, admin, "fleet_dev", "dev")
	_, otherGID := createGroupEnv(t, a, admin, "fleet_other", "staging")
	prodGroup, prodGID := createGroupEnv(t, a, admin, "fleet_prod", "prod")

	portSeed := 2400
	addHost := func(name, _ /* ip */, env string, gid int64) {
		portSeed++
		h := addTestHostDB(t, a, name, portSeed, env, "", "", "", 22)
		want(t, a.do("POST", "/api/groups/"+itostr(gid)+"/hosts", admin, map[string]any{"add": []int64{h.ID}}), http.StatusNoContent)
	}
	addHost("web-1", "10.17.3.1", "dev", devGID)
	addHost("bad-1", "10.17.3.2", "dev", devGID)
	addHost("bad-prod", "10.17.3.3", "prod", prodGID)

	want(t, a.setGroupProfile(admin, devGroup, role("base", nil), role("nginx", nil)), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, prodGroup, role("base", nil), role("nginx", nil)), http.StatusNoContent)

	want(t, a.do("POST", "/api/users/"+itostr(opDevUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": devGID, "role": store.RoleOperator}},
	}), http.StatusOK)
	want(t, a.do("POST", "/api/users/"+itostr(opOtherUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": otherGID, "role": store.RoleOperator}},
	}), http.StatusOK)

	// Trigger partial failure apply on fleet-dev (web-1 ok, bad-1 fails on nginx).
	applyRec := a.do("POST", "/api/configure", opDev, map[string]any{
		"mode":     "apply",
		"group_id": devGID,
	})
	want(t, applyRec, http.StatusOK)
	runID, final := sseResultRunID(t, applyRec.Body.String())
	if final != "done: ok" || runID == "" {
		t.Fatalf("expected sse completion with run_id, got %q run_id=%q\n%s", final, runID, applyRec.Body.String())
	}

	// List runs respects RBAC: opDev sees it, opOther does not.
	listDev := a.do("GET", "/api/runs?status=failed", opDev, nil)
	want(t, listDev, http.StatusOK)
	if !strings.Contains(listDev.Body.String(), runID) {
		t.Fatalf("devop run list missing %s: %s", runID, listDev.Body.String())
	}
	listOther := a.do("GET", "/api/runs", opOther, nil)
	want(t, listOther, http.StatusOK)
	if strings.Contains(listOther.Body.String(), runID) {
		t.Fatalf("otherop should not see devop run %s: %s", runID, listOther.Body.String())
	}

	// Out-of-scope GET /api/runs/{id} & retry denied with 403.
	want(t, a.do("GET", "/api/runs/"+runID, opOther, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/runs/"+runID+"/retry", opOther, map[string]any{"mode": "plan"}), http.StatusForbidden)

	// Permalink fetch contains failed_hosts=["bad-1"], retryable=true, and full error log.
	getRec := a.do("GET", "/api/runs/"+runID, opDev, nil)
	want(t, getRec, http.StatusOK)
	var runResp struct {
		Retryable bool            `json:"retryable"`
		Run       store.RunRecord `json:"run"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &runResp); err != nil {
		t.Fatal(err)
	}
	if !runResp.Retryable || len(runResp.Run.FailedHosts) != 1 || runResp.Run.FailedHosts[0] != "bad-1" {
		t.Fatalf("unexpected run permalink payload: %+v", runResp)
	}
	if !strings.Contains(runResp.Run.LogText, "No package matching 'nginx' is available") {
		t.Fatalf("expected error text in persisted log, got:\n%s", runResp.Run.LogText)
	}

	// Plan mode on retry pre-populates limit to bad-1 ONLY (omits web-1).
	retryPlan := a.do("POST", "/api/runs/"+runID+"/retry", opDev, map[string]any{"mode": "plan"})
	want(t, retryPlan, http.StatusOK)
	var rpOut struct {
		Hosts    []struct{ Name string }    `json:"hosts"`
		Commands []struct{ Command string } `json:"commands"`
	}
	_ = json.Unmarshal(retryPlan.Body.Bytes(), &rpOut)
	if len(rpOut.Hosts) != 1 || rpOut.Hosts[0].Name != "bad-1" {
		t.Fatalf("retry plan should only target bad-1, got %+v", rpOut.Hosts)
	}
	if len(rpOut.Commands) < 2 || !strings.Contains(rpOut.Commands[1].Command, "--limit bad-1") {
		t.Fatalf("retry command missing --limit bad-1: %+v", rpOut.Commands)
	}

	// Prod failure retry must enforce confirm_target.
	prodFail := a.do("POST", "/api/configure", admin, map[string]any{
		"mode":           "apply",
		"group_id":       prodGID,
		"confirm_target": "fleet_prod",
	})
	want(t, prodFail, http.StatusOK)
	prodRunID, _ := sseResultRunID(t, prodFail.Body.String())
	if prodRunID == "" {
		t.Fatal("expected prod run_id")
	}
	want(t, a.do("POST", "/api/runs/"+prodRunID+"/retry", admin, map[string]any{"mode": "apply"}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/runs/"+prodRunID+"/retry", admin, map[string]any{
		"mode":           "apply",
		"confirm_target": "fleet_prod",
	}), http.StatusOK)
}

func TestStage17TerraformPlanReplaceBreakdown(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"format_version": "1.2",
		"resource_changes": [
			{"address": "a.create", "type": "t", "name": "c", "change": {"actions": ["create"]}},
			{"address": "a.update", "type": "t", "name": "u", "change": {"actions": ["update"]}},
			{"address": "a.replace", "type": "t", "name": "r", "change": {"actions": ["delete", "create"]}},
			{"address": "a.destroy", "type": "t", "name": "d", "change": {"actions": ["delete"]}}
		]
	}`)
	plan, err := tf.ParsePlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Summary.Add != 1 || plan.Summary.Change != 1 || plan.Summary.Replace != 1 || plan.Summary.Destroy != 1 {
		t.Fatalf("unexpected plan breakdown summary: %+v", plan.Summary)
	}
}
