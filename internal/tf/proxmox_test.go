package tf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidation(t *testing.T) {
	t.Parallel()
	ep, err := CheckEndpoint("https://192.168.5.131:8006/api2/json/")
	if err != nil || ep != "https://192.168.5.131:8006" {
		t.Errorf("CheckEndpoint valid: %q %v", ep, err)
	}
	for _, bad := range []string{
		"",
		"http://192.168.5.131:8006",
		"http://pve:8006/api2/json",
		"ftp://pve:8006",
		"https://user:pass@pve:8006",
		"https://pve:8006?a=1",
		"https://pve 8006",
	} {
		if _, err := CheckEndpoint(bad); err == nil {
			t.Errorf("CheckEndpoint(%q) accepted", bad)
		}
	}

	if id, err := CheckTokenID("terraform@pve!infra"); err != nil || id != "terraform@pve!infra" {
		t.Errorf("CheckTokenID valid: %q %v", id, err)
	}
	for _, bad := range []string{"", "root@pam", "root!tok", "root@pam!tok=secret", "a b@pve!c"} {
		if _, err := CheckTokenID(bad); err == nil {
			t.Errorf("CheckTokenID(%q) accepted", bad)
		}
	}

	if err := CheckTokenSecret("550e8400-e29b-41d4-a716-446655440000"); err != nil {
		t.Errorf("CheckTokenSecret valid: %v", err)
	}
	for _, bad := range []string{"", "has space", "line1\nline2"} {
		if err := CheckTokenSecret(bad); err == nil {
			t.Errorf("CheckTokenSecret(%q) accepted", bad)
		}
	}

	for _, ok := range []string{"web-1", "a", "db01"} {
		if err := CheckMachineName(ok); err != nil {
			t.Errorf("CheckMachineName(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-web", "web-", "Web-1", "web_1", "web.1", "a b"} {
		if err := CheckMachineName(bad); err == nil {
			t.Errorf("CheckMachineName(%q) accepted", bad)
		}
	}

	if err := CheckTemplateID("local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"); err != nil {
		t.Errorf("CheckTemplateID valid: %v", err)
	}
	for _, bad := range []string{"", "local:iso/foo.iso", "local:vztmpl/../etc/passwd", "local:vztmpl/bad name"} {
		if err := CheckTemplateID(bad); err == nil {
			t.Errorf("CheckTemplateID(%q) accepted", bad)
		}
	}

	cidr, ip, gw, err := CheckIPConfig("static", "192.168.1.50/24", "192.168.1.1")
	if err != nil || cidr != "192.168.1.50/24" || ip != "192.168.1.50" || gw != "192.168.1.1" {
		t.Errorf("CheckIPConfig static: %q %q %q %v", cidr, ip, gw, err)
	}
	if _, _, _, err := CheckIPConfig("static", "192.168.1.50", ""); err == nil {
		t.Error("CheckIPConfig static without prefix accepted")
	}
	if _, _, _, err := CheckIPConfig("static", "192.168.1.50/24", "not-an-ip"); err == nil {
		t.Error("CheckIPConfig bad gateway accepted")
	}
	if cidr, ip, gw, err := CheckIPConfig("dhcp", "", ""); err != nil || cidr != "" || ip != "" || gw != "" {
		t.Errorf("CheckIPConfig dhcp: %q %q %q %v", cidr, ip, gw, err)
	}

	// Stage 2 VM validations.
	if err := CheckSSHUser("ubuntu"); err != nil {
		t.Errorf("CheckSSHUser valid: %v", err)
	}
	for _, bad := range []string{"", "Root", "1user", "user name", "a;rm"} {
		if err := CheckSSHUser(bad); err == nil {
			t.Errorf("CheckSSHUser(%q) accepted", bad)
		}
	}
	if err := CheckVMSource("clone"); err != nil {
		t.Errorf("CheckVMSource clone: %v", err)
	}
	if err := CheckVMSource("cloud_image"); err != nil {
		t.Errorf("CheckVMSource cloud_image: %v", err)
	}
	if err := CheckVMSource("iso"); err == nil {
		t.Error("CheckVMSource iso accepted")
	}
	if err := CheckTemplateVMID(9000); err != nil {
		t.Errorf("CheckTemplateVMID 9000: %v", err)
	}
	if err := CheckTemplateVMID(99); err == nil {
		t.Error("CheckTemplateVMID 99 accepted")
	}
	for _, ok := range []string{"local:import/ubuntu-24.04.qcow2", "local:iso/debian-12.img", "nas:import/alma.raw"} {
		if err := CheckCloudImage(ok); err != nil {
			t.Errorf("CheckCloudImage(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "local:iso/installer.iso", "local:import/../secret.qcow2", "local:vztmpl/ct.tar.zst"} {
		if err := CheckCloudImage(bad); err == nil {
			t.Errorf("CheckCloudImage(%q) accepted", bad)
		}
	}
	for _, ok := range []int{0, 1, 20, 4094} {
		if err := CheckVLANID(ok); err != nil {
			t.Errorf("CheckVLANID(%d): %v", ok, err)
		}
	}
	for _, bad := range []int{-1, 4095} {
		if err := CheckVLANID(bad); err == nil {
			t.Errorf("CheckVLANID(%d) accepted", bad)
		}
	}
	for _, ok := range []string{"scsi0", "virtio0", "sata1"} {
		if err := CheckDiskInterface(ok); err != nil {
			t.Errorf("CheckDiskInterface(%q): %v", ok, err)
		}
	}
	if err := CheckDiskInterface("ide9"); err == nil {
		t.Error("CheckDiskInterface ide9 accepted")
	}
	if dns, err := CheckDNSServers([]string{"1.1.1.1", " 8.8.8.8 "}); err != nil || len(dns) != 2 {
		t.Errorf("CheckDNSServers valid: %v %v", dns, err)
	}
	if _, err := CheckDNSServers([]string{"not-an-ip"}); err == nil {
		t.Error("CheckDNSServers invalid accepted")
	}
	if err := ValidateVMSpec("app-vm", VMSpec{
		Node: "pve", Cores: 2, Memory: 2048, DiskGB: 20, Storage: "local-lvm", Bridge: "vmbr0",
		VLANID: 100, DiskInterface: "scsi0", VMSource: "clone", TemplateVMID: 9000,
		SSHUser: "ubuntu", IPMode: "static", IPCIDR: "192.168.5.60/24", Gateway: "192.168.5.1",
		DNSServers: []string{"1.1.1.1"},
	}); err != nil {
		t.Errorf("ValidateVMSpec valid clone: %v", err)
	}
	if err := ValidateVMSpec("app-vm", VMSpec{
		Node: "pve", Cores: 2, Memory: 2048, DiskGB: 20, Storage: "local-lvm", Bridge: "vmbr0",
		VLANID: 5000, DiskInterface: "scsi0", VMSource: "cloud_image", CloudImage: "local:import/ubuntu.qcow2",
		SSHUser: "ubuntu", IPMode: "dhcp",
	}); err == nil {
		t.Error("ValidateVMSpec bad VLAN accepted")
	}
}

func TestSaveAndLoadTokenSecret(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := SecretPath(dir)
	const secret = "super-secret-proxmox-token-uuid"

	if HasTokenSecret(path) {
		t.Fatal("HasTokenSecret before save")
	}
	if err := SaveTokenSecret(path, secret); err != nil {
		t.Fatal(err)
	}
	if !HasTokenSecret(path) {
		t.Fatal("HasTokenSecret after save")
	}
	got, err := LoadTokenSecret(path)
	if err != nil || got != secret {
		t.Fatalf("LoadTokenSecret: %q %v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("secret file mode = %04o, want 0600", mode)
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if mode := dirInfo.Mode().Perm(); mode != 0o700 {
			t.Errorf("secrets dir mode = %04o, want 0700", mode)
		}
	}
}

func TestProxmoxClientDiscoverAndPower(t *testing.T) {
	t.Parallel()
	const tokenID = "terraform@pve!infra"
	const secret = "11111111-2222-3333-4444-555555555555"
	wantAuth := "PVEAPIToken=" + tokenID + "=" + secret

	taskPolls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("authentication failure for " + secret))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"8.2.4","release":"8.2"}}`))
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve","status":"online"},{"node":"pve2","status":"offline"}]}`))
		case "/api2/json/nodes/pve/storage":
			_, _ = w.Write([]byte(`{"data":[
				{"storage":"local","type":"dir","content":"vztmpl,iso,import","active":1,"enabled":1},
				{"storage":"local-lvm","type":"lvmthin","content":"rootdir,images","active":1,"enabled":1,"avail":50000,"total":100000},
				{"storage":"disabled-st","type":"dir","content":"rootdir","active":1,"enabled":0}
			]}`))
		case "/api2/json/nodes/pve/storage/local/content":
			switch r.URL.Query().Get("content") {
			case "import":
				_, _ = w.Write([]byte(`{"data":[{"volid":"local:import/ubuntu-24.04-cloudimg.qcow2","size":54321}]}`))
			case "iso":
				_, _ = w.Write([]byte(`{"data":[{"volid":"local:iso/debian-12.iso"},{"volid":"local:iso/debian-12-cloud.img"}]}`))
			default:
				_, _ = w.Write([]byte(`{"data":[{"volid":"local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst","size":12345}]}`))
			}
		case "/api2/json/nodes/pve/network":
			_, _ = w.Write([]byte(`{"data":[{"iface":"vmbr0","type":"bridge","cidr":"192.168.5.131/24","gateway":"192.168.5.1"},{"iface":"eth0","type":"eth"}]}`))
		case "/api2/json/nodes/pve/lxc":
			_, _ = w.Write([]byte(`{"data":[{"vmid":"101","name":"web-1","status":"running","cpus":2}]}`))
		case "/api2/json/nodes/pve/lxc/101/interfaces":
			_, _ = w.Write([]byte(`{"data":[{"name":"lo","inet":"127.0.0.1/8"},{"name":"eth0","inet":"192.168.5.50/24"}]}`))
		case "/api2/json/nodes/pve/lxc/101/status/start":
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0001:start"}`))
		case "/api2/json/nodes/pve/lxc/101/status/shutdown":
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0002:stop"}`))
		case "/api2/json/nodes/pve/qemu":
			_, _ = w.Write([]byte(`{"data":[
				{"vmid":9000,"name":"ubuntu-2404-tmpl","status":"stopped","template":1},
				{"vmid":201,"name":"app-vm","status":"running","template":0}
			]}`))
		case "/api2/json/nodes/pve/qemu/201/agent/network-get-interfaces":
			_, _ = w.Write([]byte(`{"data":{"result":[
				{"name":"lo","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4"}]},
				{"name":"ens18","ip-addresses":[{"ip-address":"192.168.5.60","ip-address-type":"ipv4"},{"ip-address":"fe80::1","ip-address-type":"ipv6"}]}
			]}}`))
		case "/api2/json/nodes/pve/qemu/201/status/start":
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0001:start"}`))
		case "/api2/json/nodes/pve/qemu/201/status/shutdown":
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0002:stop"}`))
		case "/api2/json/nodes/pve/tasks/UPID:pve:0001:start/status", "/api2/json/nodes/pve/tasks/UPID:pve:0002:stop/status":
			taskPolls++
			if taskPolls%2 == 1 {
				_, _ = w.Write([]byte(`{"data":{"status":"running"}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Strict TLS refuses the self-signed test cert with a clear sentence.
	strict := NewProxmoxClient(ProxmoxConfig{Endpoint: srv.URL, TokenID: tokenID, TokenSecret: secret, Insecure: false})
	if _, err := strict.Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "self-signed") {
		t.Fatalf("strict TLS: %v", err)
	}

	// Wrong secret is refused and never leaks the secret in the error.
	bad := NewProxmoxClient(ProxmoxConfig{Endpoint: srv.URL, TokenID: tokenID, TokenSecret: "wrong-secret-xyz", Insecure: true})
	if _, err := bad.Discover(context.Background()); err == nil || strings.Contains(err.Error(), "wrong-secret-xyz") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("wrong secret: %v", err)
	}

	c := NewProxmoxClient(ProxmoxConfig{Endpoint: srv.URL, TokenID: tokenID, TokenSecret: secret, Insecure: true})
	c.TaskPoll = 5 * time.Millisecond

	d, err := c.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.Version != "8.2.4" || len(d.Nodes) != 2 || len(d.Storages) != 1 || d.Storages[0].Name != "local-lvm" {
		t.Fatalf("discovery: %+v", d)
	}
	if len(d.Bridges) != 1 || d.Bridges[0].Name != "vmbr0" {
		t.Fatalf("bridges: %+v", d.Bridges)
	}
	if len(d.Templates) != 1 || !strings.Contains(d.Templates[0].VolID, "debian-12") {
		t.Fatalf("templates: %+v", d.Templates)
	}
	if len(d.VMStorages) != 1 || d.VMStorages[0].Name != "local-lvm" {
		t.Fatalf("vm storages: %+v", d.VMStorages)
	}
	if len(d.VMTemplates) != 1 || d.VMTemplates[0].VMID != 9000 || d.VMTemplates[0].Name != "ubuntu-2404-tmpl" {
		t.Fatalf("vm templates: %+v", d.VMTemplates)
	}
	if len(d.CloudImages) != 2 || strings.Contains(d.CloudImages[0].VolID+d.CloudImages[1].VolID, ".iso") {
		t.Fatalf("cloud images (must exclude .iso): %+v", d.CloudImages)
	}

	cts, err := c.ListContainers(context.Background(), "pve")
	if err != nil || len(cts) != 1 || cts[0].VMID != 101 || cts[0].Status != "running" {
		t.Fatalf("ListContainers: %+v %v", cts, err)
	}
	ips, err := c.ContainerInterfaces(context.Background(), "pve", 101)
	if err != nil || len(ips) != 1 || ips[0] != "192.168.5.50" {
		t.Fatalf("ContainerInterfaces: %+v %v", ips, err)
	}
	if err := c.StartContainer(context.Background(), "pve", 101); err != nil {
		t.Errorf("StartContainer: %v", err)
	}
	if err := c.StopContainer(context.Background(), "pve", 101); err != nil {
		t.Errorf("StopContainer: %v", err)
	}

	vms, err := c.ListVMs(context.Background(), "pve")
	if err != nil || len(vms) != 2 || vms[1].VMID != 201 || vms[1].Status != "running" || vms[1].Template {
		t.Fatalf("ListVMs: %+v %v", vms, err)
	}
	vmIPs, err := c.VMInterfaces(context.Background(), "pve", 201)
	if err != nil || len(vmIPs) != 1 || vmIPs[0] != "192.168.5.60" {
		t.Fatalf("VMInterfaces: %+v %v", vmIPs, err)
	}
	if err := c.StartVM(context.Background(), "pve", 201); err != nil {
		t.Errorf("StartVM: %v", err)
	}
	if err := c.StopVM(context.Background(), "pve", 201); err != nil {
		t.Errorf("StopVM: %v", err)
	}
}

func TestProxmoxSnapshots(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"pre-upgrade", "a", "snap_2026-12-05", strings.Repeat("a", 40)} {
		if err := CheckSnapshotName(ok); err != nil {
			t.Errorf("CheckSnapshotName(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "current", "CURRENT", "1bad", "-bad", "bad name", "bad/snap", strings.Repeat("a", 41)} {
		if err := CheckSnapshotName(bad); err == nil {
			t.Errorf("CheckSnapshotName(%q) accepted", bad)
		}
	}

	if msg := explainSnapshotErr(context.DeadlineExceeded); msg == nil || msg.Error() != context.DeadlineExceeded.Error() {
		t.Errorf("unexpected explainSnapshotErr for unrelated error: %v", msg)
	}

	const tokenID = "terraform@pve!infra"
	const secret = "snap-test-secret"
	var gotVMState bool
	var createdPaths []string
	var rolledBack, deleted string
	taskPolls := 0

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve/lxc/101/snapshot":
			_, _ = w.Write([]byte(`{"data":[{"name":"current","description":"You are here!"},{"name":"im-pre-patch-20261205-000001","snaptime":1700000001,"description":"auto"},{"name":"manual-1","snaptime":1700000010}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/qemu/201/snapshot":
			_ = r.ParseForm()
			gotVMState = r.FormValue("vmstate") == "1"
			createdPaths = append(createdPaths, r.URL.Path+":"+r.FormValue("snapname"))
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0001:snapcreate"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/lxc/101/snapshot":
			_ = r.ParseForm()
			if r.FormValue("vmstate") != "" {
				t.Errorf("unexpected vmstate on LXC snapshot: %q", r.FormValue("vmstate"))
			}
			createdPaths = append(createdPaths, r.URL.Path+":"+r.FormValue("snapname"))
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0001:snapcreate"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/lxc/101/snapshot/manual-1/rollback":
			rolledBack = "lxc/101/manual-1"
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0002:snaprb"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api2/json/nodes/pve/qemu/201/snapshot/old-snap":
			deleted = "qemu/201/old-snap"
			_, _ = w.Write([]byte(`{"data":"UPID:pve:0003:snapdel"}`))
		case strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve/tasks/"):
			taskPolls++
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/lxc/102/snapshot":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Feature 'snapshot' is not supported for 'local:102/vm-102-disk-0.raw'"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewProxmoxClient(ProxmoxConfig{Endpoint: srv.URL, TokenID: tokenID, TokenSecret: secret, Insecure: true})
	c.TaskPoll = 2 * time.Millisecond

	snaps, err := c.ListSnapshots(context.Background(), "pve", "lxc", 101)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 2 || snaps[0].Name != "manual-1" || snaps[1].Name != "im-pre-patch-20261205-000001" {
		t.Fatalf("ListSnapshots (must filter 'current' and sort newest-first): %+v", snaps)
	}

	if err := c.CreateSnapshot(context.Background(), "pve", "vm", 201, "before-edit", "note", true); err != nil {
		t.Fatal(err)
	}
	if !gotVMState {
		t.Error("expected vmstate=1 for VM snapshot")
	}
	if err := c.CreateSnapshot(context.Background(), "pve", "lxc", 101, "ct-snap", "note", true); err != nil {
		t.Fatal(err)
	}
	if len(createdPaths) != 2 {
		t.Fatalf("createdPaths: %v", createdPaths)
	}

	if err := c.RollbackSnapshot(context.Background(), "pve", "lxc", 101, "manual-1"); err != nil {
		t.Fatal(err)
	}
	if rolledBack != "lxc/101/manual-1" {
		t.Errorf("rolledBack = %q", rolledBack)
	}

	if err := c.DeleteSnapshot(context.Background(), "pve", "qemu", 201, "old-snap"); err != nil {
		t.Fatal(err)
	}
	if deleted != "qemu/201/old-snap" {
		t.Errorf("deleted = %q", deleted)
	}
	if taskPolls != 4 {
		t.Errorf("expected 4 waitTask polls, got %d", taskPolls)
	}

	err = c.CreateSnapshot(context.Background(), "pve", "lxc", 102, "fail-snap", "", false)
	if err == nil || !strings.Contains(err.Error(), "storage backend") || !strings.Contains(err.Error(), "Proxmox snapshots") {
		t.Errorf("expected plain-English snapshot error, got: %v", err)
	}
}

func TestExtendedDiscoveryPoolsCapabilitiesAndMigrate(t *testing.T) {
	t.Parallel()
	// Validation helpers for Stage 6 target names, prefixes, and tags.
	if name, err := CheckTargetName(" Homelab-PVE_1 "); err != nil || name != "homelab-pve_1" {
		t.Errorf("CheckTargetName valid: %q %v", name, err)
	}
	for _, bad := range []string{"", "-bad", "bad name", "bad/target"} {
		if _, err := CheckTargetName(bad); err == nil {
			t.Errorf("CheckTargetName(%q) accepted", bad)
		}
	}
	if p, err := CheckNamingPrefix(" Lab- "); err != nil || p != "lab-" {
		t.Errorf("CheckNamingPrefix valid: %q %v", p, err)
	}
	if _, err := CheckNamingPrefix("-bad"); err == nil {
		t.Error("CheckNamingPrefix(-bad) accepted")
	}
	if tags, err := CheckTags("Lab, dev ; Managed lab"); err != nil || tags != "lab,dev,managed" {
		t.Errorf("CheckTags valid: %q %v", tags, err)
	}
	if _, err := CheckTags("bad tag!"); err == nil {
		t.Error("CheckTags bad tag accepted")
	}

	// Extended Discovery: pools, storage capabilities, bridge VLAN-aware hints, and next VMID.
	const tokenID = "terraform@pve!infra"
	const secret = "ext-disc-secret"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"8.3.0"}}`))
		case "/api2/json/pools":
			_, _ = w.Write([]byte(`{"data":[{"poolid":"team-b","comment":"Team B"},{"poolid":"lab-pool","comment":"Course lab"}]}`))
		case "/api2/json/cluster/nextid":
			_, _ = w.Write([]byte(`{"data":"142"}`))
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve","status":"online"}]}`))
		case "/api2/json/nodes/pve/storage":
			_, _ = w.Write([]byte(`{"data":[
				{"storage":"local","type":"dir","content":"vztmpl,iso,snippets","shared":0,"active":1,"enabled":1,"avail":10000,"total":20000},
				{"storage":"thin-zfs","type":"zfspool","content":"rootdir,images","shared":0,"active":1,"enabled":1,"avail":500000,"total":1000000}
			]}`))
		case "/api2/json/nodes/pve/network":
			_, _ = w.Write([]byte(`{"data":[{"iface":"vmbr1","type":"bridge","cidr":"10.20.0.1/24","gateway":"10.20.0.254","bridge_ports":"eno2","bridge_vlan_aware":1,"comments":"Lab VLAN"}]}`))
		case "/api2/json/nodes/pve/lxc", "/api2/json/nodes/pve/qemu":
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer srv.Close()

	c := NewProxmoxClient(ProxmoxConfig{Endpoint: srv.URL, TokenID: tokenID, TokenSecret: secret, Insecure: true})
	d, err := c.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Pools) != 2 || d.Pools[0].PoolID != "lab-pool" || d.Pools[0].Comment != "Course lab" {
		t.Fatalf("pools: %+v", d.Pools)
	}
	if d.NextVMID != 142 {
		t.Fatalf("next_vmid = %d, want 142", d.NextVMID)
	}
	if len(d.AllStorages) != 2 || len(d.Storages) != 1 || !d.Storages[0].Thin || !d.Storages[0].Snapshottable || d.Storages[0].AvailBytes != 500000 {
		t.Fatalf("storages capabilities: all=%+v rootdir=%+v", d.AllStorages, d.Storages)
	}
	if len(d.Bridges) != 1 || !d.Bridges[0].VLANAware || d.Bridges[0].Ports != "eno2" || d.Bridges[0].Gateway != "10.20.0.254" {
		t.Fatalf("bridges hints: %+v", d.Bridges)
	}

	// Legacy workspace + secret migration keeps state, 30-deep backups, and 0600 secret.
	dataDir := t.TempDir()
	oldSecret := SecretPath(dataDir)
	if err := SaveTokenSecret(oldSecret, "legacy-secret-123"); err != nil {
		t.Fatal(err)
	}
	legacyDir := filepath.Join(dataDir, "terraform")
	if err := os.MkdirAll(filepath.Join(legacyDir, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "terraform.tfstate"), []byte(`{"version":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "backups", "20261205-010203.tfstate"), []byte(`{"backup":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := MigrateLegacyTarget(dataDir, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldSecret); !os.IsNotExist(err) {
		t.Errorf("old secret file should have been moved away")
	}
	if got, err := LoadTokenSecret(SecretPathForTarget(dataDir, 1)); err != nil || got != "legacy-secret-123" {
		t.Errorf("migrated secret = %q %v", got, err)
	}
	ws1 := WorkspaceDirForTarget(dataDir, 1)
	if stData, err := os.ReadFile(filepath.Join(ws1, "terraform.tfstate")); err != nil || string(stData) != `{"version":4}` {
		t.Errorf("migrated state = %q %v", string(stData), err)
	}
	if bkData, err := os.ReadFile(filepath.Join(ws1, "backups", "20261205-010203.tfstate")); err != nil || string(bkData) != `{"backup":1}` {
		t.Errorf("migrated backup = %q %v", string(bkData), err)
	}
	// Idempotent second call succeeds without error.
	if err := MigrateLegacyTarget(dataDir, 1); err != nil {
		t.Errorf("second MigrateLegacyTarget: %v", err)
	}
}
