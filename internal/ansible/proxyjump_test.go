package ansible

import (
	"strings"
	"testing"
)

func TestProxyJumpInventoryGenerationAndExport(t *testing.T) {
	t.Parallel()
	spec, err := ProxyJumpSpec("bastion.example.com", "jumpuser", 2222)
	if err != nil || spec != "jumpuser@bastion.example.com:2222" {
		t.Fatalf("ProxyJumpSpec = %q, err=%v", spec, err)
	}
	if _, err := ProxyJumpSpec("bastion;rm -rf /", "root", 22); err == nil {
		t.Fatal("expected invalid jump_host to fail validation")
	}

	in := Input{
		KeyPath:        "/tmp/key",
		KnownHostsPath: "/tmp/known_hosts",
		Plans:          map[string]HostPlan{},
		Hosts: []Host{
			{
				Name:     "priv-1",
				Address:  "10.0.50.10",
				Port:     22,
				User:     "deploy",
				JumpHost: "bastion.example.com",
				JumpUser: "ops",
				JumpPort: 2222,
			},
			{
				Name:    "pub-1",
				Address: "192.0.2.10",
				Port:    22,
				User:    "root",
			},
		},
	}

	files, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	inv := files["inventory.ini"]
	wantPriv := "priv-1 ansible_host=10.0.50.10 ansible_port=22 ansible_user=deploy ansible_ssh_common_args='-o ProxyJump=ops@bastion.example.com:2222'"
	if !strings.Contains(inv, wantPriv) {
		t.Fatalf("inventory.ini missing ProxyJump line %q:\n%s", wantPriv, inv)
	}
	if strings.Contains(inv, "pub-1 ansible_host=192.0.2.10 ansible_port=22 ansible_user=root ansible_ssh_common_args") {
		t.Fatalf("direct host should not emit ProxyJump args:\n%s", inv)
	}

	exp := exportInventory(in.Hosts, nil)
	if !strings.Contains(exp, wantPriv) {
		t.Fatalf("exported inventory missing ProxyJump line %q:\n%s", wantPriv, exp)
	}
}
