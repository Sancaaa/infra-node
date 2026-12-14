package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"infra-node/internal/remote"
	"infra-node/internal/remote/remotetest"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

type webSTSStub struct{}

func (webSTSStub) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{
		Account: aws.String("123456789012"),
		Arn:     aws.String("arn:aws:iam::123456789012:user/infra-node"),
	}, nil
}

type webEC2Stub struct {
	started []string
	stopped []string
	deleted []string
}

func (f *webEC2Stub) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{
		VpcId: aws.String("vpc-11112222"), CidrBlock: aws.String("10.0.0.0/16"), IsDefault: aws.Bool(true),
		Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("prod-vpc")}},
	}}}, nil
}

func (f *webEC2Stub) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{
		SubnetId: aws.String("subnet-aaaa1111"), VpcId: aws.String("vpc-11112222"), CidrBlock: aws.String("10.0.1.0/24"),
		AvailabilityZone: aws.String("us-east-1a"), MapPublicIpOnLaunch: aws.Bool(true),
		Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("public-a")}},
	}}}, nil
}

func (f *webEC2Stub) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{{
		GroupId: aws.String("sg-bbbb2222"), VpcId: aws.String("vpc-11112222"), GroupName: aws.String("base-sg"),
	}}}, nil
}

func (f *webEC2Stub) DescribeKeyPairs(context.Context, *ec2.DescribeKeyPairsInput, ...func(*ec2.Options)) (*ec2.DescribeKeyPairsOutput, error) {
	return &ec2.DescribeKeyPairsOutput{}, nil
}

func (f *webEC2Stub) DescribeImages(_ context.Context, in *ec2.DescribeImagesInput, _ ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error) {
	if len(in.Owners) > 0 && in.Owners[0] == "099720109477" {
		return &ec2.DescribeImagesOutput{Images: []ec2types.Image{{
			ImageId: aws.String("ami-ubuntu2404111"), Name: aws.String("ubuntu-noble-24.04-amd64-server-20261201"),
			Architecture: ec2types.ArchitectureValuesX8664, CreationDate: aws.String("2026-12-01T00:00:00Z"),
		}}}, nil
	}
	return &ec2.DescribeImagesOutput{}, nil
}

func (f *webEC2Stub) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{
		Instances: []ec2types.Instance{{
			InstanceId:       aws.String("i-0abcdef1234567890"),
			State:            &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
			PublicIpAddress:  aws.String("203.0.113.88"),
			PrivateIpAddress: aws.String("10.0.1.50"),
			BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{{
				Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-0abcdef1234567890")},
			}},
		}},
	}}}, nil
}

func (f *webEC2Stub) StartInstances(_ context.Context, in *ec2.StartInstancesInput, _ ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error) {
	f.started = append(f.started, in.InstanceIds...)
	return &ec2.StartInstancesOutput{}, nil
}

func (f *webEC2Stub) StopInstances(_ context.Context, in *ec2.StopInstancesInput, _ ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	f.stopped = append(f.stopped, in.InstanceIds...)
	return &ec2.StopInstancesOutput{}, nil
}

func (f *webEC2Stub) RebootInstances(context.Context, *ec2.RebootInstancesInput, ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error) {
	return &ec2.RebootInstancesOutput{}, nil
}

func (f *webEC2Stub) DescribeSnapshots(context.Context, *ec2.DescribeSnapshotsInput, ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error) {
	now := time.Unix(1700000000, 0)
	return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{
		SnapshotId: aws.String("snap-0123456789abcdef0"), VolumeId: aws.String("vol-0abcdef1234567890"),
		State: ec2types.SnapshotStateCompleted, VolumeSize: aws.Int32(20), StartTime: &now,
	}}}, nil
}

func (f *webEC2Stub) CreateSnapshot(context.Context, *ec2.CreateSnapshotInput, ...func(*ec2.Options)) (*ec2.CreateSnapshotOutput, error) {
	return &ec2.CreateSnapshotOutput{SnapshotId: aws.String("snap-9999999999abcdef0")}, nil
}

func (f *webEC2Stub) DeleteSnapshot(_ context.Context, in *ec2.DeleteSnapshotInput, _ ...func(*ec2.Options)) (*ec2.DeleteSnapshotOutput, error) {
	f.deleted = append(f.deleted, aws.ToString(in.SnapshotId))
	return &ec2.DeleteSnapshotOutput{}, nil
}

func installAWSTerraformStub(t *testing.T, a *testApp, wantKey, wantSecret string) {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-aws")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	stubSrc := `package main
import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type tfvarsDoc struct {
	Instances map[string]struct {
		InstanceType string ` + "`json:\"instance_type\"`" + `
		SubnetID     string ` + "`json:\"subnet_id\"`" + `
		RootVolumeGB int    ` + "`json:\"root_volume_gb\"`" + `
	} ` + "`json:\"ec2_instances\"`" + `
}

type savedState struct {
	IsStack bool            ` + "`json:\"is_stack\"`" + `
	StackUp bool            ` + "`json:\"stack_up\"`" + `
	Names   map[string]int  ` + "`json:\"names\"`" + `
}

func readTFVars() (tfvarsDoc, bool) {
	b, err := os.ReadFile("aws.auto.tfvars.json")
	if err != nil {
		return tfvarsDoc{}, false
	}
	var d tfvarsDoc
	_ = json.Unmarshal(b, &d)
	if d.Instances == nil { d.Instances = map[string]struct{ InstanceType string ` + "`json:\"instance_type\"`" + `; SubnetID string ` + "`json:\"subnet_id\"`" + `; RootVolumeGB int ` + "`json:\"root_volume_gb\"`" + ` }{} }
	return d, true
}

func readState(path string) savedState {
	b, err := os.ReadFile(path)
	if err != nil { return savedState{Names: map[string]int{}} }
	var s savedState
	_ = json.Unmarshal(b, &s)
	if s.Names == nil { s.Names = map[string]int{} }
	return s
}

func main() {
	if len(os.Args) < 2 { os.Exit(1) }
	cmd := os.Args[1]
	if cmd == "version" {
		fmt.Println("Terraform v1.9.8")
		return
	}
	if cmd == "init" || cmd == "validate" || cmd == "plan" || cmd == "apply" {
		if os.Getenv("AWS_ACCESS_KEY_ID") != "` + wantKey + `" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "` + wantSecret + `" || os.Getenv("AWS_DEFAULT_REGION") == "" {
			fmt.Fprintln(os.Stderr, "missing AWS env credentials")
			os.Exit(1)
		}
	}
	switch cmd {
	case "init":
		_ = os.MkdirAll(".terraform", 0o700)
		fmt.Println("Initialized!")
	case "validate":
		fmt.Println(` + "`" + `{"valid":true,"error_count":0,"warning_count":0,"diagnostics":[]}` + "`" + `)
	case "plan":
		var outPath string
		statePath := "terraform.tfstate"
		destroy := false
		refresh := false
		for _, arg := range os.Args[2:] {
			if strings.HasPrefix(arg, "-out=") { outPath = strings.TrimPrefix(arg, "-out=") }
			if strings.HasPrefix(arg, "-state=") { statePath = strings.TrimPrefix(arg, "-state=") }
			if arg == "-destroy" { destroy = true }
			if arg == "-refresh-only" { refresh = true }
		}
		vars, isEC2 := readTFVars()
		st := readState(statePath)
		if refresh {
			drift := []any{}
			if _, err := os.Stat("DRIFT.flag"); err == nil {
				for n := range st.Names {
					drift = append(drift, map[string]any{
						"address": fmt.Sprintf("aws_instance.ec2[%q]", n),
						"change":  map[string]any{"actions": []string{"update"}, "before": map[string]any{"tags": map[string]string{"Env": "prod"}}, "after": map[string]any{"tags": map[string]string{"Env": "drifted"}}},
					})
					break
				}
			}
			b, _ := json.Marshal(map[string]any{"resource_changes": []any{}, "resource_drift": drift})
			_ = os.WriteFile(outPath, b, 0o600)
			return
		}
		if !isEC2 {
			if destroy {
				_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"aws_s3_bucket.app","change":{"actions":["delete"],"before":{"bucket":"demo"},"after":null}}],"resource_drift":[]}` + "`" + `), 0o600)
				_ = os.WriteFile(outPath+".mode", []byte("stack-destroy"), 0o600)
				return
			}
			_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"aws_s3_bucket.app","change":{"actions":["create"],"before":null,"after":{"bucket":"demo"}}},{"address":"aws_instance.custom","change":{"actions":["create"],"before":null,"after":{"instance_type":"t3.micro"}}}],"resource_drift":[]}` + "`" + `), 0o600)
			_ = os.WriteFile(outPath+".mode", []byte("stack-apply"), 0o600)
			return
		}
		changes := []any{}
		keys := map[string]bool{}
		for k := range vars.Instances { keys[k] = true }
		for k := range st.Names { keys[k] = true }
		sorted := make([]string, 0, len(keys))
		for k := range keys { sorted = append(sorted, k) }
		sort.Strings(sorted)
		for _, k := range sorted {
			wantInst, hasWant := vars.Instances[k]
			haveGB, hasHave := st.Names[k]
			addr := fmt.Sprintf("aws_instance.ec2[%q]", k)
			if hasWant && !hasHave {
				changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"create"}, "before": nil, "after": wantInst}})
			} else if !hasWant && hasHave {
				changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"delete"}, "before": map[string]any{"root_volume_gb": haveGB}, "after": nil}})
			} else if hasWant && hasHave && wantInst.RootVolumeGB != haveGB {
				changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []string{"update"}, "before": map[string]any{"root_volume_gb": haveGB}, "after": wantInst}})
			}
		}
		b, _ := json.Marshal(map[string]any{"resource_changes": changes, "resource_drift": []any{}})
		_ = os.WriteFile(outPath, b, 0o600)
		_ = os.WriteFile(outPath+".mode", []byte("ec2-sync"), 0o600)
	case "show":
		target := ""
		for _, arg := range os.Args[2:] {
			if !strings.HasPrefix(arg, "-") { target = arg }
		}
		if target != "" {
			b, _ := os.ReadFile(target)
			os.Stdout.Write(b)
			return
		}
		st := readState("terraform.tfstate")
		if st.IsStack {
			res := []any{}
			if st.StackUp {
				res = append(res, map[string]any{"address": "aws_s3_bucket.app", "mode": "managed"})
			}
			b, _ := json.Marshal(map[string]any{"values": map[string]any{"root_module": map[string]any{"resources": res}, "outputs": map[string]any{}}})
			os.Stdout.Write(b)
			return
		}
		outInst := map[string]any{}
		for n := range st.Names {
			outInst[n] = map[string]any{
				"id": "i-0abcdef1234567890", "instance_type": "t3.micro", "subnet_id": "subnet-aaaa1111",
				"private_ip": "10.0.1.50", "public_ip": "203.0.113.88", "root_volume_id": "vol-0abcdef1234567890",
			}
		}
		b, _ := json.Marshal(map[string]any{"values": map[string]any{"outputs": map[string]any{"ec2_instances": map[string]any{"value": outInst}}}})
		os.Stdout.Write(b)
	case "apply":
		planPath := os.Args[len(os.Args)-1]
		modeBytes, _ := os.ReadFile(planPath + ".mode")
		mode := strings.TrimSpace(string(modeBytes))
		_ = os.Remove(planPath + ".mode")
		switch mode {
		case "stack-destroy":
			b, _ := json.Marshal(savedState{IsStack: true, StackUp: false})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		case "stack-apply":
			b, _ := json.Marshal(savedState{IsStack: true, StackUp: true})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		default:
			vars, _ := readTFVars()
			names := map[string]int{}
			for k, v := range vars.Instances { names[k] = v.RootVolumeGB }
			b, _ := json.Marshal(savedState{Names: names})
			_ = os.WriteFile("terraform.tfstate", b, 0o600)
		}
		fmt.Println("Apply complete!")
	}
}`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", binPath, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build aws terraform stub: %v\n%s", err, out)
	}
	a.s.tf.Bin = binPath
}

func TestStage12AWSProvisioningLifecycleAndGuardrails(t *testing.T) {
	t.Parallel()
	const awsKey = "AKIAIOSFODNN7EXAMPLE"
	const awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

	a := newTestApp(t)
	installAWSTerraformStub(t, a, awsKey, awsSecret)
	ec2Stub := &webEC2Stub{}
	a.s.awsClientFn = func(creds tf.AWSCredentials, region string) (*tf.AWSClient, error) {
		return tf.NewAWSClientWithAPIs(region, creds, webSTSStub{}, ec2Stub), nil
	}
	a.s.provision = provisionTiming{
		sshWait:  2 * time.Second,
		sshPoll:  50 * time.Millisecond,
		dhcpWait: time.Second,
		dhcpPoll: 50 * time.Millisecond,
		planTTL:  15 * time.Minute,
	}
	if _, err := exec.LookPath("sh"); err == nil {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		_ = os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(a.rem.PublicKey()+"\n"), 0o600)
		sshSrv := remotetest.Start(t, home, remotetest.Options{})
		a.s.hostTarget = func(m store.Machine, _ string) remote.Target {
			return remote.Target{Address: sshSrv.Host, Port: sshSrv.Port, User: "root"}
		}
	} else {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		closedPort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		a.s.provision.sshWait = 50 * time.Millisecond
		a.s.provision.sshPoll = 10 * time.Millisecond
		a.s.hostTarget = func(m store.Machine, _ string) remote.Target {
			return remote.Target{Address: "127.0.0.1", Port: closedPort, User: m.EffectiveSSHUser()}
		}
	}

	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	// 1. Create AWS target -> Test / Refresh discovery -> Save Defaults & Cost Controls.
	tRec := a.do("POST", "/api/providers/targets", admin, map[string]any{
		"kind":              "aws",
		"name":              "aws-prod",
		"region":            "us-east-1",
		"access_key_id":     awsKey,
		"secret_access_key": awsSecret,
	})
	want(t, tRec, http.StatusCreated)
	if strings.Contains(tRec.Body.String(), awsSecret) {
		t.Fatal("AWS target creation response leaked secret access key")
	}
	var tWrap struct {
		Target struct {
			ID int64 `json:"id"`
		} `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tWrap)
	tid := tWrap.Target.ID

	testRec := a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/test", admin, map[string]any{})
	want(t, testRec, http.StatusOK)
	if !strings.Contains(testRec.Body.String(), "123456789012") || !strings.Contains(testRec.Body.String(), "ami-ubuntu2404111") || strings.Contains(testRec.Body.String(), awsSecret) {
		t.Fatalf("unexpected AWS discovery response: %s", testRec.Body.String())
	}

	defRec := a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/defaults", admin, map[string]any{
		"default_vpc_id":         "vpc-11112222",
		"default_subnet_id":      "subnet-aaaa1111",
		"default_sg_id":          "sg-bbbb2222",
		"default_instance_type":  "t3.micro",
		"allowed_instance_types": []string{"t3.micro", "t3.small"},
		"max_ebs_gb":             50,
		"cost_control_mode":      "warn",
	})
	want(t, defRec, http.StatusOK)

	// 2. RBAC & Guardrails (non-allowlisted instance type + public_port_policy).
	want(t, a.do("POST", "/api/aws/ec2", operator, map[string]any{"name": "web"}), http.StatusForbidden)
	want(t, a.do("GET", "/api/aws/ec2", viewer, nil), http.StatusOK)

	// Warn on non-allowlisted type + 0.0.0.0/0 SSH port when public_port_policy=warn.
	prevWarn := a.do("POST", "/api/aws/ec2/preview", admin, map[string]any{
		"target_id":     tid,
		"name":          "big-box",
		"instance_type": "m5.large",
		"ami":           "ami-ubuntu2404111",
		"ingress_rules": []map[string]any{{"port": 22, "protocol": "tcp", "cidr": "0.0.0.0/0"}},
	})
	want(t, prevWarn, http.StatusOK)
	if !strings.Contains(prevWarn.Body.String(), `"status":"warning"`) ||
		!strings.Contains(prevWarn.Body.String(), "outside target allowlist") ||
		!strings.Contains(prevWarn.Body.String(), "0.0.0.0/0") {
		t.Fatalf("expected allowlist + public port warnings, got: %s", prevWarn.Body.String())
	}

	// Switching guardrail.public_port_policy=block must block 0.0.0.0/0 port 22 on create.
	want(t, a.do("POST", "/api/settings/guardrails", admin, GuardrailPolicy{
		MaxCores: 16, MaxMemoryMB: 32768, MaxDiskGB: 500, PublicPortPolicy: "block",
	}), http.StatusOK)
	want(t, a.do("POST", "/api/aws/ec2", admin, map[string]any{
		"target_id":     tid,
		"name":          "open-ssh",
		"instance_type": "t3.micro",
		"ami":           "ami-ubuntu2404111",
		"ingress_rules": []map[string]any{{"port": 22, "protocol": "tcp", "cidr": "0.0.0.0/0"}},
	}), http.StatusBadRequest)

	// 3. Create compliant EC2 inheriting target defaults (t3.micro, vpc/subnet/sg) -> Plan -> Apply -> Auto-Enroll!
	cRec := a.do("POST", "/api/aws/ec2", admin, map[string]any{
		"target_id":      tid,
		"name":           "web-ec2",
		"ami":            "ami-ubuntu2404111",
		"root_volume_gb": 20,
		"ingress_rules":  []map[string]any{{"port": 22, "protocol": "tcp", "cidr": "203.0.113.5/32", "description": "bastion"}},
	})
	want(t, cRec, http.StatusCreated)
	var ec2Wrap struct {
		Instance store.AWSEC2 `json:"instance"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &ec2Wrap)
	eid := ec2Wrap.Instance.ID
	if ec2Wrap.Instance.InstanceType != "t3.micro" || ec2Wrap.Instance.SSHUser != "ubuntu" || ec2Wrap.Instance.SubnetID != "subnet-aaaa1111" {
		t.Fatalf("expected defaults & AMI ssh_user inherited, got: %+v", ec2Wrap.Instance)
	}

	pRec := a.do("POST", "/api/aws/ec2/plan", admin, map[string]any{"target_id": tid})
	want(t, pRec, http.StatusOK)
	var pResp struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
		Applicable bool           `json:"applicable"`
	}
	_ = json.Unmarshal(pRec.Body.Bytes(), &pResp)
	if !pResp.Applicable || pResp.Guardrails.Status != guardrailStatusWarning {
		t.Fatalf("expected applicable EC2 plan with billing warning: %s", pRec.Body.String())
	}

	// Applying without acknowledging billing warning returns 400; acknowledging succeeds & auto-enrolls Host.
	want(t, a.do("POST", "/api/aws/ec2/apply", admin, map[string]any{"target_id": tid, "plan_id": pResp.Plan.ID}), http.StatusBadRequest)
	apRec := a.do("POST", "/api/aws/ec2/apply", admin, map[string]any{
		"target_id":             tid,
		"plan_id":               pResp.Plan.ID,
		"acknowledged_warnings": pResp.Guardrails.Items,
	})
	want(t, apRec, http.StatusOK)
	if strings.Contains(apRec.Body.String(), awsSecret) || !strings.Contains(apRec.Body.String(), `"hosts_added":["web-ec2"]`) {
		t.Fatalf("expected auto-enrolled host in SSE apply output without secrets: %s", apRec.Body.String())
	}

	// 4. Runtime lifecycle: Start / Stop / EBS Snapshots / Drift / Export .zip.
	want(t, a.do("POST", "/api/aws/ec2/"+jsonInt(eid)+"/stop", operator, map[string]any{}), http.StatusOK)
	want(t, a.do("POST", "/api/aws/ec2/"+jsonInt(eid)+"/start", operator, map[string]any{}), http.StatusOK)
	if len(ec2Stub.stopped) != 1 || len(ec2Stub.started) != 1 {
		t.Fatalf("expected start/stop EC2 SDK calls, got started=%v stopped=%v", ec2Stub.started, ec2Stub.stopped)
	}
	want(t, a.do("POST", "/api/aws/ec2/"+jsonInt(eid)+"/snapshots", operator, map[string]any{"description": "manual"}), http.StatusCreated)
	snList := a.do("GET", "/api/aws/ec2/"+jsonInt(eid)+"/snapshots", viewer, nil)
	want(t, snList, http.StatusOK)
	if !strings.Contains(snList.Body.String(), "snap-0123456789abcdef0") {
		t.Fatalf("expected snapshot list, got: %s", snList.Body.String())
	}

	awsDir := tf.AWSWorkspaceDir(a.s.remote.DataDir(), tid)
	_ = os.WriteFile(filepath.Join(awsDir, "DRIFT.flag"), []byte("1"), 0o600)
	drRec := a.do("POST", "/api/aws/ec2/drift", operator, map[string]any{"target_id": tid})
	want(t, drRec, http.StatusOK)
	if !strings.Contains(drRec.Body.String(), `"drift"`) {
		t.Fatalf("expected drift output, got: %s", drRec.Body.String())
	}
	_ = os.Remove(filepath.Join(awsDir, "DRIFT.flag"))

	expRec := a.do("GET", "/api/aws/ec2/export?target_id="+jsonInt(tid), admin, nil)
	want(t, expRec, http.StatusOK)
	zr, err := zip.NewReader(bytes.NewReader(expRec.Body.Bytes()), int64(expRec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), awsSecret) || strings.Contains(string(b), awsKey) {
			t.Fatalf("AWS EC2 export leaked credentials in %s", f.Name)
		}
	}

	// 5. AWS Custom Stack Plan -> Apply -> Destroy isolated from Guided EC2 state.
	stRec := a.do("POST", "/api/stacks", admin, map[string]any{
		"provider_kind": "aws",
		"target_id":     tid,
		"name":          "aws-s3-stack",
		"hcl_content":   `resource "aws_s3_bucket" "app" { bucket = "infra-node-demo-bucket" }`,
	})
	want(t, stRec, http.StatusCreated)
	var stWrap struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(stRec.Body.Bytes(), &stWrap)
	sid := stWrap.Stack.ID
	if tf.StackWorkspaceDir(a.s.remote.DataDir(), sid) == awsDir {
		t.Fatal("AWS Custom Stack must be isolated from Guided EC2 workspace")
	}

	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	if !strings.Contains(codeRec.Body.String(), `"terraform_aws"`) || strings.Contains(codeRec.Body.String(), awsSecret) {
		t.Fatalf("unexpected /api/code AWS output: %s", codeRec.Body.String())
	}

	spRec := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "plan"})
	want(t, spRec, http.StatusOK)
	var spWrap struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
	}
	_ = json.Unmarshal(spRec.Body.Bytes(), &spWrap)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{
		"plan_id":               spWrap.Plan.ID,
		"acknowledged_warnings": spWrap.Guardrails.Items,
		"confirm_target":        "aws-s3-stack",
	}), http.StatusOK)

	// Cannot delete AWS target while EC2 or Custom Stack exist.
	want(t, a.do("POST", "/api/providers/targets/"+jsonInt(tid)+"/delete", admin, map[string]any{}), http.StatusConflict)

	sdRec := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "destroy"})
	want(t, sdRec, http.StatusOK)
	_ = json.Unmarshal(sdRec.Body.Bytes(), &spWrap)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{
		"plan_id":               spWrap.Plan.ID,
		"acknowledged_warnings": spWrap.Guardrails.Items,
		"confirm_target":        "aws-s3-stack",
	}), http.StatusOK)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/delete", admin, map[string]any{}), http.StatusNoContent)

	auditRec := a.do("GET", "/api/audit", admin, nil)
	want(t, auditRec, http.StatusOK)
	if strings.Contains(auditRec.Body.String(), awsSecret) {
		t.Fatal("audit log leaked AWS Secret Access Key")
	}
}
