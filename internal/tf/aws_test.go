package tf

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type fakeSTS struct {
	out *sts.GetCallerIdentityOutput
	err error
}

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return f.out, f.err
}

type fakeEC2 struct {
	started  []string
	stopped  []string
	rebooted []string
	deleted  []string
}

func (f *fakeEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{
		VpcId: aws.String("vpc-11112222"), CidrBlock: aws.String("10.0.0.0/16"), IsDefault: aws.Bool(true),
		Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("main-vpc")}},
	}}}, nil
}

func (f *fakeEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{
		SubnetId: aws.String("subnet-aaaa1111"), VpcId: aws.String("vpc-11112222"), CidrBlock: aws.String("10.0.1.0/24"),
		AvailabilityZone: aws.String("us-east-1a"), MapPublicIpOnLaunch: aws.Bool(true),
		Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("pub-a")}},
	}}}, nil
}

func (f *fakeEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{{
		GroupId: aws.String("sg-bbbb2222"), VpcId: aws.String("vpc-11112222"), GroupName: aws.String("default"), Description: aws.String("default vpc sg"),
	}}}, nil
}

func (f *fakeEC2) DescribeKeyPairs(context.Context, *ec2.DescribeKeyPairsInput, ...func(*ec2.Options)) (*ec2.DescribeKeyPairsOutput, error) {
	return &ec2.DescribeKeyPairsOutput{KeyPairs: []ec2types.KeyPairInfo{{
		KeyName: aws.String("ops-key"), KeyPairId: aws.String("key-123"), KeyFingerprint: aws.String("ab:cd"),
	}}}, nil
}

func (f *fakeEC2) DescribeImages(_ context.Context, in *ec2.DescribeImagesInput, _ ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error) {
	if len(in.Owners) > 0 && in.Owners[0] == "099720109477" {
		return &ec2.DescribeImagesOutput{Images: []ec2types.Image{
			{ImageId: aws.String("ami-old111111"), Name: aws.String("ubuntu-noble-24.04-amd64-server-20260101"), Architecture: ec2types.ArchitectureValuesX8664, CreationDate: aws.String("2026-01-01T00:00:00Z")},
			{ImageId: aws.String("ami-new222222"), Name: aws.String("ubuntu-noble-24.04-amd64-server-20261201"), Architecture: ec2types.ArchitectureValuesX8664, CreationDate: aws.String("2026-12-01T00:00:00Z")},
		}}, nil
	}
	return &ec2.DescribeImagesOutput{}, nil
}

func (f *fakeEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{
		Instances: []ec2types.Instance{{
			InstanceId:       aws.String("i-0123456789abcdef0"),
			State:            &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
			PublicIpAddress:  aws.String("203.0.113.44"),
			PrivateIpAddress: aws.String("10.0.1.20"),
			BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{{
				Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-0123456789abcdef0")},
			}},
		}},
	}}}, nil
}

func (f *fakeEC2) StartInstances(_ context.Context, in *ec2.StartInstancesInput, _ ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error) {
	f.started = append(f.started, in.InstanceIds...)
	return &ec2.StartInstancesOutput{}, nil
}

func (f *fakeEC2) StopInstances(_ context.Context, in *ec2.StopInstancesInput, _ ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	f.stopped = append(f.stopped, in.InstanceIds...)
	return &ec2.StopInstancesOutput{}, nil
}

func (f *fakeEC2) RebootInstances(_ context.Context, in *ec2.RebootInstancesInput, _ ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error) {
	f.rebooted = append(f.rebooted, in.InstanceIds...)
	return &ec2.RebootInstancesOutput{}, nil
}

func (f *fakeEC2) DescribeSnapshots(context.Context, *ec2.DescribeSnapshotsInput, ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error) {
	now := time.Unix(1700000000, 0)
	return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{
		SnapshotId:  aws.String("snap-0123456789abcdef0"),
		VolumeId:    aws.String("vol-0123456789abcdef0"),
		State:       ec2types.SnapshotStateCompleted,
		VolumeSize:  aws.Int32(20),
		Description: aws.String("pre-upgrade"),
		StartTime:   &now,
	}}}, nil
}

func (f *fakeEC2) CreateSnapshot(context.Context, *ec2.CreateSnapshotInput, ...func(*ec2.Options)) (*ec2.CreateSnapshotOutput, error) {
	return &ec2.CreateSnapshotOutput{SnapshotId: aws.String("snap-9999999999abcdef0")}, nil
}

func (f *fakeEC2) DeleteSnapshot(_ context.Context, in *ec2.DeleteSnapshotInput, _ ...func(*ec2.Options)) (*ec2.DeleteSnapshotOutput, error) {
	f.deleted = append(f.deleted, aws.ToString(in.SnapshotId))
	return &ec2.DeleteSnapshotOutput{}, nil
}

func TestAWSClientDiscoveryAndLifecycle(t *testing.T) {
	t.Parallel()
	ec2Stub := &fakeEC2{}
	c := NewAWSClientWithAPIs("us-east-1", AWSCredentials{AccessKeyID: "AKIA1234567890123456", SecretAccessKey: "sec"}, fakeSTS{
		out: &sts.GetCallerIdentityOutput{Account: aws.String("123456789012"), Arn: aws.String("arn:aws:iam::123456789012:user/infra")},
	}, ec2Stub)

	disc, err := c.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if disc.AccountID != "123456789012" || len(disc.VPCs) != 1 || len(disc.Subnets) != 1 || len(disc.SecurityGroups) != 1 {
		t.Fatalf("unexpected discovery: %+v", disc)
	}
	if len(disc.AMIs) == 0 || disc.AMIs[0].ID != "ami-new222222" {
		t.Fatalf("expected newest AMI sorted first, got: %+v", disc.AMIs)
	}

	st, err := c.DescribeInstanceStates(context.Background(), []string{"i-0123456789abcdef0"})
	if err != nil || st["i-0123456789abcdef0"].State != "running" || st["i-0123456789abcdef0"].RootVolumeID != "vol-0123456789abcdef0" {
		t.Fatalf("unexpected DescribeInstanceStates: %+v (%v)", st, err)
	}
	if err := c.StartInstance(context.Background(), "i-0123456789abcdef0"); err != nil || len(ec2Stub.started) != 1 {
		t.Fatalf("StartInstance: %v", err)
	}
	if err := c.StopInstance(context.Background(), "i-0123456789abcdef0"); err != nil || len(ec2Stub.stopped) != 1 {
		t.Fatalf("StopInstance: %v", err)
	}
	if err := c.RebootInstance(context.Background(), "i-0123456789abcdef0"); err != nil || len(ec2Stub.rebooted) != 1 {
		t.Fatalf("RebootInstance: %v", err)
	}
	snaps, err := c.ListVolumeSnapshots(context.Background(), "vol-0123456789abcdef0")
	if err != nil || len(snaps) != 1 || snaps[0].SnapshotID != "snap-0123456789abcdef0" {
		t.Fatalf("ListVolumeSnapshots: %+v (%v)", snaps, err)
	}
	if sid, err := c.CreateVolumeSnapshot(context.Background(), "vol-0123456789abcdef0", "snap", "app-1"); err != nil || sid == "" {
		t.Fatalf("CreateVolumeSnapshot: %s (%v)", sid, err)
	}
	if err := c.DeleteSnapshot(context.Background(), "snap-0123456789abcdef0"); err != nil || len(ec2Stub.deleted) != 1 {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
}

func TestEC2ValidationRenderAndExport(t *testing.T) {
	t.Parallel()
	if _, err := CheckAWSDefaults(AWSDefaults{MaxEBSGB: 4}); err == nil {
		t.Fatal("expected MaxEBSGB 4 to fail")
	}
	def, err := CheckAWSDefaults(AWSDefaults{
		DefaultVPCID:         "vpc-11112222",
		DefaultSubnetID:      "subnet-aaaa1111",
		DefaultSGID:          "sg-bbbb2222",
		DefaultInstanceType:  "T3.Micro",
		AllowedInstanceTypes: []string{"t3.micro", "t3.small"},
		MaxEBSGB:             100,
		CostControlMode:      "warn",
		NamingPrefix:         "prod-",
		DefaultTags:          map[string]string{"Env": "prod"},
	})
	if err != nil || def.DefaultInstanceType != "t3.micro" || len(def.AllowedInstanceTypes) != 2 {
		t.Fatalf("CheckAWSDefaults unexpected: %+v (%v)", def, err)
	}

	valid, err := ValidateEC2Input(EC2Input{
		Name:         "web-1",
		InstanceType: "t3.micro",
		AMI:          "ami-0123456789abcdef0",
		SSHUser:      "ubuntu",
		VPCID:        "vpc-11112222",
		SubnetID:     "subnet-aaaa1111",
		IngressRules: []EC2IngressRule{{Port: 22, Protocol: "tcp", CIDR: "203.0.113.10/32", Description: "admin ssh"}},
		RootVolumeGB: 20,
		AllocateEIP:  true,
		Tags:         map[string]string{"Role": "web"},
	})
	if err != nil || !valid.AssociatePublicIP {
		t.Fatalf("ValidateEC2Input: %+v (%v)", valid, err)
	}

	badInputs := []EC2Input{
		{Name: "BAD NAME", InstanceType: "t3.micro", AMI: "ami-01234567", SubnetID: "subnet-01234567", ExistingSGIDs: []string{"sg-01234567"}},
		{Name: "ok-1", InstanceType: "notvalid", AMI: "ami-01234567", SubnetID: "subnet-01234567", ExistingSGIDs: []string{"sg-01234567"}},
		{Name: "ok-1", InstanceType: "t3.micro", AMI: "badami", SubnetID: "subnet-01234567", ExistingSGIDs: []string{"sg-01234567"}},
		{Name: "ok-1", InstanceType: "t3.micro", AMI: "ami-01234567", SubnetID: "subnet-01234567"},
		{Name: "ok-1", InstanceType: "t3.micro", AMI: "ami-01234567", SubnetID: "subnet-01234567", IngressRules: []EC2IngressRule{{Port: 22, Protocol: "tcp", CIDR: "0.0.0.0/0"}}},
	}
	for _, b := range badInputs {
		if _, err := ValidateEC2Input(b); err == nil {
			t.Fatalf("expected invalid EC2Input %+v to fail", b)
		}
	}

	dir := t.TempDir()
	specs := map[string]EC2Spec{
		"web-1": {
			Name: "web-1", InstanceType: "t3.micro", AMI: "ami-0123456789abcdef0", VPCID: "vpc-11112222", SubnetID: "subnet-aaaa1111",
			IngressRules: valid.IngressRules, RootVolumeGB: 20, AssociatePublicIP: true, AllocateEIP: true, Tags: valid.Tags,
		},
	}
	files, err := RenderAWS(AWSRenderInput{TargetID: 3, Region: "us-east-1", SSHPubKey: "ssh-ed25519 AAAA", Instances: specs})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files["main.tf"], `resource "aws_instance" "ec2"`) || !strings.Contains(files["provider.tf"], `region = var.aws_region`) {
		t.Fatal("missing expected AWS Terraform content")
	}
	if strings.Contains(files["main.tf"], `output "ec2_instances"`) || !strings.Contains(files["outputs.tf"], `output "ec2_instances"`) {
		t.Fatalf("expected output ec2_instances only in outputs.tf (not duplicated in main.tf)")
	}
	if err := WriteAWS(dir, files); err != nil {
		t.Fatal(err)
	}
	if rf, err := ReadAWS(dir); err != nil || len(rf) != 6 {
		t.Fatalf("ReadAWS got %d, err=%v", len(rf), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aws.auto.tfvars.json")); err != nil {
		t.Fatal(err)
	}

	hclPrev, varsPrev := RenderEC2Preview("web-1", "us-east-1", specs["web-1"])
	if !strings.Contains(hclPrev, `resource "aws_instance" "web-1"`) || !strings.Contains(varsPrev, "t3.micro") {
		t.Fatalf("unexpected EC2 preview: %s %s", hclPrev, varsPrev)
	}

	stateJSON, _ := json.Marshal(map[string]any{
		"values": map[string]any{
			"outputs": map[string]any{
				"ec2_instances": map[string]any{
					"value": map[string]any{
						"web-1": map[string]any{
							"id": "i-0123456789abcdef0", "instance_type": "t3.micro", "subnet_id": "subnet-aaaa1111", "private_ip": "10.0.1.20", "public_ip": "203.0.113.44", "root_volume_id": "vol-0123",
						},
					},
				},
			},
		},
	})
	stMap, err := ParseAWSState(stateJSON)
	if err != nil || stMap["web-1"].ID != "i-0123456789abcdef0" || stMap["web-1"].PublicIP != "203.0.113.44" {
		t.Fatalf("unexpected ParseAWSState: %+v (%v)", stMap, err)
	}

	if got := PlainSummary(&Plan{
		Changes: []Change{{Address: `aws_instance.ec2["web-1"]`, Action: "create"}},
		Summary: Summary{Add: 1},
	}); got != "1 EC2 instance will be created." {
		t.Fatalf("PlainSummary = %q", got)
	}

	zbytes, err := ExportAWSEC2Bundle("aws-prod", "us-east-1", "ssh-ed25519 AAAA", specs)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zbytes), int64(len(zbytes)))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range zr.File {
		seen[f.Name] = true
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), "AKIA") || strings.Contains(string(b), "terraform.tfstate") {
			t.Fatalf("unexpected secret/state in export %s", f.Name)
		}
	}
	for _, wantName := range []string{"README.md", "versions.tf", "provider.tf", "variables.tf", "main.tf", "outputs.tf", "terraform.tfvars.example"} {
		if !seen[wantName] {
			t.Fatalf("export zip missing %s", wantName)
		}
	}
}
