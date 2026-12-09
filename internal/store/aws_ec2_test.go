package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAWSEC2StoreAndProviderTargetGuard(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Unix(1700000000, 0)
	tgt, err := CreateProviderTarget(db, ProviderTarget{
		Kind:       "aws",
		Name:       "aws-prod",
		ConfigJSON: `{"region":"us-east-1"}`,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	e, err := CreateAWSEC2(db, AWSEC2{
		TargetID:     tgt.ID,
		Name:         "web-1",
		InstanceType: "t3.micro",
		AMI:          "ami-0123456789abcdef0",
		SSHUser:      "ubuntu",
		VPCID:        "vpc-11112222",
		SubnetID:     "subnet-aaaa1111",
		Extra: AWSEC2Extra{
			RootVolumeGB:      20,
			AssociatePublicIP: true,
			IngressRules:      []AWSEC2IngressRule{{Port: 22, Protocol: "tcp", CIDR: "203.0.113.5/32"}},
			AutoConfigure:     true,
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !e.HasPendingChange() {
		t.Fatal("expected unapplied EC2 instance to report pending change")
	}
	if _, err := CreateAWSEC2(db, AWSEC2{TargetID: tgt.ID, Name: "web-1", InstanceType: "t3.micro", AMI: "ami-1", SubnetID: "subnet-1"}, now); !errors.Is(err, ErrAWSEC2NameTaken) {
		t.Fatalf("expected ErrAWSEC2NameTaken, got %v", err)
	}

	spec := e.SpecString()
	if err := MarkAWSEC2Applied(db, e.ID, "i-0123456789abcdef0", "vol-0123456789abcdef0", "203.0.113.44", spec, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	e, _ = GetAWSEC2(db, e.ID)
	if e.HasPendingChange() || e.InstanceID != "i-0123456789abcdef0" || e.VolumeID != "vol-0123456789abcdef0" {
		t.Fatalf("unexpected applied EC2: %+v", e)
	}

	e.InstanceType = "t3.small"
	e.Extra.RootVolumeGB = 40
	if err := UpdateAWSEC2(db, e, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	edited, _ := GetAWSEC2(db, e.ID)
	if !edited.HasPendingChange() {
		t.Fatal("expected edited EC2 to report pending change")
	}
	if err := RevertAWSEC2(db, e.ID, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	reverted, _ := GetAWSEC2(db, e.ID)
	if reverted.InstanceType != "t3.micro" || reverted.Extra.RootVolumeGB != 20 || reverted.HasPendingChange() {
		t.Fatalf("expected RevertAWSEC2 to restore prior spec, got %+v", reverted)
	}

	if err := SetAWSEC2PendingDelete(db, e.ID, true); err != nil {
		t.Fatal(err)
	}
	counts, err := CountAWSEC2ByTarget(db)
	if err != nil || counts[tgt.ID] != 1 {
		t.Fatalf("expected EC2 count 1, got %v (%v)", counts, err)
	}
	if _, err := DeleteProviderTarget(db, tgt.ID); !errors.Is(err, ErrProviderTargetInUse) {
		t.Fatalf("expected ErrProviderTargetInUse while EC2 exists, got %v", err)
	}

	if err := DeleteAWSEC2(db, e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := DeleteProviderTarget(db, tgt.ID); err != nil {
		t.Fatalf("expected DeleteProviderTarget to succeed: %v", err)
	}
}
