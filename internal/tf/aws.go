package tf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AWS discovery, EC2 runtime lifecycle (modular aws-sdk-go-v2), and Guided
// EC2 Terraform workspace generation for OD-49 Stage 12.

var (
	awsVPCIDRe        = regexp.MustCompile(`^vpc-[A-Za-z0-9]{8,32}$`)
	awsSubnetIDRe     = regexp.MustCompile(`^subnet-[A-Za-z0-9]{8,32}$`)
	awsSGIDRe         = regexp.MustCompile(`^sg-[A-Za-z0-9]{8,32}$`)
	awsAMIIDRe        = regexp.MustCompile(`^ami-[A-Za-z0-9]{8,32}$`)
	awsInstanceTypeRe = regexp.MustCompile(`^[a-z][a-z0-9-]*\.[a-z0-9]+$`)
	awsInstanceIDRe   = regexp.MustCompile(`^i-[A-Za-z0-9]{8,32}$`)
	awsVolumeIDRe     = regexp.MustCompile(`^vol-[A-Za-z0-9]{8,32}$`)
	awsSnapshotIDRe   = regexp.MustCompile(`^snap-[A-Za-z0-9]{8,32}$`)
	awsEC2NameRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// stsAPI and ec2API wrap the modular aws-sdk-go-v2 clients for unit/web testing.
type STSAPI interface {
	GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type EC2API interface {
	DescribeVpcs(ctx context.Context, params *ec2.DescribeVpcsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	DescribeSubnets(ctx context.Context, params *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeSecurityGroups(ctx context.Context, params *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeKeyPairs(ctx context.Context, params *ec2.DescribeKeyPairsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeKeyPairsOutput, error)
	DescribeImages(ctx context.Context, params *ec2.DescribeImagesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error)
	DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	StartInstances(ctx context.Context, params *ec2.StartInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error)
	StopInstances(ctx context.Context, params *ec2.StopInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error)
	RebootInstances(ctx context.Context, params *ec2.RebootInstancesInput, optFns ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error)
	DescribeSnapshots(ctx context.Context, params *ec2.DescribeSnapshotsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error)
	CreateSnapshot(ctx context.Context, params *ec2.CreateSnapshotInput, optFns ...func(*ec2.Options)) (*ec2.CreateSnapshotOutput, error)
	DeleteSnapshot(ctx context.Context, params *ec2.DeleteSnapshotInput, optFns ...func(*ec2.Options)) (*ec2.DeleteSnapshotOutput, error)
}

type AWSClient struct {
	region string
	creds  AWSCredentials
	sts    STSAPI
	ec2    EC2API
}

func NewAWSClient(ctx context.Context, creds AWSCredentials, region string) (*AWSClient, error) {
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken,
		)),
	)
	if err != nil {
		return nil, fmt.Errorf("configure AWS SDK client: %s", scrubAWSCredentials(err.Error(), creds))
	}
	return &AWSClient{
		region: region,
		creds:  creds,
		sts:    sts.NewFromConfig(cfg),
		ec2:    ec2.NewFromConfig(cfg),
	}, nil
}

func NewAWSClientWithAPIs(region string, creds AWSCredentials, stsClient STSAPI, ec2Client EC2API) *AWSClient {
	return &AWSClient{region: region, creds: creds, sts: stsClient, ec2: ec2Client}
}

func scrubAWSCredentials(text string, creds AWSCredentials) string {
	for _, s := range []string{creds.SecretAccessKey, creds.SessionToken, creds.AccessKeyID} {
		if s != "" {
			text = strings.ReplaceAll(text, s, "…")
		}
	}
	return text
}

type AWSVPC struct {
	ID        string `json:"id"`
	CIDR      string `json:"cidr"`
	Name      string `json:"name,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

type AWSSubnet struct {
	ID             string `json:"id"`
	VPCID          string `json:"vpc_id"`
	CIDR           string `json:"cidr"`
	AZ             string `json:"az"`
	Name           string `json:"name,omitempty"`
	PublicOnLaunch bool   `json:"public_on_launch,omitempty"`
}

type AWSSecurityGroup struct {
	ID          string `json:"id"`
	VPCID       string `json:"vpc_id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type AWSKeyPair struct {
	Name        string `json:"name"`
	KeyPairID   string `json:"key_pair_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type AWSAMI struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	OSLabel      string `json:"os_label"`
	SSHUser      string `json:"ssh_user"`
	Arch         string `json:"arch"`
	CreationDate string `json:"creation_date,omitempty"`
}

type AWSDiscovery struct {
	CheckedAt      int64              `json:"checked_at"`
	AccountID      string             `json:"account_id"`
	IAMARN         string             `json:"iam_arn"`
	Region         string             `json:"region"`
	VPCs           []AWSVPC           `json:"vpcs"`
	Subnets        []AWSSubnet        `json:"subnets"`
	SecurityGroups []AWSSecurityGroup `json:"security_groups"`
	KeyPairs       []AWSKeyPair       `json:"key_pairs"`
	AMIs           []AWSAMI           `json:"amis"`
}

type AWSDefaults struct {
	DefaultVPCID         string            `json:"default_vpc_id,omitempty"`
	DefaultSubnetID      string            `json:"default_subnet_id,omitempty"`
	DefaultSGID          string            `json:"default_sg_id,omitempty"`
	DefaultInstanceType  string            `json:"default_instance_type,omitempty"`
	AllowedInstanceTypes []string          `json:"allowed_instance_types,omitempty"`
	MaxEBSGB             int               `json:"max_ebs_gb,omitempty"`
	CostControlMode      string            `json:"cost_control_mode,omitempty"` // "warn" | "block"
	NamingPrefix         string            `json:"naming_prefix,omitempty"`
	DefaultTags          map[string]string `json:"default_tags,omitempty"`
}

func CheckAWSDefaults(d AWSDefaults) (AWSDefaults, error) {
	var out AWSDefaults
	if v := strings.TrimSpace(d.DefaultVPCID); v != "" {
		if !awsVPCIDRe.MatchString(v) {
			return out, CheckError("Default VPC ID must look like vpc-0123456789abcdef0.")
		}
		out.DefaultVPCID = v
	}
	if s := strings.TrimSpace(d.DefaultSubnetID); s != "" {
		if !awsSubnetIDRe.MatchString(s) {
			return out, CheckError("Default Subnet ID must look like subnet-0123456789abcdef0.")
		}
		out.DefaultSubnetID = s
	}
	if sg := strings.TrimSpace(d.DefaultSGID); sg != "" {
		if !awsSGIDRe.MatchString(sg) {
			return out, CheckError("Default Security Group ID must look like sg-0123456789abcdef0.")
		}
		out.DefaultSGID = sg
	}
	if it := strings.ToLower(strings.TrimSpace(d.DefaultInstanceType)); it != "" {
		if !awsInstanceTypeRe.MatchString(it) {
			return out, CheckError("Enter a valid AWS instance type (for example t3.micro).")
		}
		out.DefaultInstanceType = it
	}
	if len(d.AllowedInstanceTypes) > 0 {
		seen := map[string]bool{}
		for _, raw := range d.AllowedInstanceTypes {
			it := strings.ToLower(strings.TrimSpace(raw))
			if it == "" {
				continue
			}
			if !awsInstanceTypeRe.MatchString(it) {
				return out, CheckError(fmt.Sprintf("Invalid instance type %q in allowlist.", raw))
			}
			if !seen[it] {
				seen[it] = true
				out.AllowedInstanceTypes = append(out.AllowedInstanceTypes, it)
			}
		}
	}
	if d.MaxEBSGB != 0 {
		if d.MaxEBSGB < 8 || d.MaxEBSGB > 16384 {
			return out, CheckError("Max root EBS size must be between 8 and 16384 GB.")
		}
		out.MaxEBSGB = d.MaxEBSGB
	}
	mode := strings.ToLower(strings.TrimSpace(d.CostControlMode))
	if mode != "" && mode != "warn" && mode != "block" {
		return out, CheckError("Cost control mode must be warn or block.")
	}
	out.CostControlMode = mode
	if p := strings.ToLower(strings.TrimSpace(d.NamingPrefix)); p != "" {
		if err := CheckMachineName(strings.TrimSuffix(p, "-")); err != nil {
			return out, CheckError("Naming prefix must use lowercase letters, digits, or hyphens.")
		}
		out.NamingPrefix = p
	}
	cleanTags, err := CheckAWSTags(d.DefaultTags)
	if err != nil {
		return out, err
	}
	if len(cleanTags) > 0 {
		out.DefaultTags = cleanTags
	}
	return out, nil
}

func CheckAWSTags(tags map[string]string) (map[string]string, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	if len(tags) > 25 {
		return nil, CheckError("At most 25 AWS tags are supported per instance or target.")
	}
	out := map[string]string{}
	for rawK, rawV := range tags {
		k := strings.TrimSpace(rawK)
		v := strings.TrimSpace(rawV)
		if k == "" {
			continue
		}
		if len(k) > 128 || len(v) > 256 || strings.ContainsAny(k+v, "\r\n\x00") {
			return nil, CheckError("AWS tag keys and values must be single-line strings within AWS length limits.")
		}
		if strings.EqualFold(k, "Name") {
			return nil, CheckError(`Tag key "Name" is managed automatically from the instance name.`)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func awsNameTag(tags []ec2types.Tag) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == "Name" {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

type officialAMIQuery struct {
	OSLabel string
	SSHUser string
	Owner   string
	Pattern string
}

var officialAMIQueries = []officialAMIQuery{
	{OSLabel: "Ubuntu 24.04 LTS", SSHUser: "ubuntu", Owner: "099720109477", Pattern: "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"},
	{OSLabel: "Ubuntu 22.04 LTS", SSHUser: "ubuntu", Owner: "099720109477", Pattern: "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"},
	{OSLabel: "Debian 12", SSHUser: "admin", Owner: "136693071363", Pattern: "debian-12-amd64-*"},
	{OSLabel: "Amazon Linux 2023", SSHUser: "ec2-user", Owner: "137112412989", Pattern: "al2023-ami-2023.*-kernel-6.1-x86_64"},
}

func GuessAWSSSHUser(amiName string) string {
	low := strings.ToLower(amiName)
	switch {
	case strings.Contains(low, "ubuntu"):
		return "ubuntu"
	case strings.Contains(low, "debian"):
		return "admin"
	case strings.Contains(low, "al2023"), strings.Contains(low, "amzn"), strings.Contains(low, "amazon"):
		return "ec2-user"
	default:
		return "ubuntu"
	}
}

func (c *AWSClient) Discover(ctx context.Context) (AWSDiscovery, error) {
	idOut, err := c.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return AWSDiscovery{}, fmt.Errorf("AWS STS GetCallerIdentity failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	disc := AWSDiscovery{
		CheckedAt:      time.Now().Unix(),
		AccountID:      aws.ToString(idOut.Account),
		IAMARN:         aws.ToString(idOut.Arn),
		Region:         c.region,
		VPCs:           []AWSVPC{},
		Subnets:        []AWSSubnet{},
		SecurityGroups: []AWSSecurityGroup{},
		KeyPairs:       []AWSKeyPair{},
		AMIs:           []AWSAMI{},
	}

	var nextToken *string
	for page := 0; page < 10; page++ {
		out, err := c.ec2.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{NextToken: nextToken})
		if err != nil {
			return AWSDiscovery{}, fmt.Errorf("AWS DescribeVpcs failed: %s", scrubAWSCredentials(err.Error(), c.creds))
		}
		for _, v := range out.Vpcs {
			disc.VPCs = append(disc.VPCs, AWSVPC{
				ID:        aws.ToString(v.VpcId),
				CIDR:      aws.ToString(v.CidrBlock),
				Name:      awsNameTag(v.Tags),
				IsDefault: aws.ToBool(v.IsDefault),
			})
		}
		if out.NextToken == nil || aws.ToString(out.NextToken) == "" {
			break
		}
		nextToken = out.NextToken
	}
	sort.Slice(disc.VPCs, func(i, j int) bool { return disc.VPCs[i].ID < disc.VPCs[j].ID })

	nextToken = nil
	for page := 0; page < 10; page++ {
		out, err := c.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{NextToken: nextToken})
		if err != nil {
			return AWSDiscovery{}, fmt.Errorf("AWS DescribeSubnets failed: %s", scrubAWSCredentials(err.Error(), c.creds))
		}
		for _, sn := range out.Subnets {
			disc.Subnets = append(disc.Subnets, AWSSubnet{
				ID:             aws.ToString(sn.SubnetId),
				VPCID:          aws.ToString(sn.VpcId),
				CIDR:           aws.ToString(sn.CidrBlock),
				AZ:             aws.ToString(sn.AvailabilityZone),
				Name:           awsNameTag(sn.Tags),
				PublicOnLaunch: aws.ToBool(sn.MapPublicIpOnLaunch),
			})
		}
		if out.NextToken == nil || aws.ToString(out.NextToken) == "" {
			break
		}
		nextToken = out.NextToken
	}
	sort.Slice(disc.Subnets, func(i, j int) bool { return disc.Subnets[i].ID < disc.Subnets[j].ID })

	nextToken = nil
	for page := 0; page < 10; page++ {
		out, err := c.ec2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{NextToken: nextToken})
		if err != nil {
			return AWSDiscovery{}, fmt.Errorf("AWS DescribeSecurityGroups failed: %s", scrubAWSCredentials(err.Error(), c.creds))
		}
		for _, sg := range out.SecurityGroups {
			disc.SecurityGroups = append(disc.SecurityGroups, AWSSecurityGroup{
				ID:          aws.ToString(sg.GroupId),
				VPCID:       aws.ToString(sg.VpcId),
				Name:        aws.ToString(sg.GroupName),
				Description: aws.ToString(sg.Description),
			})
		}
		if out.NextToken == nil || aws.ToString(out.NextToken) == "" {
			break
		}
		nextToken = out.NextToken
	}
	sort.Slice(disc.SecurityGroups, func(i, j int) bool { return disc.SecurityGroups[i].Name < disc.SecurityGroups[j].Name })

	if kpOut, err := c.ec2.DescribeKeyPairs(ctx, &ec2.DescribeKeyPairsInput{}); err == nil {
		for _, kp := range kpOut.KeyPairs {
			disc.KeyPairs = append(disc.KeyPairs, AWSKeyPair{
				Name:        aws.ToString(kp.KeyName),
				KeyPairID:   aws.ToString(kp.KeyPairId),
				Fingerprint: aws.ToString(kp.KeyFingerprint),
			})
		}
		sort.Slice(disc.KeyPairs, func(i, j int) bool { return disc.KeyPairs[i].Name < disc.KeyPairs[j].Name })
	}

	for _, q := range officialAMIQueries {
		out, err := c.ec2.DescribeImages(ctx, &ec2.DescribeImagesInput{
			Owners: []string{q.Owner},
			Filters: []ec2types.Filter{
				{Name: aws.String("name"), Values: []string{q.Pattern}},
				{Name: aws.String("state"), Values: []string{"available"}},
				{Name: aws.String("architecture"), Values: []string{"x86_64"}},
			},
		})
		if err != nil || len(out.Images) == 0 {
			continue
		}
		imgs := out.Images
		sort.Slice(imgs, func(i, j int) bool {
			return aws.ToString(imgs[i].CreationDate) > aws.ToString(imgs[j].CreationDate)
		})
		top := imgs[0]
		disc.AMIs = append(disc.AMIs, AWSAMI{
			ID:           aws.ToString(top.ImageId),
			Name:         aws.ToString(top.Name),
			OSLabel:      q.OSLabel,
			SSHUser:      q.SSHUser,
			Arch:         string(top.Architecture),
			CreationDate: aws.ToString(top.CreationDate),
		})
	}
	return disc, nil
}

type EC2LiveState struct {
	InstanceID   string `json:"instance_id"`
	State        string `json:"state"` // running, stopped, pending, stopping, terminated
	PublicIP     string `json:"public_ip,omitempty"`
	PrivateIP    string `json:"private_ip,omitempty"`
	RootVolumeID string `json:"root_volume_id,omitempty"`
}

func (c *AWSClient) DescribeInstanceStates(ctx context.Context, ids []string) (map[string]EC2LiveState, error) {
	out := map[string]EC2LiveState{}
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		if awsInstanceIDRe.MatchString(id) {
			clean = append(clean, id)
		}
	}
	if len(clean) == 0 {
		return out, nil
	}
	res, err := c.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: clean})
	if err != nil {
		return nil, fmt.Errorf("AWS DescribeInstances failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	for _, r := range res.Reservations {
		for _, inst := range r.Instances {
			id := aws.ToString(inst.InstanceId)
			st := ""
			if inst.State != nil {
				st = string(inst.State.Name)
			}
			volID := ""
			for _, bdm := range inst.BlockDeviceMappings {
				if bdm.Ebs != nil && aws.ToString(bdm.Ebs.VolumeId) != "" {
					volID = aws.ToString(bdm.Ebs.VolumeId)
					break
				}
			}
			out[id] = EC2LiveState{
				InstanceID:   id,
				State:        st,
				PublicIP:     aws.ToString(inst.PublicIpAddress),
				PrivateIP:    aws.ToString(inst.PrivateIpAddress),
				RootVolumeID: volID,
			}
		}
	}
	return out, nil
}

func (c *AWSClient) StartInstance(ctx context.Context, instanceID string) error {
	if !awsInstanceIDRe.MatchString(instanceID) {
		return CheckError("Invalid EC2 instance ID.")
	}
	_, err := c.ec2.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{instanceID}})
	if err != nil {
		return fmt.Errorf("AWS StartInstances failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	return nil
}

func (c *AWSClient) StopInstance(ctx context.Context, instanceID string) error {
	if !awsInstanceIDRe.MatchString(instanceID) {
		return CheckError("Invalid EC2 instance ID.")
	}
	_, err := c.ec2.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{instanceID}})
	if err != nil {
		return fmt.Errorf("AWS StopInstances failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	return nil
}

func (c *AWSClient) RebootInstance(ctx context.Context, instanceID string) error {
	if !awsInstanceIDRe.MatchString(instanceID) {
		return CheckError("Invalid EC2 instance ID.")
	}
	_, err := c.ec2.RebootInstances(ctx, &ec2.RebootInstancesInput{InstanceIds: []string{instanceID}})
	if err != nil {
		return fmt.Errorf("AWS RebootInstances failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	return nil
}

type EBSSnapshotInfo struct {
	SnapshotID  string `json:"snapshot_id"`
	VolumeID    string `json:"volume_id"`
	State       string `json:"state"`
	VolumeSize  int32  `json:"volume_size"`
	Description string `json:"description"`
	StartTime   int64  `json:"start_time"`
}

func (c *AWSClient) ListVolumeSnapshots(ctx context.Context, volumeID string) ([]EBSSnapshotInfo, error) {
	if !awsVolumeIDRe.MatchString(volumeID) {
		return nil, CheckError("Invalid EBS volume ID.")
	}
	res, err := c.ec2.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{
		OwnerIds: []string{"self"},
		Filters: []ec2types.Filter{
			{Name: aws.String("volume-id"), Values: []string{volumeID}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("AWS DescribeSnapshots failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	out := make([]EBSSnapshotInfo, 0, len(res.Snapshots))
	for _, s := range res.Snapshots {
		var ts int64
		if s.StartTime != nil {
			ts = s.StartTime.Unix()
		}
		out = append(out, EBSSnapshotInfo{
			SnapshotID:  aws.ToString(s.SnapshotId),
			VolumeID:    aws.ToString(s.VolumeId),
			State:       string(s.State),
			VolumeSize:  aws.ToInt32(s.VolumeSize),
			Description: aws.ToString(s.Description),
			StartTime:   ts,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartTime > out[j].StartTime })
	return out, nil
}

func (c *AWSClient) CreateVolumeSnapshot(ctx context.Context, volumeID, description, ec2Name string) (string, error) {
	if !awsVolumeIDRe.MatchString(volumeID) {
		return "", CheckError("Invalid EBS volume ID.")
	}
	desc := strings.TrimSpace(description)
	if desc == "" {
		desc = "infra-node backup of " + ec2Name
	}
	if len(desc) > 255 {
		desc = desc[:255]
	}
	in := &ec2.CreateSnapshotInput{
		VolumeId:    aws.String(volumeID),
		Description: aws.String(desc),
	}
	if ec2Name != "" {
		in.TagSpecifications = []ec2types.TagSpecification{{
			ResourceType: ec2types.ResourceTypeSnapshot,
			Tags: []ec2types.Tag{
				{Key: aws.String("Name"), Value: aws.String(ec2Name + "-snap")},
				{Key: aws.String("ManagedBy"), Value: aws.String("infra-node")},
			},
		}}
	}
	res, err := c.ec2.CreateSnapshot(ctx, in)
	if err != nil {
		return "", fmt.Errorf("AWS CreateSnapshot failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	return aws.ToString(res.SnapshotId), nil
}

func (c *AWSClient) DeleteSnapshot(ctx context.Context, snapshotID string) error {
	if !awsSnapshotIDRe.MatchString(snapshotID) {
		return CheckError("Invalid EBS snapshot ID.")
	}
	if _, err := c.ec2.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: aws.String(snapshotID)}); err != nil {
		return fmt.Errorf("AWS DeleteSnapshot failed: %s", scrubAWSCredentials(err.Error(), c.creds))
	}
	return nil
}

// ------------------------------------------------------------------ Guided EC2 Validation

type EC2IngressRule struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"` // tcp | udp
	CIDR        string `json:"cidr"`
	Description string `json:"description,omitempty"`
}

type EC2Input struct {
	Name              string
	InstanceType      string
	AMI               string
	SSHUser           string
	VPCID             string
	SubnetID          string
	ExistingSGIDs     []string
	IngressRules      []EC2IngressRule
	RootVolumeGB      int
	AssociatePublicIP bool
	AllocateEIP       bool
	Tags              map[string]string
}

func ValidateEC2Input(in EC2Input) (EC2Input, error) {
	out := EC2Input{
		Name:              strings.ToLower(strings.TrimSpace(in.Name)),
		InstanceType:      strings.ToLower(strings.TrimSpace(in.InstanceType)),
		AMI:               strings.TrimSpace(in.AMI),
		SSHUser:           strings.TrimSpace(in.SSHUser),
		VPCID:             strings.TrimSpace(in.VPCID),
		SubnetID:          strings.TrimSpace(in.SubnetID),
		RootVolumeGB:      in.RootVolumeGB,
		AssociatePublicIP: in.AssociatePublicIP || in.AllocateEIP,
		AllocateEIP:       in.AllocateEIP,
	}
	if !awsEC2NameRe.MatchString(out.Name) {
		return out, CheckError("EC2 instance name must use lowercase letters, digits, or hyphens (1–63 characters).")
	}
	if !awsInstanceTypeRe.MatchString(out.InstanceType) {
		return out, CheckError("Enter a valid AWS instance type (for example t3.micro).")
	}
	if !awsAMIIDRe.MatchString(out.AMI) {
		return out, CheckError("Pick a valid AMI ID (ami-...).")
	}
	if out.SSHUser == "" {
		out.SSHUser = "ubuntu"
	}
	if err := CheckIdent(out.SSHUser, "SSH username"); err != nil {
		return out, err
	}
	if out.VPCID != "" && !awsVPCIDRe.MatchString(out.VPCID) {
		return out, CheckError("VPC ID must look like vpc-0123456789abcdef0.")
	}
	if !awsSubnetIDRe.MatchString(out.SubnetID) {
		return out, CheckError("Pick a valid Subnet ID (subnet-...).")
	}
	if out.RootVolumeGB == 0 {
		out.RootVolumeGB = 20
	}
	if out.RootVolumeGB < 8 || out.RootVolumeGB > 16384 {
		return out, CheckError("Root EBS volume size must be between 8 and 16384 GB.")
	}

	seenSG := map[string]bool{}
	for _, rawSG := range in.ExistingSGIDs {
		sg := strings.TrimSpace(rawSG)
		if sg == "" {
			continue
		}
		if !awsSGIDRe.MatchString(sg) {
			return out, CheckError(fmt.Sprintf("Invalid security group ID %q.", rawSG))
		}
		if !seenSG[sg] {
			seenSG[sg] = true
			out.ExistingSGIDs = append(out.ExistingSGIDs, sg)
		}
	}

	if len(in.IngressRules) > 20 {
		return out, CheckError("At most 20 ingress rules are supported per EC2 instance.")
	}
	for _, r := range in.IngressRules {
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "udp" {
			return out, CheckError("Ingress rule protocol must be tcp or udp.")
		}
		if r.Port < 1 || r.Port > 65535 {
			return out, CheckError("Ingress port must be between 1 and 65535.")
		}
		cidr := strings.TrimSpace(r.CIDR)
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return out, CheckError(fmt.Sprintf("Ingress CIDR %q is invalid (for example 203.0.113.5/32).", cidr))
		}
		desc := strings.TrimSpace(r.Description)
		if len(desc) > 120 || strings.ContainsAny(desc, "\r\n\x00") {
			return out, CheckError("Ingress rule description must be a single line under 120 characters.")
		}
		out.IngressRules = append(out.IngressRules, EC2IngressRule{
			Port:        r.Port,
			Protocol:    proto,
			CIDR:        cidr,
			Description: desc,
		})
	}
	if len(out.IngressRules) > 0 && out.VPCID == "" {
		return out, CheckError("Select a VPC when creating Security Group ingress rules.")
	}
	if len(out.ExistingSGIDs) == 0 && len(out.IngressRules) == 0 {
		return out, CheckError("Select at least one existing Security Group or add an ingress rule (such as SSH port 22).")
	}
	cleanTags, err := CheckAWSTags(in.Tags)
	if err != nil {
		return out, err
	}
	out.Tags = cleanTags
	return out, nil
}

// ------------------------------------------------------------------ Guided EC2 Terraform Generator

type EC2Spec struct {
	Name              string            `json:"name"`
	InstanceType      string            `json:"instance_type"`
	AMI               string            `json:"ami"`
	VPCID             string            `json:"vpc_id,omitempty"`
	SubnetID          string            `json:"subnet_id"`
	ExistingSGIDs     []string          `json:"existing_sg_ids"`
	IngressRules      []EC2IngressRule  `json:"ingress_rules"`
	RootVolumeGB      int               `json:"root_volume_gb"`
	AssociatePublicIP bool              `json:"associate_public_ip"`
	AllocateEIP       bool              `json:"allocate_eip"`
	Tags              map[string]string `json:"tags"`
}

var awsManagedFiles = []string{"versions.tf", "provider.tf", "variables.tf", "main.tf", "outputs.tf", "aws.auto.tfvars.json"}

func AWSWorkspaceDir(dataDir string, targetID int64) string {
	return filepath.Join(dataDir, "terraform", "aws", strconv.FormatInt(targetID, 10))
}

const awsEC2VarsHCL = `variable "ec2_key_name" {
  type = string
}

variable "ec2_instances" {
  type = map(object({
    name                = string
    instance_type       = string
    ami                 = string
    vpc_id              = optional(string)
    subnet_id           = string
    existing_sg_ids     = list(string)
    ingress_rules = list(object({
      port        = number
      protocol    = string
      cidr        = string
      description = optional(string)
    }))
    root_volume_gb      = number
    associate_public_ip = bool
    allocate_eip        = bool
    tags                = map(string)
  }))
  default = {}
}
`

const awsEC2ResourceHCL = `resource "aws_key_pair" "infra_node" {
  key_name   = var.ec2_key_name
  public_key = var.ssh_public_key
}

resource "aws_security_group" "ec2" {
  for_each = { for k, v in var.ec2_instances : k => v if length(v.ingress_rules) > 0 && coalesce(v.vpc_id, "") != "" }

  name        = "infra-node-${each.value.name}"
  description = "Managed by infra-node for ${each.value.name}"
  vpc_id      = each.value.vpc_id

  dynamic "ingress" {
    for_each = each.value.ingress_rules
    content {
      from_port        = ingress.value.port
      to_port          = ingress.value.port
      protocol         = ingress.value.protocol
      cidr_blocks      = strcontains(ingress.value.cidr, ":") ? null : [ingress.value.cidr]
      ipv6_cidr_blocks = strcontains(ingress.value.cidr, ":") ? [ingress.value.cidr] : null
      description      = ingress.value.description
    }
  }

  egress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }

  tags = merge(each.value.tags, {
    Name      = "infra-node-${each.value.name}-sg"
    ManagedBy = "infra-node"
  })
}

resource "aws_instance" "ec2" {
  for_each = var.ec2_instances

  ami                         = each.value.ami
  instance_type               = each.value.instance_type
  subnet_id                   = each.value.subnet_id
  associate_public_ip_address = each.value.associate_public_ip
  key_name                    = aws_key_pair.infra_node.key_name
  vpc_security_group_ids = concat(
    each.value.existing_sg_ids,
    contains(keys(aws_security_group.ec2), each.key) ? [aws_security_group.ec2[each.key].id] : []
  )

  root_block_device {
    volume_size = each.value.root_volume_gb
    volume_type = "gp3"
    encrypted   = true
  }

  tags = merge(each.value.tags, {
    Name      = each.value.name
    ManagedBy = "infra-node"
  })
}

resource "aws_eip" "ec2" {
  for_each = { for k, v in var.ec2_instances : k => v if v.allocate_eip }

  domain   = "vpc"
  instance = aws_instance.ec2[each.key].id

  tags = merge(each.value.tags, {
    Name      = "${each.value.name}-eip"
    ManagedBy = "infra-node"
  })
}
`

const awsEC2OutputsHCL = `output "ec2_instances" {
  value = {
    for k, inst in aws_instance.ec2 : k => {
      id             = inst.id
      instance_type  = inst.instance_type
      subnet_id      = inst.subnet_id
      private_ip     = inst.private_ip
      public_ip      = try(aws_eip.ec2[k].public_ip, inst.public_ip, "")
      root_volume_id = try(inst.root_block_device[0].volume_id, "")
    }
  }
}
`

const awsEC2MainTF = "# Generated by infra-node. Do not edit by hand.\n\n" + awsEC2ResourceHCL + "\n" + awsEC2OutputsHCL

type AWSRenderInput struct {
	TargetID  int64
	Region    string
	SSHPubKey string
	Instances map[string]EC2Spec
}

func RenderAWS(in AWSRenderInput) (map[string]string, error) {
	insts := in.Instances
	if insts == nil {
		insts = map[string]EC2Spec{}
	}
	for k, sp := range insts {
		if sp.ExistingSGIDs == nil {
			sp.ExistingSGIDs = []string{}
		}
		if sp.IngressRules == nil {
			sp.IngressRules = []EC2IngressRule{}
		}
		if sp.Tags == nil {
			sp.Tags = map[string]string{}
		}
		insts[k] = sp
	}
	keyName := fmt.Sprintf("infra-node-%d", in.TargetID)
	if in.TargetID <= 0 {
		keyName = "infra-node-key"
	}
	rawVars, err := json.MarshalIndent(map[string]any{
		"aws_region":     in.Region,
		"ssh_public_key": strings.TrimSpace(in.SSHPubKey),
		"ec2_key_name":   keyName,
		"ec2_instances":  insts,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode aws.auto.tfvars.json: %w", err)
	}
	return map[string]string{
		"versions.tf":          awsVersionsTF,
		"provider.tf":          awsProviderTF,
		"variables.tf":         "# Generated by infra-node. Do not edit by hand.\n\n" + awsEC2VarsHCL,
		"main.tf":              awsEC2MainTF,
		"outputs.tf":           "# Generated by infra-node. Do not edit by hand.\n\n" + awsEC2OutputsHCL,
		"aws.auto.tfvars.json": string(append(rawVars, '\n')),
	}, nil
}

func WriteAWS(dir string, files map[string]string) error {
	for _, name := range awsManagedFiles {
		if content, ok := files[name]; ok {
			if err := writePrivate(filepath.Join(dir, name), []byte(content)); err != nil {
				return fmt.Errorf("write %s: %w", name, err)
			}
		}
	}
	return nil
}

func ReadAWS(dir string) ([][2]string, error) {
	var out [][2]string
	for _, name := range awsManagedFiles {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- name is from fixed awsManagedFiles allowlist
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		out = append(out, [2]string{name, string(data)})
	}
	return out, nil
}

type StateEC2Instance struct {
	Name         string
	ID           string
	InstanceType string
	SubnetID     string
	PrivateIP    string
	PublicIP     string
	RootVolumeID string
}

func ParseAWSState(data []byte) (map[string]StateEC2Instance, error) {
	out := map[string]StateEC2Instance{}
	if len(strings.TrimSpace(string(data))) == 0 {
		return out, nil
	}
	var doc struct {
		Values *struct {
			Outputs map[string]struct {
				Value map[string]struct {
					ID           string `json:"id"`
					InstanceType string `json:"instance_type"`
					SubnetID     string `json:"subnet_id"`
					PrivateIP    string `json:"private_ip"`
					PublicIP     string `json:"public_ip"`
					RootVolumeID string `json:"root_volume_id"`
				} `json:"value"`
			} `json:"outputs"`
		} `json:"values"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("cannot read AWS EC2 terraform state JSON: %w", err)
	}
	if doc.Values == nil {
		return out, nil
	}
	for k, v := range doc.Values.Outputs["ec2_instances"].Value {
		out[k] = StateEC2Instance{
			Name:         k,
			ID:           v.ID,
			InstanceType: v.InstanceType,
			SubnetID:     v.SubnetID,
			PrivateIP:    v.PrivateIP,
			PublicIP:     v.PublicIP,
			RootVolumeID: v.RootVolumeID,
		}
	}
	return out, nil
}

func RenderEC2Preview(name string, region string, spec EC2Spec) (hcl string, tfvars string) {
	if name == "" {
		name = "ec2-1"
	}
	var b strings.Builder
	if len(spec.IngressRules) > 0 && spec.VPCID != "" {
		fmt.Fprintf(&b, "resource \"aws_security_group\" %q {\n", name)
		fmt.Fprintf(&b, "  name   = %s\n", strconv.Quote("infra-node-"+name))
		fmt.Fprintf(&b, "  vpc_id = %s\n", strconv.Quote(spec.VPCID))
		for _, r := range spec.IngressRules {
			b.WriteString("  ingress {\n")
			fmt.Fprintf(&b, "    from_port   = %d\n", r.Port)
			fmt.Fprintf(&b, "    to_port     = %d\n", r.Port)
			fmt.Fprintf(&b, "    protocol    = %s\n", strconv.Quote(r.Protocol))
			fmt.Fprintf(&b, "    cidr_blocks = [%s]\n", strconv.Quote(r.CIDR))
			if r.Description != "" {
				fmt.Fprintf(&b, "    description = %s\n", strconv.Quote(r.Description))
			}
			b.WriteString("  }\n")
		}
		b.WriteString("}\n\n")
	}
	fmt.Fprintf(&b, "resource \"aws_instance\" %q {\n", name)
	fmt.Fprintf(&b, "  ami                         = %s\n", strconv.Quote(spec.AMI))
	fmt.Fprintf(&b, "  instance_type               = %s\n", strconv.Quote(spec.InstanceType))
	fmt.Fprintf(&b, "  subnet_id                   = %s\n", strconv.Quote(spec.SubnetID))
	fmt.Fprintf(&b, "  associate_public_ip_address = %t\n", spec.AssociatePublicIP || spec.AllocateEIP)
	b.WriteString("  key_name                    = aws_key_pair.infra_node.key_name\n")
	b.WriteString("  root_block_device {\n")
	fmt.Fprintf(&b, "    volume_size = %d\n", spec.RootVolumeGB)
	b.WriteString("    volume_type = \"gp3\"\n")
	b.WriteString("    encrypted   = true\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	if spec.AllocateEIP {
		fmt.Fprintf(&b, "\nresource \"aws_eip\" %q {\n", name)
		b.WriteString("  domain   = \"vpc\"\n")
		fmt.Fprintf(&b, "  instance = aws_instance.%s.id\n", name)
		b.WriteString("}\n")
	}
	rawVars, _ := json.MarshalIndent(map[string]any{
		"aws_region":    region,
		"ec2_instances": map[string]EC2Spec{name: spec},
	}, "", "  ")
	return FormatHCL(b.String()), string(rawVars)
}

func ExportAWSEC2Bundle(targetName, region, sshPubKey string, instances map[string]EC2Spec) ([]byte, error) {
	rendered, err := RenderAWS(AWSRenderInput{
		TargetID:  1,
		Region:    region,
		SSHPubKey: sshPubKey,
		Instances: instances,
	})
	if err != nil {
		return nil, err
	}
	readme := fmt.Sprintf("# %s — AWS EC2 Terraform Export\n\nStandalone Terraform project exported from `infra-node` using `hashicorp/aws` (`%s`) in region `%s`.\n\nNo AWS access keys or Terraform state files are included.\n\n## Usage\n\n```sh\nexport AWS_ACCESS_KEY_ID=\"CHANGE_ME\"\nexport AWS_SECRET_ACCESS_KEY=\"CHANGE_ME\"\nexport AWS_DEFAULT_REGION=%q\nterraform init\nterraform plan\nterraform apply\n```\n", targetName, awsProviderVersion, region, region)
	files := map[string]string{
		"README.md":                readme,
		"versions.tf":              rendered["versions.tf"],
		"provider.tf":              rendered["provider.tf"],
		"variables.tf":             rendered["variables.tf"],
		"main.tf":                  rendered["main.tf"],
		"outputs.tf":               rendered["outputs.tf"],
		"terraform.tfvars.example": rendered["aws.auto.tfvars.json"],
	}
	return packZip(files)
}
