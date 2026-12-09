package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrAWSEC2NameTaken = errors.New("An EC2 instance with that name already exists on this AWS target.")

type AWSEC2IngressRule struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	CIDR        string `json:"cidr"`
	Description string `json:"description,omitempty"`
}

type AWSEC2Extra struct {
	ExistingSGIDs     []string            `json:"existing_sg_ids,omitempty"`
	IngressRules      []AWSEC2IngressRule `json:"ingress_rules,omitempty"`
	RootVolumeGB      int                 `json:"root_volume_gb,omitempty"`
	AssociatePublicIP bool                `json:"associate_public_ip"`
	AllocateEIP       bool                `json:"allocate_eip"`
	Tags              map[string]string   `json:"tags,omitempty"`
	GroupIDs          []int64             `json:"group_ids,omitempty"`
	AutoConfigure     bool                `json:"auto_configure"`
}

type AWSEC2 struct {
	ID            int64       `json:"id"`
	TargetID      int64       `json:"target_id"`
	Name          string      `json:"name"`
	InstanceType  string      `json:"instance_type"`
	AMI           string      `json:"ami"`
	SSHUser       string      `json:"ssh_user"`
	VPCID         string      `json:"vpc_id"`
	SubnetID      string      `json:"subnet_id"`
	Extra         AWSEC2Extra `json:"extra"`
	InstanceID    string      `json:"instance_id,omitempty"`
	VolumeID      string      `json:"volume_id,omitempty"`
	IPResolved    string      `json:"ip_resolved,omitempty"`
	HostID        int64       `json:"host_id,omitempty"`
	AppliedSpec   string      `json:"-"`
	AppliedAt     int64       `json:"applied_at,omitempty"`
	PendingDelete bool        `json:"pending_delete,omitempty"`
	CreatedAt     int64       `json:"created_at"`
	UpdatedAt     int64       `json:"updated_at"`
}

type ec2AppliedSnapshot struct {
	InstanceType string      `json:"instance_type"`
	AMI          string      `json:"ami"`
	SSHUser      string      `json:"ssh_user"`
	VPCID        string      `json:"vpc_id"`
	SubnetID     string      `json:"subnet_id"`
	Extra        AWSEC2Extra `json:"extra"`
}

func (e AWSEC2) SpecString() string {
	// Exclude host enrollment fields from Terraform desired spec comparison so
	// toggling only groups/auto_configure later doesn't falsely require Terraform replace.
	tfExtra := AWSEC2Extra{
		ExistingSGIDs:     e.Extra.ExistingSGIDs,
		IngressRules:      e.Extra.IngressRules,
		RootVolumeGB:      e.Extra.RootVolumeGB,
		AssociatePublicIP: e.Extra.AssociatePublicIP,
		AllocateEIP:       e.Extra.AllocateEIP,
		Tags:              e.Extra.Tags,
	}
	raw, _ := json.Marshal(ec2AppliedSnapshot{
		InstanceType: e.InstanceType,
		AMI:          e.AMI,
		SSHUser:      e.SSHUser,
		VPCID:        e.VPCID,
		SubnetID:     e.SubnetID,
		Extra:        tfExtra,
	})
	return string(raw)
}

func (e AWSEC2) HasPendingChange() bool {
	return e.AppliedAt == 0 || e.PendingDelete || e.SpecString() != e.AppliedSpec
}

const ec2Columns = `id, target_id, name, instance_type, ami, ssh_user, vpc_id, subnet_id, extra_json, instance_id, volume_id, ip_resolved, host_id, applied_spec, applied_at, pending_delete, created_at, updated_at`

func scanAWSEC2(row hostScanner) (AWSEC2, error) {
	var e AWSEC2
	var extraRaw string
	var hostID sql.NullInt64
	var pendingDel int
	if err := row.Scan(
		&e.ID, &e.TargetID, &e.Name, &e.InstanceType, &e.AMI, &e.SSHUser,
		&e.VPCID, &e.SubnetID, &extraRaw, &e.InstanceID, &e.VolumeID, &e.IPResolved,
		&hostID, &e.AppliedSpec, &e.AppliedAt, &pendingDel, &e.CreatedAt, &e.UpdatedAt,
	); err != nil {
		return AWSEC2{}, err
	}
	if extraRaw != "" {
		_ = json.Unmarshal([]byte(extraRaw), &e.Extra)
	}
	if hostID.Valid {
		e.HostID = hostID.Int64
	}
	e.PendingDelete = pendingDel == 1
	return e, nil
}

func ListAWSEC2(db *sql.DB) ([]AWSEC2, error) {
	rows, err := db.Query(`SELECT ` + ec2Columns + ` FROM aws_ec2 ORDER BY name ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list AWS EC2 instances: %w", err)
	}
	defer rows.Close()
	out := []AWSEC2{}
	for rows.Next() {
		e, err := scanAWSEC2(rows)
		if err != nil {
			return nil, fmt.Errorf("read AWS EC2 instance: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func ListAWSEC2ByTarget(db *sql.DB, targetID int64) ([]AWSEC2, error) {
	rows, err := db.Query(`SELECT `+ec2Columns+` FROM aws_ec2 WHERE target_id = ? ORDER BY name ASC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list AWS EC2 instances by target: %w", err)
	}
	defer rows.Close()
	out := []AWSEC2{}
	for rows.Next() {
		e, err := scanAWSEC2(rows)
		if err != nil {
			return nil, fmt.Errorf("read AWS EC2 instance: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func GetAWSEC2(db *sql.DB, id int64) (AWSEC2, error) {
	e, err := scanAWSEC2(db.QueryRow(`SELECT `+ec2Columns+` FROM aws_ec2 WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AWSEC2{}, ErrNotFound
	}
	if err != nil {
		return AWSEC2{}, fmt.Errorf("read AWS EC2 instance: %w", err)
	}
	return e, nil
}

func CreateAWSEC2(db *sql.DB, e AWSEC2, now time.Time) (AWSEC2, error) {
	extraRaw, err := json.Marshal(e.Extra)
	if err != nil {
		return AWSEC2{}, err
	}
	ts := now.Unix()
	var hostArg any
	if e.HostID > 0 {
		hostArg = e.HostID
	}
	res, err := db.Exec(`INSERT INTO aws_ec2 (
		target_id, name, instance_type, ami, ssh_user, vpc_id, subnet_id, extra_json,
		instance_id, volume_id, ip_resolved, host_id, applied_spec, applied_at, pending_delete, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TargetID, e.Name, e.InstanceType, e.AMI, e.SSHUser, e.VPCID, e.SubnetID, string(extraRaw),
		e.InstanceID, e.VolumeID, e.IPResolved, hostArg, e.AppliedSpec, e.AppliedAt, b2i(e.PendingDelete), ts, ts)
	if isUniqueViolation(err) {
		return AWSEC2{}, ErrAWSEC2NameTaken
	}
	if err != nil {
		return AWSEC2{}, fmt.Errorf("create AWS EC2 instance: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AWSEC2{}, err
	}
	return GetAWSEC2(db, id)
}

func UpdateAWSEC2(db *sql.DB, e AWSEC2, now time.Time) error {
	extraRaw, err := json.Marshal(e.Extra)
	if err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE aws_ec2 SET
		instance_type = ?, ami = ?, ssh_user = ?, vpc_id = ?, subnet_id = ?, extra_json = ?, updated_at = ?
		WHERE id = ?`,
		e.InstanceType, e.AMI, e.SSHUser, e.VPCID, e.SubnetID, string(extraRaw), now.Unix(), e.ID)
	if err != nil {
		return fmt.Errorf("update AWS EC2 instance: %w", err)
	}
	return expectRow(res)
}

func SetAWSEC2PendingDelete(db *sql.DB, id int64, pending bool) error {
	res, err := db.Exec(`UPDATE aws_ec2 SET pending_delete = ? WHERE id = ?`, b2i(pending), id)
	if err != nil {
		return fmt.Errorf("mark AWS EC2 instance for removal: %w", err)
	}
	return expectRow(res)
}

func RevertAWSEC2(db *sql.DB, id int64, now time.Time) error {
	e, err := GetAWSEC2(db, id)
	if err != nil {
		return err
	}
	if e.AppliedAt == 0 {
		return errors.New("This EC2 instance has not been applied yet.")
	}
	var snap ec2AppliedSnapshot
	if err := json.Unmarshal([]byte(e.AppliedSpec), &snap); err != nil {
		return errors.New("Previous applied EC2 configuration is unavailable.")
	}
	snap.Extra.GroupIDs = e.Extra.GroupIDs
	snap.Extra.AutoConfigure = e.Extra.AutoConfigure
	extraRaw, _ := json.Marshal(snap.Extra)
	res, err := db.Exec(`UPDATE aws_ec2 SET
		instance_type = ?, ami = ?, ssh_user = ?, vpc_id = ?, subnet_id = ?, extra_json = ?, pending_delete = 0, updated_at = ?
		WHERE id = ?`,
		snap.InstanceType, snap.AMI, snap.SSHUser, snap.VPCID, snap.SubnetID, string(extraRaw), now.Unix(), id)
	if err != nil {
		return fmt.Errorf("revert AWS EC2 instance: %w", err)
	}
	return expectRow(res)
}

func MarkAWSEC2Applied(db *sql.DB, id int64, instanceID, volumeID, ip, appliedSpec string, at time.Time) error {
	res, err := db.Exec(`UPDATE aws_ec2 SET instance_id = ?, volume_id = ?, ip_resolved = ?, applied_spec = ?, applied_at = ?, pending_delete = 0, updated_at = ? WHERE id = ?`,
		instanceID, volumeID, ip, appliedSpec, at.Unix(), at.Unix(), id)
	if err != nil {
		return fmt.Errorf("mark AWS EC2 instance applied: %w", err)
	}
	return expectRow(res)
}

func SetAWSEC2Host(db *sql.DB, id, hostID int64, ip string) error {
	res, err := db.Exec(`UPDATE aws_ec2 SET host_id = ?, ip_resolved = ? WHERE id = ?`, hostID, ip, id)
	if err != nil {
		return fmt.Errorf("link host to AWS EC2 instance: %w", err)
	}
	return expectRow(res)
}

func DeleteAWSEC2(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM aws_ec2 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete AWS EC2 instance: %w", err)
	}
	return expectRow(res)
}
