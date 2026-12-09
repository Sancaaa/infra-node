package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var ErrDNSRecordDuplicate = errors.New("A DNS record with the same name, type, and content already exists on this target.")

// DNSRecord represents a Guided Cloudflare DNS record managed via Terraform (OD-49 Stage 11).
type DNSRecord struct {
	ID            int64  `json:"id"`
	TargetID      int64  `json:"target_id"`
	TFKey         string `json:"tf_key"`
	ZoneID        string `json:"zone_id"`
	ZoneName      string `json:"zone_name"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Content       string `json:"content"`
	TTL           int    `json:"ttl"`
	Proxied       bool   `json:"proxied"`
	Priority      int    `json:"priority"`
	Comment       string `json:"comment"`
	CFRecordID    string `json:"cf_record_id,omitempty"`
	AppliedSpec   string `json:"-"`
	AppliedAt     int64  `json:"applied_at,omitempty"`
	PendingDelete bool   `json:"pending_delete,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

func (r DNSRecord) SpecString() string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d\x00%t\x00%d\x00%s",
		r.ZoneID, r.Name, r.Type, r.Content, r.TTL, r.Proxied, r.Priority, r.Comment)
}

func (r DNSRecord) HasPendingChange() bool {
	return r.AppliedAt == 0 || r.PendingDelete || r.SpecString() != r.AppliedSpec
}

func NewDNSTFKey() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "r_" + hex.EncodeToString(b)
}

const dnsColumns = `id, target_id, tf_key, zone_id, zone_name, name, type, content, ttl, proxied, priority, comment, cf_record_id, applied_spec, applied_at, pending_delete, created_at, updated_at`

func scanDNSRecord(row hostScanner) (DNSRecord, error) {
	var r DNSRecord
	var proxied, pendingDel int
	if err := row.Scan(
		&r.ID, &r.TargetID, &r.TFKey, &r.ZoneID, &r.ZoneName, &r.Name, &r.Type,
		&r.Content, &r.TTL, &proxied, &r.Priority, &r.Comment, &r.CFRecordID,
		&r.AppliedSpec, &r.AppliedAt, &pendingDel, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return DNSRecord{}, err
	}
	r.Proxied = proxied == 1
	r.PendingDelete = pendingDel == 1
	return r, nil
}

func ListDNSRecords(db *sql.DB) ([]DNSRecord, error) {
	rows, err := db.Query(`SELECT ` + dnsColumns + ` FROM dns_records ORDER BY zone_name ASC, name ASC, type ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list DNS records: %w", err)
	}
	defer rows.Close()
	out := []DNSRecord{}
	for rows.Next() {
		r, err := scanDNSRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("read DNS record: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func ListDNSRecordsByTarget(db *sql.DB, targetID int64) ([]DNSRecord, error) {
	rows, err := db.Query(`SELECT `+dnsColumns+` FROM dns_records WHERE target_id = ? ORDER BY zone_name ASC, name ASC, type ASC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list DNS records by target: %w", err)
	}
	defer rows.Close()
	out := []DNSRecord{}
	for rows.Next() {
		r, err := scanDNSRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("read DNS record: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func GetDNSRecord(db *sql.DB, id int64) (DNSRecord, error) {
	r, err := scanDNSRecord(db.QueryRow(`SELECT `+dnsColumns+` FROM dns_records WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return DNSRecord{}, ErrNotFound
	}
	if err != nil {
		return DNSRecord{}, fmt.Errorf("read DNS record: %w", err)
	}
	return r, nil
}

func DNSRecordConflict(db *sql.DB, targetID int64, zoneID, name, recType, content string, excludeID int64) error {
	rows, err := db.Query(`SELECT id, type, content FROM dns_records WHERE target_id = ? AND zone_id = ? AND name = ? AND id != ?`,
		targetID, zoneID, name, excludeID)
	if err != nil {
		return fmt.Errorf("check DNS record conflicts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var t, c string
		if err := rows.Scan(&id, &t, &c); err != nil {
			return err
		}
		if recType == "CNAME" || t == "CNAME" {
			return errors.New("A CNAME record cannot share a DNS name with another record in the same zone.")
		}
		if t == recType && c == content {
			return ErrDNSRecordDuplicate
		}
	}
	return rows.Err()
}

func CreateDNSRecord(db *sql.DB, r DNSRecord, now time.Time) (DNSRecord, error) {
	if r.TFKey == "" {
		r.TFKey = NewDNSTFKey()
	}
	ts := now.Unix()
	res, err := db.Exec(`INSERT INTO dns_records (
		target_id, tf_key, zone_id, zone_name, name, type, content, ttl, proxied, priority, comment,
		cf_record_id, applied_spec, applied_at, pending_delete, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TargetID, r.TFKey, r.ZoneID, r.ZoneName, r.Name, r.Type, r.Content, r.TTL,
		b2i(r.Proxied), r.Priority, r.Comment, r.CFRecordID, r.AppliedSpec, r.AppliedAt, b2i(r.PendingDelete), ts, ts)
	if err != nil {
		return DNSRecord{}, fmt.Errorf("create DNS record: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return DNSRecord{}, err
	}
	return GetDNSRecord(db, id)
}

func UpdateDNSRecord(db *sql.DB, r DNSRecord, now time.Time) error {
	res, err := db.Exec(`UPDATE dns_records SET
		zone_id = ?, zone_name = ?, name = ?, type = ?, content = ?, ttl = ?, proxied = ?, priority = ?, comment = ?, updated_at = ?
		WHERE id = ?`,
		r.ZoneID, r.ZoneName, r.Name, r.Type, r.Content, r.TTL, b2i(r.Proxied), r.Priority, r.Comment, now.Unix(), r.ID)
	if err != nil {
		return fmt.Errorf("update DNS record: %w", err)
	}
	return expectRow(res)
}

func SetDNSRecordPendingDelete(db *sql.DB, id int64, pending bool) error {
	res, err := db.Exec(`UPDATE dns_records SET pending_delete = ? WHERE id = ?`, b2i(pending), id)
	if err != nil {
		return fmt.Errorf("mark DNS record for removal: %w", err)
	}
	return expectRow(res)
}

func RevertDNSRecord(db *sql.DB, id int64, now time.Time) error {
	r, err := GetDNSRecord(db, id)
	if err != nil {
		return err
	}
	if r.AppliedAt == 0 {
		return errors.New("This DNS record has not been applied yet.")
	}
	parts := splitNNull(r.AppliedSpec, 8)
	if len(parts) != 8 {
		return errors.New("Previous applied DNS spec is unavailable.")
	}
	var ttl, prio int
	var proxied bool
	_, _ = fmt.Sscanf(parts[4], "%d", &ttl)
	proxied = parts[5] == "true"
	_, _ = fmt.Sscanf(parts[6], "%d", &prio)
	res, err := db.Exec(`UPDATE dns_records SET
		zone_id = ?, name = ?, type = ?, content = ?, ttl = ?, proxied = ?, priority = ?, comment = ?, pending_delete = 0, updated_at = ?
		WHERE id = ?`,
		parts[0], parts[1], parts[2], parts[3], ttl, b2i(proxied), prio, parts[7], now.Unix(), id)
	if err != nil {
		return fmt.Errorf("revert DNS record: %w", err)
	}
	return expectRow(res)
}

func splitNNull(s string, want int) []string {
	out := make([]string, 0, want)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func MarkDNSRecordApplied(db *sql.DB, id int64, cfRecordID, appliedSpec string, at time.Time) error {
	res, err := db.Exec(`UPDATE dns_records SET cf_record_id = ?, applied_spec = ?, applied_at = ?, pending_delete = 0, updated_at = ? WHERE id = ?`,
		cfRecordID, appliedSpec, at.Unix(), at.Unix(), id)
	if err != nil {
		return fmt.Errorf("mark DNS record applied: %w", err)
	}
	return expectRow(res)
}

func DeleteDNSRecord(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM dns_records WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete DNS record: %w", err)
	}
	return expectRow(res)
}
