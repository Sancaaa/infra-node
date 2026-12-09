package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	ErrProviderTargetNameTaken = errors.New("Another provider target already has that name.")
	ErrProviderTargetInUse     = errors.New("This provider target is still used by existing Terraform stacks or DNS records. Delete them first.")
)

// ProviderTarget represents a non-Proxmox provider connection (Cloudflare or AWS).
// Write-only credentials never live in SQLite: they live in 0600 files under secrets/.
type ProviderTarget struct {
	ID            int64  `json:"id"`
	Kind          string `json:"kind"` // "cloudflare" | "aws"
	Name          string `json:"name"`
	ConfigJSON    string `json:"-"`
	DiscoveryJSON string `json:"-"`
	DefaultsJSON  string `json:"-"`
	IsDefault     bool   `json:"is_default"`
	CreatedAt     int64  `json:"created_at"`
}

const providerTargetColumns = `id, kind, name, config_json, discovery_json, defaults_json, is_default, created_at`

func scanProviderTarget(row hostScanner) (ProviderTarget, error) {
	var t ProviderTarget
	var isDefault int
	if err := row.Scan(
		&t.ID, &t.Kind, &t.Name, &t.ConfigJSON, &t.DiscoveryJSON, &t.DefaultsJSON, &isDefault, &t.CreatedAt,
	); err != nil {
		return ProviderTarget{}, err
	}
	t.IsDefault = isDefault == 1
	return t, nil
}

func ListProviderTargets(db *sql.DB, kind string) ([]ProviderTarget, error) {
	var rows *sql.Rows
	var err error
	if kind != "" {
		rows, err = db.Query(`SELECT `+providerTargetColumns+` FROM provider_targets WHERE kind = ? ORDER BY is_default DESC, name ASC, id ASC`, kind)
	} else {
		rows, err = db.Query(`SELECT ` + providerTargetColumns + ` FROM provider_targets ORDER BY kind ASC, is_default DESC, name ASC, id ASC`)
	}
	if err != nil {
		return nil, fmt.Errorf("list provider targets: %w", err)
	}
	defer rows.Close()
	out := []ProviderTarget{}
	for rows.Next() {
		t, err := scanProviderTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("read provider target: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func GetProviderTarget(db *sql.DB, id int64) (ProviderTarget, error) {
	t, err := scanProviderTarget(db.QueryRow(`SELECT `+providerTargetColumns+` FROM provider_targets WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ProviderTarget{}, ErrNotFound
	}
	if err != nil {
		return ProviderTarget{}, fmt.Errorf("read provider target: %w", err)
	}
	return t, nil
}

func GetDefaultProviderTarget(db *sql.DB, kind string) (ProviderTarget, error) {
	t, err := scanProviderTarget(db.QueryRow(`SELECT `+providerTargetColumns+` FROM provider_targets WHERE kind = ? ORDER BY is_default DESC, id ASC LIMIT 1`, kind))
	if errors.Is(err, sql.ErrNoRows) {
		return ProviderTarget{}, ErrNotFound
	}
	if err != nil {
		return ProviderTarget{}, fmt.Errorf("read default provider target: %w", err)
	}
	return t, nil
}

func CreateProviderTarget(db *sql.DB, t ProviderTarget, now time.Time) (ProviderTarget, error) {
	tx, err := db.Begin()
	if err != nil {
		return ProviderTarget{}, fmt.Errorf("begin create provider target: %w", err)
	}
	defer tx.Rollback()

	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM provider_targets WHERE kind = ?`, t.Kind).Scan(&count); err != nil {
		return ProviderTarget{}, fmt.Errorf("count provider targets: %w", err)
	}
	if count == 0 {
		t.IsDefault = true
	}
	if t.IsDefault {
		if _, err := tx.Exec(`UPDATE provider_targets SET is_default = 0 WHERE kind = ?`, t.Kind); err != nil {
			return ProviderTarget{}, fmt.Errorf("clear default provider target: %w", err)
		}
	}

	res, err := tx.Exec(`INSERT INTO provider_targets (
		kind, name, config_json, discovery_json, defaults_json, is_default, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		t.Kind, t.Name, t.ConfigJSON, t.DiscoveryJSON, t.DefaultsJSON, b2i(t.IsDefault), now.Unix())
	if isUniqueViolation(err) {
		return ProviderTarget{}, ErrProviderTargetNameTaken
	}
	if err != nil {
		return ProviderTarget{}, fmt.Errorf("create provider target: %w", err)
	}
	if t.ID, err = res.LastInsertId(); err != nil {
		return ProviderTarget{}, fmt.Errorf("read new provider target id: %w", err)
	}
	t.CreatedAt = now.Unix()
	if err := tx.Commit(); err != nil {
		return ProviderTarget{}, fmt.Errorf("commit create provider target: %w", err)
	}
	return t, nil
}

func UpdateProviderTarget(db *sql.DB, t ProviderTarget) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin update provider target: %w", err)
	}
	defer tx.Rollback()

	if t.IsDefault {
		if _, err := tx.Exec(`UPDATE provider_targets SET is_default = 0 WHERE kind = ? AND id != ?`, t.Kind, t.ID); err != nil {
			return fmt.Errorf("clear other default provider targets: %w", err)
		}
	}
	res, err := tx.Exec(`UPDATE provider_targets
		SET name = ?, config_json = ?, discovery_json = ?, defaults_json = ?, is_default = ?
		WHERE id = ?`,
		t.Name, t.ConfigJSON, t.DiscoveryJSON, t.DefaultsJSON, b2i(t.IsDefault), t.ID)
	if isUniqueViolation(err) {
		return ErrProviderTargetNameTaken
	}
	if err != nil {
		return fmt.Errorf("update provider target: %w", err)
	}
	if err := expectRow(res); err != nil {
		return err
	}
	return tx.Commit()
}

func SetProviderTargetDefault(db *sql.DB, id int64) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin set default provider target: %w", err)
	}
	defer tx.Rollback()

	var kind string
	err = tx.QueryRow(`SELECT kind FROM provider_targets WHERE id = ?`, id).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE provider_targets SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END WHERE kind = ?`, id, kind); err != nil {
		return fmt.Errorf("set default provider target: %w", err)
	}
	return tx.Commit()
}

func CountStacksByProviderTarget(db *sql.DB) (map[string]int, error) {
	rows, err := db.Query(`SELECT provider_kind, target_id, COUNT(*) FROM tf_stacks GROUP BY provider_kind, target_id`)
	if err != nil {
		return nil, fmt.Errorf("count stacks by target: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var tid int64
		var n int
		if err := rows.Scan(&kind, &tid, &n); err != nil {
			return nil, fmt.Errorf("read stack count: %w", err)
		}
		out[fmt.Sprintf("%s:%d", kind, tid)] = n
	}
	return out, rows.Err()
}

func SetProviderTargetDiscovery(db *sql.DB, id int64, discoveryJSON string) error {
	res, err := db.Exec(`UPDATE provider_targets SET discovery_json = ? WHERE id = ?`, discoveryJSON, id)
	if err != nil {
		return fmt.Errorf("save provider target discovery: %w", err)
	}
	return expectRow(res)
}

func SetProviderTargetDefaults(db *sql.DB, id int64, defaultsJSON string) error {
	res, err := db.Exec(`UPDATE provider_targets SET defaults_json = ? WHERE id = ?`, defaultsJSON, id)
	if err != nil {
		return fmt.Errorf("save provider target defaults: %w", err)
	}
	return expectRow(res)
}

func CountDNSRecordsByTarget(db *sql.DB) (map[int64]int, error) {
	rows, err := db.Query(`SELECT target_id, COUNT(*) FROM dns_records GROUP BY target_id`)
	if err != nil {
		return nil, fmt.Errorf("count DNS records by target: %w", err)
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var tid int64
		var n int
		if err := rows.Scan(&tid, &n); err != nil {
			return nil, fmt.Errorf("read DNS record count: %w", err)
		}
		out[tid] = n
	}
	return out, rows.Err()
}

func CountAWSEC2ByTarget(db *sql.DB) (map[int64]int, error) {
	rows, err := db.Query(`SELECT target_id, COUNT(*) FROM aws_ec2 GROUP BY target_id`)
	if err != nil {
		return nil, fmt.Errorf("count EC2 instances by target: %w", err)
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var tid int64
		var n int
		if err := rows.Scan(&tid, &n); err != nil {
			return nil, fmt.Errorf("read EC2 count: %w", err)
		}
		out[tid] = n
	}
	return out, rows.Err()
}

func DeleteProviderTarget(db *sql.DB, id int64) (string, error) {
	tx, err := db.Begin()
	if err != nil {
		return "", fmt.Errorf("begin delete provider target: %w", err)
	}
	defer tx.Rollback()

	var kind string
	var wasDefault int
	err = tx.QueryRow(`SELECT kind, is_default FROM provider_targets WHERE id = ?`, id).Scan(&kind, &wasDefault)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read provider target before delete: %w", err)
	}
	var stackCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tf_stacks WHERE provider_kind = ? AND target_id = ?`, kind, id).Scan(&stackCount); err != nil {
		return "", fmt.Errorf("count stacks for provider target: %w", err)
	}
	if stackCount > 0 {
		return "", ErrProviderTargetInUse
	}
	if kind == "cloudflare" {
		var dnsCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM dns_records WHERE target_id = ?`, id).Scan(&dnsCount); err != nil {
			return "", fmt.Errorf("count dns records for provider target: %w", err)
		}
		if dnsCount > 0 {
			return "", ErrProviderTargetInUse
		}
	}
	if kind == "aws" {
		var ec2Count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM aws_ec2 WHERE target_id = ?`, id).Scan(&ec2Count); err != nil {
			return "", fmt.Errorf("count ec2 instances for provider target: %w", err)
		}
		if ec2Count > 0 {
			return "", ErrProviderTargetInUse
		}
	}
	if _, err := tx.Exec(`DELETE FROM provider_targets WHERE id = ?`, id); err != nil {
		return "", fmt.Errorf("delete provider target: %w", err)
	}
	if wasDefault == 1 {
		_, _ = tx.Exec(`UPDATE provider_targets SET is_default = 1 WHERE id = (SELECT id FROM provider_targets WHERE kind = ? ORDER BY id ASC LIMIT 1)`, kind)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit delete provider target: %w", err)
	}
	return kind, nil
}
