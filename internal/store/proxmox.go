package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrTargetNameTaken = errors.New("Another Proxmox target already has that name.")
	ErrTargetInUse     = errors.New("This Proxmox target still has machines assigned to it. Remove or discard its machines first.")
)

// ProxmoxDefaults holds per-target Global Defaults ("Global Values") used to
// pre-populate machine forms and enforce conventions (OD-46 Stage 6).
type ProxmoxDefaults struct {
	DefaultPoolID    string `json:"default_pool_id,omitempty"`
	DefaultStorage   string `json:"default_storage,omitempty"`
	DefaultVMStorage string `json:"default_vm_storage,omitempty"`
	DefaultBridge    string `json:"default_bridge,omitempty"`
	DefaultDNS       string `json:"default_dns,omitempty"`
	DefaultSSHUser   string `json:"default_ssh_user,omitempty"`
	NamingPrefix     string `json:"naming_prefix,omitempty"`
	DefaultTags      string `json:"default_tags,omitempty"`
}

func (d ProxmoxDefaults) isZero() bool {
	return d.DefaultPoolID == "" && d.DefaultStorage == "" && d.DefaultVMStorage == "" &&
		d.DefaultBridge == "" && d.DefaultDNS == "" && d.DefaultSSHUser == "" &&
		d.NamingPrefix == "" && d.DefaultTags == ""
}

// ProxmoxTarget represents one named Proxmox VE cluster/server configuration.
// Its API token secret never lives in SQLite: it lives in secrets/proxmox-<id>.tfvars.json (0600).
type ProxmoxTarget struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	Endpoint      string          `json:"endpoint"`
	TokenID       string          `json:"token_id"`
	Insecure      bool            `json:"insecure"`
	DiscoveryJSON string          `json:"-"`
	DefaultsJSON  string          `json:"-"`
	Defaults      ProxmoxDefaults `json:"defaults"`
	IsDefault     bool            `json:"is_default"`
	CreatedAt     int64           `json:"created_at"`
}

const proxmoxTargetColumns = `id, name, endpoint, token_id, insecure, discovery_json, defaults_json, is_default, created_at`

func scanProxmoxTarget(row hostScanner) (ProxmoxTarget, error) {
	var t ProxmoxTarget
	var insecure, isDefault int
	if err := row.Scan(
		&t.ID, &t.Name, &t.Endpoint, &t.TokenID, &insecure,
		&t.DiscoveryJSON, &t.DefaultsJSON, &isDefault, &t.CreatedAt,
	); err != nil {
		return ProxmoxTarget{}, err
	}
	t.Insecure = insecure == 1
	t.IsDefault = isDefault == 1
	if t.DefaultsJSON != "" {
		_ = json.Unmarshal([]byte(t.DefaultsJSON), &t.Defaults)
	}
	return t, nil
}

func encodeDefaultsJSON(d ProxmoxDefaults) (string, error) {
	if d.isZero() {
		return "", nil
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return "", fmt.Errorf("encode target defaults: %w", err)
	}
	return string(raw), nil
}

func ListProxmoxTargets(db *sql.DB) ([]ProxmoxTarget, error) {
	rows, err := db.Query(`SELECT ` + proxmoxTargetColumns + ` FROM proxmox_targets ORDER BY is_default DESC, name ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list proxmox targets: %w", err)
	}
	defer rows.Close()
	out := []ProxmoxTarget{}
	for rows.Next() {
		t, err := scanProxmoxTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("read proxmox target: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func GetProxmoxTarget(db *sql.DB, id int64) (ProxmoxTarget, error) {
	t, err := scanProxmoxTarget(db.QueryRow(`SELECT `+proxmoxTargetColumns+` FROM proxmox_targets WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ProxmoxTarget{}, ErrNotFound
	}
	if err != nil {
		return ProxmoxTarget{}, fmt.Errorf("read proxmox target: %w", err)
	}
	return t, nil
}

func GetDefaultProxmoxTarget(db *sql.DB) (ProxmoxTarget, error) {
	t, err := scanProxmoxTarget(db.QueryRow(`SELECT ` + proxmoxTargetColumns + ` FROM proxmox_targets ORDER BY is_default DESC, id ASC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return ProxmoxTarget{}, ErrNotFound
	}
	if err != nil {
		return ProxmoxTarget{}, fmt.Errorf("read default proxmox target: %w", err)
	}
	return t, nil
}

func CreateProxmoxTarget(db *sql.DB, t ProxmoxTarget, now time.Time) (ProxmoxTarget, error) {
	defJSON, err := encodeDefaultsJSON(t.Defaults)
	if err != nil {
		return ProxmoxTarget{}, err
	}
	t.DefaultsJSON = defJSON

	tx, err := db.Begin()
	if err != nil {
		return ProxmoxTarget{}, fmt.Errorf("begin create target: %w", err)
	}
	defer tx.Rollback()

	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM proxmox_targets`).Scan(&count); err != nil {
		return ProxmoxTarget{}, fmt.Errorf("count proxmox targets: %w", err)
	}
	if count == 0 {
		t.IsDefault = true
	}
	if t.IsDefault {
		if _, err := tx.Exec(`UPDATE proxmox_targets SET is_default = 0`); err != nil {
			return ProxmoxTarget{}, fmt.Errorf("clear default target: %w", err)
		}
	}

	res, err := tx.Exec(`INSERT INTO proxmox_targets (
		name, endpoint, token_id, insecure, discovery_json, defaults_json, is_default, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.Endpoint, t.TokenID, b2i(t.Insecure), t.DiscoveryJSON, t.DefaultsJSON, b2i(t.IsDefault), now.Unix())
	if isUniqueViolation(err) {
		return ProxmoxTarget{}, ErrTargetNameTaken
	}
	if err != nil {
		return ProxmoxTarget{}, fmt.Errorf("create proxmox target: %w", err)
	}
	if t.ID, err = res.LastInsertId(); err != nil {
		return ProxmoxTarget{}, fmt.Errorf("read new target id: %w", err)
	}
	t.CreatedAt = now.Unix()

	// Bind any pre-existing machines created before a target was configured to the first target.
	if count == 0 {
		if _, err := tx.Exec(`UPDATE machines SET target_id = ? WHERE target_id = 0`, t.ID); err != nil {
			return ProxmoxTarget{}, fmt.Errorf("bind unassigned machines: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return ProxmoxTarget{}, fmt.Errorf("commit create target: %w", err)
	}
	return t, nil
}

func UpdateProxmoxTarget(db *sql.DB, t ProxmoxTarget) error {
	defJSON, err := encodeDefaultsJSON(t.Defaults)
	if err != nil {
		return err
	}
	t.DefaultsJSON = defJSON

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin update target: %w", err)
	}
	defer tx.Rollback()

	if t.IsDefault {
		if _, err := tx.Exec(`UPDATE proxmox_targets SET is_default = 0 WHERE id != ?`, t.ID); err != nil {
			return fmt.Errorf("clear other defaults: %w", err)
		}
	}
	res, err := tx.Exec(`UPDATE proxmox_targets
		SET name = ?, endpoint = ?, token_id = ?, insecure = ?, discovery_json = ?, defaults_json = ?, is_default = ?
		WHERE id = ?`,
		t.Name, t.Endpoint, t.TokenID, b2i(t.Insecure), t.DiscoveryJSON, t.DefaultsJSON, b2i(t.IsDefault), t.ID)
	if isUniqueViolation(err) {
		return ErrTargetNameTaken
	}
	if err != nil {
		return fmt.Errorf("update proxmox target: %w", err)
	}
	if err := expectRow(res); err != nil {
		return err
	}
	return tx.Commit()
}

func SetProxmoxTargetDiscovery(db *sql.DB, id int64, discoveryJSON string) error {
	res, err := db.Exec(`UPDATE proxmox_targets SET discovery_json = ? WHERE id = ?`, discoveryJSON, id)
	if err != nil {
		return fmt.Errorf("save target discovery: %w", err)
	}
	return expectRow(res)
}

func SetProxmoxTargetDefaults(db *sql.DB, id int64, defaults ProxmoxDefaults) error {
	defJSON, err := encodeDefaultsJSON(defaults)
	if err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE proxmox_targets SET defaults_json = ? WHERE id = ?`, defJSON, id)
	if err != nil {
		return fmt.Errorf("save target defaults: %w", err)
	}
	return expectRow(res)
}

func SetProxmoxTargetDefault(db *sql.DB, id int64) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin set default target: %w", err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM proxmox_targets WHERE id = ?`, id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE proxmox_targets SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END`, id); err != nil {
		return fmt.Errorf("set default target: %w", err)
	}
	return tx.Commit()
}

func CountMachinesByTarget(db *sql.DB, targetID int64) (int, error) {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM machines WHERE target_id = ?`, targetID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count machines for target: %w", err)
	}
	return n, nil
}

func DeleteProxmoxTarget(db *sql.DB, id int64) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin delete target: %w", err)
	}
	defer tx.Rollback()

	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM machines WHERE target_id = ?`, id).Scan(&n); err != nil {
		return fmt.Errorf("count machines for target: %w", err)
	}
	if n > 0 {
		return ErrTargetInUse
	}
	var wasDefault int
	err = tx.QueryRow(`SELECT is_default FROM proxmox_targets WHERE id = ?`, id).Scan(&wasDefault)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("read target before delete: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM proxmox_targets WHERE id = ?`, id); err != nil {
		return fmt.Errorf("delete proxmox target: %w", err)
	}
	if wasDefault == 1 {
		_, _ = tx.Exec(`UPDATE proxmox_targets SET is_default = 1 WHERE id = (SELECT id FROM proxmox_targets ORDER BY id ASC LIMIT 1)`)
	}
	return tx.Commit()
}
