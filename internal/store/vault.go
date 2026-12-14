package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"time"
)

const ScopeGlobal = "global"

// VaultVar is one variable (plain or encrypted) of a scope: global, group, or host.
// Ciphertext is never marshaled to JSON; when IsSecret is true, Value is always empty.
type VaultVar struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	IsSecret   bool   `json:"is_secret,omitempty"`
	Ciphertext string `json:"-"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

// InheritedVar is a variable visible at a group or host scope because it is
// set in a parent scope (global for groups; global or one of the host's
// groups for hosts). Secret values remain empty.
type InheritedVar struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	IsSecret   bool   `json:"is_secret,omitempty"`
	Source     string `json:"source"`                // "global" or "group:<name>"
	SourceName string `json:"source_name,omitempty"` // "Global" or group name
	Overridden bool   `json:"overridden,omitempty"`
}

func sortVars(vars []Var) []Var {
	sort.Slice(vars, func(i, j int) bool { return vars[i].Key < vars[j].Key })
	return vars
}

func sortVaultVars(vars []VaultVar) []VaultVar {
	sort.Slice(vars, func(i, j int) bool { return vars[i].Key < vars[j].Key })
	return vars
}

// ListGlobalVaultVars returns all global entries (plain and encrypted) in key
// order. Ciphertext is populated for internal generation; JSON responses use
// explicit DTOs or omit Ciphertext (`json:"-"`), and secret Values are always empty.
func ListGlobalVaultVars(db *sql.DB) ([]VaultVar, error) {
	return ReadScopeVaultVars(db, ScopeGlobal, 0)
}

// SetGlobalVaultVar creates or replaces a single global vault entry (plain or encrypted).
// When v.IsSecret is true, v.Value should be "" and v.Ciphertext holds the vault block.
func SetGlobalVaultVar(db *sql.DB, v VaultVar, now time.Time) error {
	val := v.Value
	cipher := ""
	if v.IsSecret {
		val = ""
		cipher = v.Ciphertext
	}
	_, err := db.Exec(`INSERT INTO vault_vars (scope, scope_id, key, value, ciphertext, is_secret, updated_at)
		VALUES ('global', 0, ?, ?, ?, ?, ?)
		ON CONFLICT(scope, scope_id, key) DO UPDATE SET
			value = excluded.value,
			ciphertext = excluded.ciphertext,
			is_secret = excluded.is_secret,
			updated_at = excluded.updated_at`,
		v.Key, val, cipher, b2i(v.IsSecret), now.Unix())
	if err != nil {
		return fmt.Errorf("store vault variable: %w", err)
	}
	return nil
}

// GetGlobalVaultVar fetches one global entry by key, including its ciphertext if encrypted.
func GetGlobalVaultVar(db *sql.DB, key string) (VaultVar, error) {
	var v VaultVar
	var isSec int
	err := db.QueryRow(`SELECT key, value, ciphertext, is_secret, updated_at FROM vault_vars WHERE scope = 'global' AND scope_id = 0 AND key = ?`, key).
		Scan(&v.Key, &v.Value, &v.Ciphertext, &isSec, &v.UpdatedAt)
	if err == sql.ErrNoRows {
		return VaultVar{}, ErrNotFound
	}
	if err != nil {
		return VaultVar{}, fmt.Errorf("read vault variable: %w", err)
	}
	v.IsSecret = isSec == 1
	if v.IsSecret {
		v.Value = ""
	}
	return v, nil
}

// DeleteGlobalVaultVar removes one global entry by key.
func DeleteGlobalVaultVar(db *sql.DB, key string) error {
	res, err := db.Exec(`DELETE FROM vault_vars WHERE scope = 'global' AND scope_id = 0 AND key = ?`, key)
	if err != nil {
		return fmt.Errorf("delete vault variable: %w", err)
	}
	return expectRow(res)
}

func ReadScopeVaultVars(db *sql.DB, scope string, scopeID int64) ([]VaultVar, error) {
	rows, err := db.Query(`SELECT key, value, ciphertext, is_secret, updated_at FROM vault_vars WHERE scope = ? AND scope_id = ?`, scope, scopeID)
	if err != nil {
		return nil, fmt.Errorf("read variables: %w", err)
	}
	defer rows.Close()
	vars := []VaultVar{}
	for rows.Next() {
		var v VaultVar
		var isSec int
		if err := rows.Scan(&v.Key, &v.Value, &v.Ciphertext, &isSec, &v.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read a variable: %w", err)
		}
		v.IsSecret = isSec == 1
		if v.IsSecret {
			v.Value = ""
		}
		vars = append(vars, v)
	}
	return sortVaultVars(vars), rows.Err()
}

func SetScopeVaultVars(db *sql.DB, scope string, ownerID int64, vars []VaultVar, now time.Time) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()

	if scope != ScopeGlobal {
		ownerTable := map[string]string{ScopeGroup: "groups", ScopeHost: "hosts"}[scope]
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM `+ownerTable+` WHERE id = ?`, ownerID).Scan(&n); err != nil {
			return fmt.Errorf("find the owner: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
	}

	if _, err := tx.Exec(`DELETE FROM vault_vars WHERE scope = ? AND scope_id = ?`, scope, ownerID); err != nil {
		return fmt.Errorf("clear the variables: %w", err)
	}
	ts := now.Unix()
	for _, v := range vars {
		val := v.Value
		cipher := ""
		if v.IsSecret {
			val = ""
			cipher = v.Ciphertext
		}
		u := v.UpdatedAt
		if u == 0 {
			u = ts
		}
		if _, err := tx.Exec(`INSERT INTO vault_vars (scope, scope_id, key, value, ciphertext, is_secret, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			scope, ownerID, v.Key, val, cipher, b2i(v.IsSecret), u); err != nil {
			return fmt.Errorf("store a variable: %w", err)
		}
	}
	return tx.Commit()
}

func AllScopeVaultVars(db *sql.DB, scope string) (map[int64][]VaultVar, error) {
	rows, err := db.Query(`SELECT scope_id, key, value, ciphertext, is_secret, updated_at FROM vault_vars WHERE scope = ?`, scope)
	if err != nil {
		return nil, fmt.Errorf("read variables: %w", err)
	}
	defer rows.Close()
	out := map[int64][]VaultVar{}
	for rows.Next() {
		var id int64
		var v VaultVar
		var isSec int
		if err := rows.Scan(&id, &v.Key, &v.Value, &v.Ciphertext, &isSec, &v.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read a variable: %w", err)
		}
		v.IsSecret = isSec == 1
		if v.IsSecret {
			v.Value = ""
		}
		out[id] = append(out[id], v)
	}
	for id := range out {
		sortVaultVars(out[id])
	}
	return out, rows.Err()
}

func GroupVaultVars(db *sql.DB, groupID int64) ([]VaultVar, error) {
	return ReadScopeVaultVars(db, ScopeGroup, groupID)
}

func HostVaultVars(db *sql.DB, hostID int64) ([]VaultVar, error) {
	return ReadScopeVaultVars(db, ScopeHost, hostID)
}

func SetGroupVaultVars(db *sql.DB, groupID int64, vars []VaultVar, now time.Time) error {
	return SetScopeVaultVars(db, ScopeGroup, groupID, vars, now)
}

func SetHostVaultVars(db *sql.DB, hostID int64, vars []VaultVar, now time.Time) error {
	return SetScopeVaultVars(db, ScopeHost, hostID, vars, now)
}

func AllGroupVaultVars(db *sql.DB) (map[int64][]VaultVar, error) {
	return AllScopeVaultVars(db, ScopeGroup)
}

func AllHostVaultVars(db *sql.DB) (map[int64][]VaultVar, error) {
	return AllScopeVaultVars(db, ScopeHost)
}

// GroupInheritedVars returns global variables visible to a group, marked
// Overridden if the group defines the same key itself.
func GroupInheritedVars(db *sql.DB, groupID int64) ([]InheritedVar, error) {
	own, err := GroupVaultVars(db, groupID)
	if err != nil {
		return nil, err
	}
	ownKeys := map[string]bool{}
	for _, v := range own {
		ownKeys[v.Key] = true
	}
	globals, err := ListGlobalVaultVars(db)
	if err != nil {
		return nil, err
	}
	out := make([]InheritedVar, 0, len(globals))
	for _, g := range globals {
		out = append(out, InheritedVar{
			Key:        g.Key,
			Value:      g.Value,
			IsSecret:   g.IsSecret,
			Source:     ScopeGlobal,
			SourceName: "Global",
			Overridden: ownKeys[g.Key],
		})
	}
	return out, nil
}

// HostInheritedVars returns global and group variables inherited by a host in
// deterministic precedence order (host's groups override global; later sorted
// group names match Ansible group precedence).
func HostInheritedVars(db *sql.DB, hostID int64) ([]InheritedVar, error) {
	own, err := HostVaultVars(db, hostID)
	if err != nil {
		return nil, err
	}
	ownKeys := map[string]bool{}
	for _, v := range own {
		ownKeys[v.Key] = true
	}
	effective := map[string]InheritedVar{}

	globals, err := ListGlobalVaultVars(db)
	if err != nil {
		return nil, err
	}
	for _, g := range globals {
		effective[g.Key] = InheritedVar{
			Key:        g.Key,
			Value:      g.Value,
			IsSecret:   g.IsSecret,
			Source:     ScopeGlobal,
			SourceName: "Global",
			Overridden: ownKeys[g.Key],
		}
	}

	type gInfo struct {
		id   int64
		name string
	}
	var groups []gInfo
	if err := func() error {
		rows, err := db.Query(`SELECT g.id, g.name FROM group_hosts gh JOIN groups g ON g.id = gh.group_id WHERE gh.host_id = ? ORDER BY g.name`, hostID)
		if err != nil {
			return fmt.Errorf("list host groups: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var gi gInfo
			if err := rows.Scan(&gi.id, &gi.name); err != nil {
				return fmt.Errorf("scan host group: %w", err)
			}
			groups = append(groups, gi)
		}
		return rows.Err()
	}(); err != nil {
		return nil, err
	}

	for _, gi := range groups {
		gvars, err := GroupVaultVars(db, gi.id)
		if err != nil {
			return nil, err
		}
		for _, gv := range gvars {
			effective[gv.Key] = InheritedVar{
				Key:        gv.Key,
				Value:      gv.Value,
				IsSecret:   gv.IsSecret,
				Source:     "group:" + gi.name,
				SourceName: gi.name,
				Overridden: ownKeys[gv.Key],
			}
		}
	}

	out := make([]InheritedVar, 0, len(effective))
	for _, item := range effective {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// VaultFingerprint returns a short hash of a stored ciphertext so config drift
// detection notices secret rotation without ever revealing the secret.
func VaultFingerprint(ciphertext string) string {
	sum := sha256.Sum256([]byte(ciphertext))
	return hex.EncodeToString(sum[:6])
}
