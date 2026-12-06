package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrBlueprintNameTaken = errors.New("Another custom blueprint already has that name.")
	ErrGuardrailRuleTaken = errors.New("Another guardrail rule already has that name.")
)

type BlueprintDefaults struct {
	Cores         int      `json:"cores,omitempty"`
	MemoryMB      int      `json:"memory_mb,omitempty"`
	DiskGB        int      `json:"disk_gb,omitempty"`
	SwapMB        *int     `json:"swap_mb,omitempty"`
	PoolID        string   `json:"pool_id,omitempty"`
	Storage       string   `json:"storage,omitempty"`
	Bridge        string   `json:"bridge,omitempty"`
	Template      string   `json:"template,omitempty"`
	VMSource      string   `json:"vm_source,omitempty"`
	TemplateVMID  int      `json:"template_vm_id,omitempty"`
	CloudImage    string   `json:"cloud_image,omitempty"`
	SSHUser       string   `json:"ssh_user,omitempty"`
	IPMode        string   `json:"ip_mode,omitempty"`
	VLANID        int      `json:"vlan_id,omitempty"`
	DNSServers    []string `json:"dns_servers,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	OnBoot        *bool    `json:"on_boot,omitempty"`
	Nesting       *bool    `json:"nesting,omitempty"`
	AgentEnabled  *bool    `json:"agent_enabled,omitempty"`
	AgentTrim     bool     `json:"agent_trim,omitempty"`
	SerialConsole bool     `json:"serial_console,omitempty"`
	AutoConfigure bool     `json:"auto_configure,omitempty"`
	GroupIDs      []int64  `json:"group_ids,omitempty"`
}

type BlueprintSchema struct {
	Defaults     BlueprintDefaults `json:"defaults"`
	LockedFields []string          `json:"locked_fields"`
	MaxCores     int               `json:"max_cores,omitempty"`
	MaxMemoryMB  int               `json:"max_memory_mb,omitempty"`
	MaxDiskGB    int               `json:"max_disk_gb,omitempty"`
}

type CustomBlueprint struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	TargetID    int64           `json:"target_id"`
	SchemaJSON  string          `json:"-"`
	Schema      BlueprintSchema `json:"schema"`
	UpdatedAt   int64           `json:"updated_at"`
	CreatedAt   int64           `json:"created_at"`
}

func scanBlueprint(row hostScanner) (CustomBlueprint, error) {
	var bp CustomBlueprint
	err := row.Scan(&bp.ID, &bp.Name, &bp.Title, &bp.Description, &bp.Kind, &bp.TargetID, &bp.SchemaJSON, &bp.UpdatedAt, &bp.CreatedAt)
	if err != nil {
		return CustomBlueprint{}, err
	}
	if bp.SchemaJSON != "" {
		_ = json.Unmarshal([]byte(bp.SchemaJSON), &bp.Schema)
	}
	if bp.Schema.LockedFields == nil {
		bp.Schema.LockedFields = []string{}
	}
	return bp, nil
}

func ListCustomBlueprints(db *sql.DB) ([]CustomBlueprint, error) {
	rows, err := db.Query(`SELECT id, name, title, description, kind, target_id, schema_json, updated_at, created_at FROM custom_blueprints ORDER BY title, id`)
	if err != nil {
		return nil, fmt.Errorf("list custom blueprints: %w", err)
	}
	defer rows.Close()
	out := []CustomBlueprint{}
	for rows.Next() {
		bp, err := scanBlueprint(rows)
		if err != nil {
			return nil, fmt.Errorf("read custom blueprint: %w", err)
		}
		out = append(out, bp)
	}
	return out, rows.Err()
}

func GetCustomBlueprint(db *sql.DB, id int64) (CustomBlueprint, error) {
	bp, err := scanBlueprint(db.QueryRow(
		`SELECT id, name, title, description, kind, target_id, schema_json, updated_at, created_at FROM custom_blueprints WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomBlueprint{}, ErrNotFound
	}
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("read custom blueprint: %w", err)
	}
	return bp, nil
}

func GetCustomBlueprintByName(db *sql.DB, name string) (CustomBlueprint, error) {
	bp, err := scanBlueprint(db.QueryRow(
		`SELECT id, name, title, description, kind, target_id, schema_json, updated_at, created_at FROM custom_blueprints WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomBlueprint{}, ErrNotFound
	}
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("read custom blueprint: %w", err)
	}
	return bp, nil
}

func CreateCustomBlueprint(db *sql.DB, bp CustomBlueprint, now time.Time) (CustomBlueprint, error) {
	if bp.Schema.LockedFields == nil {
		bp.Schema.LockedFields = []string{}
	}
	raw, err := json.Marshal(bp.Schema)
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("encode blueprint schema: %w", err)
	}
	ts := now.Unix()
	res, err := db.Exec(`INSERT INTO custom_blueprints (name, title, description, kind, target_id, schema_json, updated_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		bp.Name, bp.Title, bp.Description, bp.Kind, bp.TargetID, string(raw), ts, ts)
	if isUniqueViolation(err) {
		return CustomBlueprint{}, ErrBlueprintNameTaken
	}
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("save custom blueprint: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return CustomBlueprint{}, err
	}
	return GetCustomBlueprint(db, id)
}

func UpdateCustomBlueprint(db *sql.DB, bp CustomBlueprint, now time.Time) (CustomBlueprint, error) {
	if bp.Schema.LockedFields == nil {
		bp.Schema.LockedFields = []string{}
	}
	raw, err := json.Marshal(bp.Schema)
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("encode blueprint schema: %w", err)
	}
	res, err := db.Exec(`UPDATE custom_blueprints SET name = ?, title = ?, description = ?, kind = ?, target_id = ?, schema_json = ?, updated_at = ? WHERE id = ?`,
		bp.Name, bp.Title, bp.Description, bp.Kind, bp.TargetID, string(raw), now.Unix(), bp.ID)
	if isUniqueViolation(err) {
		return CustomBlueprint{}, ErrBlueprintNameTaken
	}
	if err != nil {
		return CustomBlueprint{}, fmt.Errorf("update custom blueprint: %w", err)
	}
	if err := expectRow(res); err != nil {
		return CustomBlueprint{}, err
	}
	return GetCustomBlueprint(db, bp.ID)
}

func DeleteCustomBlueprint(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM custom_blueprints WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete custom blueprint: %w", err)
	}
	return expectRow(res)
}

// ------------------------------------------------------------------ guardrail rules

type GuardrailRule struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`   // all | lxc | vm
	Field     string `json:"field"`  // name | pool_id | storage | bridge | node | cores | memory_mb | disk_gb | swap_mb | vlan_id | tags | ip_mode | on_boot | nesting
	Op        string `json:"op"`     // required | starts_with | equals | lte | in
	Value     string `json:"value"`
	Action    string `json:"action"` // warn | block
	Message   string `json:"message"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

func scanGuardrailRule(row hostScanner) (GuardrailRule, error) {
	var r GuardrailRule
	var enabled int
	if err := row.Scan(&r.ID, &r.Name, &r.Kind, &r.Field, &r.Op, &r.Value, &r.Action, &r.Message, &enabled, &r.CreatedAt); err != nil {
		return GuardrailRule{}, err
	}
	r.Enabled = enabled == 1
	return r, nil
}

func ListGuardrailRules(db *sql.DB) ([]GuardrailRule, error) {
	rows, err := db.Query(`SELECT id, name, kind, field, op, value, action, message, enabled, created_at FROM guardrail_rules ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list guardrail rules: %w", err)
	}
	defer rows.Close()
	out := []GuardrailRule{}
	for rows.Next() {
		r, err := scanGuardrailRule(rows)
		if err != nil {
			return nil, fmt.Errorf("read guardrail rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func GetGuardrailRule(db *sql.DB, id int64) (GuardrailRule, error) {
	r, err := scanGuardrailRule(db.QueryRow(
		`SELECT id, name, kind, field, op, value, action, message, enabled, created_at FROM guardrail_rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return GuardrailRule{}, ErrNotFound
	}
	if err != nil {
		return GuardrailRule{}, fmt.Errorf("read guardrail rule: %w", err)
	}
	return r, nil
}

func CreateGuardrailRule(db *sql.DB, rule GuardrailRule, now time.Time) (GuardrailRule, error) {
	res, err := db.Exec(`INSERT INTO guardrail_rules (name, kind, field, op, value, action, message, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.Name, rule.Kind, rule.Field, rule.Op, rule.Value, rule.Action, rule.Message, b2i(rule.Enabled), now.Unix())
	if isUniqueViolation(err) {
		return GuardrailRule{}, ErrGuardrailRuleTaken
	}
	if err != nil {
		return GuardrailRule{}, fmt.Errorf("create guardrail rule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return GuardrailRule{}, err
	}
	return GetGuardrailRule(db, id)
}

func UpdateGuardrailRule(db *sql.DB, rule GuardrailRule) (GuardrailRule, error) {
	res, err := db.Exec(`UPDATE guardrail_rules SET name = ?, kind = ?, field = ?, op = ?, value = ?, action = ?, message = ?, enabled = ? WHERE id = ?`,
		rule.Name, rule.Kind, rule.Field, rule.Op, rule.Value, rule.Action, rule.Message, b2i(rule.Enabled), rule.ID)
	if isUniqueViolation(err) {
		return GuardrailRule{}, ErrGuardrailRuleTaken
	}
	if err != nil {
		return GuardrailRule{}, fmt.Errorf("update guardrail rule: %w", err)
	}
	if err := expectRow(res); err != nil {
		return GuardrailRule{}, err
	}
	return GetGuardrailRule(db, rule.ID)
}

func DeleteGuardrailRule(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM guardrail_rules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete guardrail rule: %w", err)
	}
	return expectRow(res)
}

// ------------------------------------------------------------------ draft machine requests

type MachineRequest struct {
	ID           int64    `json:"id"`
	RequestedBy  string   `json:"requested_by"`
	TargetID     int64    `json:"target_id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	PayloadJSON  string   `json:"payload_json"`
	Note         string   `json:"note"`
	Warnings     []string `json:"warnings"`
	Status       string   `json:"status"` // pending | approved | rejected
	DecisionBy   string   `json:"decision_by,omitempty"`
	DecisionNote string   `json:"decision_note,omitempty"`
	MachineID    int64    `json:"machine_id,omitempty"`
	CreatedAt    int64    `json:"created_at"`
	DecidedAt    int64    `json:"decided_at,omitempty"`
}

func scanMachineRequest(row hostScanner) (MachineRequest, error) {
	var r MachineRequest
	var wJSON string
	err := row.Scan(&r.ID, &r.RequestedBy, &r.TargetID, &r.Name, &r.Kind, &r.PayloadJSON, &r.Note, &wJSON, &r.Status, &r.DecisionBy, &r.DecisionNote, &r.MachineID, &r.CreatedAt, &r.DecidedAt)
	if err != nil {
		return MachineRequest{}, err
	}
	r.Warnings = []string{}
	if wJSON != "" {
		_ = json.Unmarshal([]byte(wJSON), &r.Warnings)
	}
	return r, nil
}

func ListMachineRequests(db *sql.DB) ([]MachineRequest, error) {
	rows, err := db.Query(`SELECT id, requested_by, target_id, name, kind, payload_json, note, warnings_json, status, decision_by, decision_note, machine_id, created_at, decided_at
		FROM machine_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list machine requests: %w", err)
	}
	defer rows.Close()
	out := []MachineRequest{}
	for rows.Next() {
		r, err := scanMachineRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("read machine request: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func GetMachineRequest(db *sql.DB, id int64) (MachineRequest, error) {
	r, err := scanMachineRequest(db.QueryRow(
		`SELECT id, requested_by, target_id, name, kind, payload_json, note, warnings_json, status, decision_by, decision_note, machine_id, created_at, decided_at
		FROM machine_requests WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return MachineRequest{}, ErrNotFound
	}
	if err != nil {
		return MachineRequest{}, fmt.Errorf("read machine request: %w", err)
	}
	return r, nil
}

func CreateMachineRequest(db *sql.DB, req MachineRequest, now time.Time) (MachineRequest, error) {
	if req.Warnings == nil {
		req.Warnings = []string{}
	}
	wJSON, _ := json.Marshal(req.Warnings)
	res, err := db.Exec(`INSERT INTO machine_requests (requested_by, target_id, name, kind, payload_json, note, warnings_json, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
		req.RequestedBy, req.TargetID, req.Name, req.Kind, req.PayloadJSON, req.Note, string(wJSON), now.Unix())
	if err != nil {
		return MachineRequest{}, fmt.Errorf("create machine request: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return MachineRequest{}, err
	}
	return GetMachineRequest(db, id)
}

func ResolveMachineRequest(db *sql.DB, id int64, status, decisionBy, decisionNote string, machineID int64, at time.Time) (MachineRequest, error) {
	res, err := db.Exec(`UPDATE machine_requests SET status = ?, decision_by = ?, decision_note = ?, machine_id = ?, decided_at = ? WHERE id = ? AND status = 'pending'`,
		status, decisionBy, decisionNote, machineID, at.Unix(), id)
	if err != nil {
		return MachineRequest{}, fmt.Errorf("resolve machine request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return MachineRequest{}, ErrNotFound
	}
	return GetMachineRequest(db, id)
}
