package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrStackNameTaken = errors.New("Another Terraform stack already has that name.")

// TFStack stores a raw-HCL Custom Terraform Stack (OD-47 Stage 9, OD-49 Stage 10)
// whose execution workspace and state are completely isolated from Machines.
type TFStack struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	ProviderKind  string `json:"provider_kind"`
	Environment   string `json:"environment"`
	TargetID      int64  `json:"target_id"`
	HCLContent    string `json:"hcl_content"`
	LastAppliedAt int64  `json:"last_applied_at,omitempty"`
	UpdatedAt     int64  `json:"updated_at"`
	CreatedAt     int64  `json:"created_at"`
}

func (st TFStack) EffectiveProviderKind() string {
	if st.ProviderKind == "" {
		return "proxmox"
	}
	return st.ProviderKind
}

func (st TFStack) EffectiveEnvironment() string {
	if st.Environment == "" {
		return EnvProd
	}
	return st.Environment
}

func scanTFStack(row hostScanner) (TFStack, error) {
	var st TFStack
	err := row.Scan(&st.ID, &st.Name, &st.Title, &st.Description, &st.ProviderKind, &st.Environment, &st.TargetID, &st.HCLContent, &st.LastAppliedAt, &st.UpdatedAt, &st.CreatedAt)
	if err != nil {
		return TFStack{}, err
	}
	return st, nil
}

const stackColumns = `id, name, title, description, provider_kind, environment, target_id, hcl_content, last_applied_at, updated_at, created_at`

func ListStacks(db *sql.DB) ([]TFStack, error) {
	rows, err := db.Query(`SELECT ` + stackColumns + ` FROM tf_stacks ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("list Terraform stacks: %w", err)
	}
	defer rows.Close()
	out := []TFStack{}
	for rows.Next() {
		st, err := scanTFStack(rows)
		if err != nil {
			return nil, fmt.Errorf("read Terraform stack: %w", err)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func GetStack(db *sql.DB, id int64) (TFStack, error) {
	st, err := scanTFStack(db.QueryRow(`SELECT `+stackColumns+` FROM tf_stacks WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TFStack{}, ErrNotFound
	}
	if err != nil {
		return TFStack{}, fmt.Errorf("read Terraform stack: %w", err)
	}
	return st, nil
}

func CreateStack(db *sql.DB, st TFStack, now time.Time) (TFStack, error) {
	ts := now.Unix()
	kind := st.EffectiveProviderKind()
	env := st.EffectiveEnvironment()
	if !ValidEnvironment(env) {
		return TFStack{}, ErrInvalidEnvironment
	}
	res, err := db.Exec(`INSERT INTO tf_stacks (name, title, description, provider_kind, environment, target_id, hcl_content, last_applied_at, updated_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		st.Name, st.Title, st.Description, kind, env, st.TargetID, st.HCLContent, ts, ts)
	if isUniqueViolation(err) {
		return TFStack{}, ErrStackNameTaken
	}
	if err != nil {
		return TFStack{}, fmt.Errorf("create Terraform stack: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return TFStack{}, err
	}
	return GetStack(db, id)
}

func UpdateStack(db *sql.DB, st TFStack, now time.Time) (TFStack, error) {
	kind := st.EffectiveProviderKind()
	env := st.EffectiveEnvironment()
	if !ValidEnvironment(env) {
		return TFStack{}, ErrInvalidEnvironment
	}
	res, err := db.Exec(`UPDATE tf_stacks SET name = ?, title = ?, description = ?, provider_kind = ?, environment = ?, target_id = ?, hcl_content = ?, updated_at = ? WHERE id = ?`,
		st.Name, st.Title, st.Description, kind, env, st.TargetID, st.HCLContent, now.Unix(), st.ID)
	if isUniqueViolation(err) {
		return TFStack{}, ErrStackNameTaken
	}
	if err != nil {
		return TFStack{}, fmt.Errorf("update Terraform stack: %w", err)
	}
	if err := expectRow(res); err != nil {
		return TFStack{}, err
	}
	return GetStack(db, st.ID)
}

func MarkStackApplied(db *sql.DB, id int64, at time.Time) error {
	res, err := db.Exec(`UPDATE tf_stacks SET last_applied_at = ? WHERE id = ?`, at.Unix(), id)
	if err != nil {
		return fmt.Errorf("record stack apply: %w", err)
	}
	return expectRow(res)
}

func DeleteStack(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM tf_stacks WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete Terraform stack: %w", err)
	}
	return expectRow(res)
}
