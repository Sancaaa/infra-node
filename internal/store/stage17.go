package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RunStatusRunning  = "running"
	RunStatusOK       = "ok"
	RunStatusFailed   = "failed"
	RunStatusCanceled = "canceled"

	DefaultMaxPersistedRuns = 250
	maxRunLogBytes          = 256 << 10
)

// RunTargetMeta stores structured launch context on a persisted run so
// partially failed Ansible runs can be retried cleanly in one click.
type RunTargetMeta struct {
	Endpoint    string   `json:"endpoint,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	HostID      int64    `json:"host_id,omitempty"`
	GroupID     int64    `json:"group_id,omitempty"`
	HostIDs     []int64  `json:"host_ids,omitempty"`
	Environment string   `json:"environment,omitempty"`
	TargetName  string   `json:"target_name,omitempty"`
	Role        string   `json:"role,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Playbook    string   `json:"playbook,omitempty"`
	Serial      int      `json:"serial,omitempty"`
}

// RunRecord represents one persisted dry-run or execution log accessible via #/runs/<id>.
type RunRecord struct {
	ID          string        `json:"id"`
	Kind        string        `json:"kind"`
	Action      string        `json:"action"`
	Target      string        `json:"target"`
	TargetMeta  RunTargetMeta `json:"target_meta"`
	UserID      int64         `json:"user_id"`
	Username    string        `json:"username"`
	Status      string        `json:"status"`
	DryRun      bool          `json:"dry_run"`
	Tags        string        `json:"tags,omitempty"`
	LimitExpr   string        `json:"limit_expr,omitempty"`
	FailedHosts []string      `json:"failed_hosts"`
	Summary     string        `json:"summary,omitempty"`
	LogText     string        `json:"log_text,omitempty"`
	StartedAt   int64         `json:"started_at"`
	FinishedAt  int64         `json:"finished_at"`
}

// NewRunID generates a random UUID v4 permalink ID.
func NewRunID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func truncateRunLog(text string) string {
	if len(text) <= maxRunLogBytes {
		return text
	}
	const marker = "\n...[log truncated cleanly at 256 KB]...\n"
	keep := maxRunLogBytes - len(marker)
	if keep <= 0 {
		return text[:maxRunLogBytes]
	}
	return text[:keep] + marker
}

// CreateRun inserts a persisted run record (either finished immediately or starting in 'running' state).
func CreateRun(db *sql.DB, rec RunRecord) (RunRecord, error) {
	if strings.TrimSpace(rec.ID) == "" {
		id, err := NewRunID()
		if err != nil {
			return RunRecord{}, err
		}
		rec.ID = id
	}
	if rec.Status == "" {
		rec.Status = RunStatusRunning
	}
	if rec.FailedHosts == nil {
		rec.FailedHosts = []string{}
	}
	if rec.StartedAt == 0 {
		rec.StartedAt = time.Now().Unix()
	}
	metaRaw, err := json.Marshal(rec.TargetMeta)
	if err != nil {
		return RunRecord{}, fmt.Errorf("encode run meta: %w", err)
	}
	failedRaw, err := json.Marshal(rec.FailedHosts)
	if err != nil {
		return RunRecord{}, fmt.Errorf("encode failed hosts: %w", err)
	}
	dry := 0
	if rec.DryRun {
		dry = 1
	}
	_, err = db.Exec(`INSERT INTO runs
		(id, kind, action, target, target_meta_json, user_id, username, status, dry_run, tags, limit_expr, failed_hosts_json, summary, log_text, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Kind, rec.Action, rec.Target, string(metaRaw), rec.UserID, rec.Username,
		rec.Status, dry, rec.Tags, rec.LimitExpr, string(failedRaw), rec.Summary, truncateRunLog(rec.LogText), rec.StartedAt, rec.FinishedAt)
	if err != nil {
		return RunRecord{}, fmt.Errorf("insert run: %w", err)
	}
	return GetRun(db, rec.ID)
}

// FinishRun updates a run's final status, failed_hosts_json, summary, log_text, and finished_at.
func FinishRun(db *sql.DB, id, status string, failedHosts []string, summary, logText string, finishedAt time.Time) error {
	if failedHosts == nil {
		failedHosts = []string{}
	}
	failedRaw, err := json.Marshal(failedHosts)
	if err != nil {
		return fmt.Errorf("encode failed hosts: %w", err)
	}
	ts := finishedAt.Unix()
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	res, err := db.Exec(`UPDATE runs SET status = ?, failed_hosts_json = ?, summary = ?, log_text = ?, finished_at = ? WHERE id = ?`,
		status, string(failedRaw), summary, truncateRunLog(logText), ts, id)
	if err != nil {
		return fmt.Errorf("finish run: %w", err)
	}
	return expectRow(res)
}

func scanRunRecord(s hostScanner, withLog bool) (RunRecord, error) {
	var rec RunRecord
	var metaJSON, failedJSON string
	var dry int
	if withLog {
		err := s.Scan(&rec.ID, &rec.Kind, &rec.Action, &rec.Target, &metaJSON, &rec.UserID, &rec.Username,
			&rec.Status, &dry, &rec.Tags, &rec.LimitExpr, &failedJSON, &rec.Summary, &rec.LogText, &rec.StartedAt, &rec.FinishedAt)
		if err != nil {
			return RunRecord{}, err
		}
	} else {
		err := s.Scan(&rec.ID, &rec.Kind, &rec.Action, &rec.Target, &metaJSON, &rec.UserID, &rec.Username,
			&rec.Status, &dry, &rec.Tags, &rec.LimitExpr, &failedJSON, &rec.Summary, &rec.StartedAt, &rec.FinishedAt)
		if err != nil {
			return RunRecord{}, err
		}
	}
	rec.DryRun = dry == 1
	if metaJSON != "" {
		_ = json.Unmarshal([]byte(metaJSON), &rec.TargetMeta)
	}
	rec.FailedHosts = []string{}
	if failedJSON != "" {
		_ = json.Unmarshal([]byte(failedJSON), &rec.FailedHosts)
	}
	return rec, nil
}

// GetRun returns the full persisted run record including log_text for #/runs/<id>.
func GetRun(db *sql.DB, id string) (RunRecord, error) {
	row := db.QueryRow(`SELECT id, kind, action, target, target_meta_json, user_id, username, status, dry_run, tags, limit_expr, failed_hosts_json, summary, log_text, started_at, finished_at
		FROM runs WHERE id = ?`, id)
	rec, err := scanRunRecord(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return RunRecord{}, ErrNotFound
	}
	if err != nil {
		return RunRecord{}, fmt.Errorf("read run: %w", err)
	}
	return rec, nil
}

// RunListFilter constrains ListRuns queries cleanly.
type RunListFilter struct {
	Status string
	Kind   string
	Limit  int
}

// ListRuns returns recent runs newest-first without full log bodies for fast listing.
func ListRuns(db *sql.DB, f RunListFilter) ([]RunRecord, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var conds []string
	var args []any
	if s := strings.TrimSpace(f.Status); s != "" {
		conds = append(conds, "status = ?")
		args = append(args, s)
	}
	if k := strings.TrimSpace(f.Kind); k != "" {
		conds = append(conds, "kind = ?")
		args = append(args, k)
	}
	query := `SELECT id, kind, action, target, target_meta_json, user_id, username, status, dry_run, tags, limit_expr, failed_hosts_json, summary, started_at, finished_at FROM runs`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `) // #nosec G202 -- conds are fixed literals with parameterized placeholders
	}
	query += ` ORDER BY started_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()
	out := []RunRecord{}
	for rows.Next() {
		rec, err := scanRunRecord(rows, false)
		if err != nil {
			return nil, fmt.Errorf("scan run: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// PruneOldRuns deletes older finished runs beyond maxKeep so SQLite stays compact.
func PruneOldRuns(db *sql.DB, maxKeep int) (int64, error) {
	if maxKeep <= 0 {
		maxKeep = DefaultMaxPersistedRuns
	}
	res, err := db.Exec(`DELETE FROM runs WHERE id IN (
		SELECT id FROM runs WHERE status != 'running'
		ORDER BY started_at DESC, rowid DESC
		LIMIT -1 OFFSET ?
	)`, maxKeep)
	if err != nil {
		return 0, fmt.Errorf("prune old runs: %w", err)
	}
	return res.RowsAffected()
}
