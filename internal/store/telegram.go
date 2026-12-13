package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const TelegramCodeValidity = 10 * time.Minute

// LinkedTelegramUser represents an active (non-disabled) user linked to a Telegram chat.
type LinkedTelegramUser struct {
	User   User
	ChatID int64
}

// NewTelegramCode creates a single-use SHA-256-hashed link code valid for 10 minutes.
// Any previous unconsumed code for userID is replaced atomically.
func NewTelegramCode(db *sql.DB, userID int64, now time.Time) (string, time.Time, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("generate telegram link code: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	expires := now.Add(TelegramCodeValidity)
	if _, err := db.Exec(
		`INSERT INTO telegram_codes (code_hash, user_id, expires_at) VALUES (?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at`,
		TokenID(code), userID, expires.Unix(),
	); err != nil {
		return "", time.Time{}, fmt.Errorf("store telegram link code: %w", err)
	}
	return code, expires, nil
}

// ConsumeTelegramCode verifies a /start code atomically, consumes it, and binds chatID to that user.
func ConsumeTelegramCode(db *sql.DB, code string, chatID int64, now time.Time) (userID int64, username string, ok bool, err error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, "", false, fmt.Errorf("begin telegram link: %w", err)
	}
	defer tx.Rollback()

	var expires int64
	err = tx.QueryRow(`SELECT user_id, expires_at FROM telegram_codes WHERE code_hash = ?`, TokenID(code)).Scan(&userID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, fmt.Errorf("read telegram link code: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM telegram_codes WHERE user_id = ?`, userID); err != nil {
		return 0, "", false, fmt.Errorf("consume telegram link code: %w", err)
	}

	var disabled int
	if err := tx.QueryRow(`SELECT username, disabled FROM users WHERE id = ?`, userID).Scan(&username, &disabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, "", false, tx.Commit()
		}
		return 0, "", false, fmt.Errorf("read telegram link user: %w", err)
	}
	if now.Unix() >= expires || disabled == 1 {
		return 0, "", false, tx.Commit()
	}

	if _, err := tx.Exec(`DELETE FROM telegram_links WHERE user_id = ? OR chat_id = ?`, userID, chatID); err != nil {
		return 0, "", false, fmt.Errorf("clear prior telegram link: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO telegram_links (user_id, chat_id, linked_at) VALUES (?, ?, ?)`, userID, chatID, now.Unix()); err != nil {
		return 0, "", false, fmt.Errorf("save telegram link: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, "", false, fmt.Errorf("commit telegram link: %w", err)
	}
	return userID, username, true, nil
}

// LinkedTelegramChat returns the Telegram chat_id linked to userID, if any.
func LinkedTelegramChat(db *sql.DB, userID int64) (int64, bool, error) {
	var chatID int64
	err := db.QueryRow(`SELECT chat_id FROM telegram_links WHERE user_id = ?`, userID).Scan(&chatID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read telegram link: %w", err)
	}
	return chatID, true, nil
}

// UnlinkTelegramChat removes any linked chat and pending link code for userID.
func UnlinkTelegramChat(db *sql.DB, userID int64) (bool, error) {
	res, err := db.Exec(`DELETE FROM telegram_links WHERE user_id = ?`, userID)
	if err != nil {
		return false, fmt.Errorf("delete telegram link: %w", err)
	}
	_, _ = db.Exec(`DELETE FROM telegram_codes WHERE user_id = ?`, userID)
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListLinkedTelegramUsers returns all enabled users who have a linked Telegram chat.
func ListLinkedTelegramUsers(db *sql.DB) ([]LinkedTelegramUser, error) {
	rows, err := db.Query(`
		SELECT u.id, u.username, u.role, u.disabled, u.totp_enabled, u.created_at, l.chat_id
		FROM telegram_links l
		JOIN users u ON u.id = l.user_id
		WHERE u.disabled = 0
		ORDER BY u.id`)
	if err != nil {
		return nil, fmt.Errorf("list linked telegram users: %w", err)
	}
	defer rows.Close()
	var out []LinkedTelegramUser
	for rows.Next() {
		var lu LinkedTelegramUser
		var disabled, totp int
		if err := rows.Scan(&lu.User.ID, &lu.User.Username, &lu.User.Role, &disabled, &totp, &lu.User.CreatedAt, &lu.ChatID); err != nil {
			return nil, fmt.Errorf("scan linked telegram user: %w", err)
		}
		lu.User.Disabled = disabled != 0
		lu.User.TOTPEnabled = totp != 0
		out = append(out, lu)
	}
	return out, rows.Err()
}

// DriftSnooze suppresses repeat Telegram alerts for a drifted target until ExpiresAt.
type DriftSnooze struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"` // "terraform" | "ansible"
	TargetKey string `json:"target_key"`
	TargetID  int64  `json:"target_id"`
	Reason    string `json:"reason"`
	SnoozedBy string `json:"snoozed_by"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

func ValidSnoozeKind(kind string) bool {
	return kind == "terraform" || kind == "ansible"
}

func UpsertDriftSnooze(db *sql.DB, s DriftSnooze) (DriftSnooze, error) {
	s.Kind = strings.ToLower(strings.TrimSpace(s.Kind))
	s.TargetKey = strings.TrimSpace(s.TargetKey)
	s.Reason = strings.TrimSpace(s.Reason)
	if !ValidSnoozeKind(s.Kind) {
		return DriftSnooze{}, errors.New("Snooze kind must be terraform or ansible.")
	}
	if s.TargetKey == "" {
		return DriftSnooze{}, errors.New("Target key is required.")
	}
	if s.Reason == "" || len(s.Reason) > 300 {
		return DriftSnooze{}, errors.New("Snooze reason must be 1 to 300 characters.")
	}
	_, err := db.Exec(`
		INSERT INTO drift_snoozes (kind, target_key, target_id, reason, snoozed_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, target_key) DO UPDATE SET
			target_id  = excluded.target_id,
			reason     = excluded.reason,
			snoozed_by = excluded.snoozed_by,
			created_at = excluded.created_at,
			expires_at = excluded.expires_at`,
		s.Kind, s.TargetKey, s.TargetID, s.Reason, s.SnoozedBy, s.CreatedAt, s.ExpiresAt,
	)
	if err != nil {
		return DriftSnooze{}, fmt.Errorf("save drift snooze: %w", err)
	}
	return GetDriftSnoozeByTarget(db, s.Kind, s.TargetKey)
}

func GetDriftSnooze(db *sql.DB, id int64) (DriftSnooze, error) {
	var s DriftSnooze
	err := db.QueryRow(`SELECT id, kind, target_key, target_id, reason, snoozed_by, created_at, expires_at FROM drift_snoozes WHERE id = ?`, id).
		Scan(&s.ID, &s.Kind, &s.TargetKey, &s.TargetID, &s.Reason, &s.SnoozedBy, &s.CreatedAt, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DriftSnooze{}, ErrNotFound
	}
	if err != nil {
		return DriftSnooze{}, fmt.Errorf("read drift snooze: %w", err)
	}
	return s, nil
}

func GetDriftSnoozeByTarget(db *sql.DB, kind, targetKey string) (DriftSnooze, error) {
	var s DriftSnooze
	err := db.QueryRow(`SELECT id, kind, target_key, target_id, reason, snoozed_by, created_at, expires_at FROM drift_snoozes WHERE kind = ? AND target_key = ?`, kind, targetKey).
		Scan(&s.ID, &s.Kind, &s.TargetKey, &s.TargetID, &s.Reason, &s.SnoozedBy, &s.CreatedAt, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DriftSnooze{}, ErrNotFound
	}
	if err != nil {
		return DriftSnooze{}, fmt.Errorf("read drift snooze: %w", err)
	}
	return s, nil
}

func DeleteDriftSnoozeByID(db *sql.DB, id int64) (bool, error) {
	res, err := db.Exec(`DELETE FROM drift_snoozes WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("delete drift snooze: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func DeleteDriftSnoozeByTarget(db *sql.DB, kind, targetKey string) (bool, error) {
	res, err := db.Exec(`DELETE FROM drift_snoozes WHERE kind = ? AND target_key = ?`, kind, targetKey)
	if err != nil {
		return false, fmt.Errorf("delete drift snooze: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func ListActiveDriftSnoozes(db *sql.DB, now time.Time) ([]DriftSnooze, error) {
	rows, err := db.Query(`
		SELECT id, kind, target_key, target_id, reason, snoozed_by, created_at, expires_at
		FROM drift_snoozes
		WHERE expires_at > ?
		ORDER BY expires_at ASC, id ASC`, now.Unix())
	if err != nil {
		return nil, fmt.Errorf("list drift snoozes: %w", err)
	}
	defer rows.Close()
	out := []DriftSnooze{}
	for rows.Next() {
		var s DriftSnooze
		if err := rows.Scan(&s.ID, &s.Kind, &s.TargetKey, &s.TargetID, &s.Reason, &s.SnoozedBy, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan drift snooze: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func IsDriftSnoozed(db *sql.DB, kind, targetKey string, now time.Time) (bool, error) {
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM drift_snoozes WHERE kind = ? AND target_key = ? AND expires_at > ?`, kind, targetKey, now.Unix()).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("check drift snooze: %w", err)
	}
	return count > 0, nil
}
