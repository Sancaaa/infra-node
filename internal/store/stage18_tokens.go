package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	ScopeReadInventory   = "read:inventory"
	ScopeTriggerGitSync  = "trigger:git_sync"
	ScopeTriggerPlaybook = "trigger:playbook"
)

var (
	ErrTokenNameTaken = errors.New("An API token with that name already exists.")
	ErrBadTokenName   = errors.New("Token name must be 1 to 64 letters, digits, spaces, dots, underscores, or hyphens.")
	ErrBadTokenScope  = errors.New("Select at least one valid scope: read:inventory, trigger:git_sync, or trigger:playbook.")
	ErrBadTokenExpiry = errors.New("Token expiry must be between 1 and 365 days in the future.")
	tokenNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
)

// APIToken is the non-secret metadata for a scoped CI/CD API token.
// Raw token strings and SHA-256 digests are never included here.
type APIToken struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Scopes     []string `json:"scopes"`
	CreatedBy  string   `json:"created_by"`
	ExpiresAt  int64    `json:"expires_at"`
	LastUsedAt int64    `json:"last_used_at"`
	RevokedAt  int64    `json:"revoked_at"`
	CreatedAt  int64    `json:"created_at"`
}

func (t APIToken) HasScope(want string) bool {
	return want != "" && slices.Contains(t.Scopes, want)
}

func ParseTokenScopes(raw []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range raw {
		s = strings.TrimSpace(s)
		switch s {
		case ScopeReadInventory, ScopeTriggerGitSync, ScopeTriggerPlaybook:
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		case "":
		default:
			return nil, ErrBadTokenScope
		}
	}
	if len(out) == 0 {
		return nil, ErrBadTokenScope
	}
	sort.Strings(out)
	return out, nil
}

func hashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// CreateAPIToken generates a 256-bit random CI/CD bearer token, persists only
// its SHA-256 digest, and returns the metadata + one-time plaintext token.
func CreateAPIToken(db *sql.DB, name string, scopes []string, createdBy string, expiresAt, now time.Time) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	if !tokenNameRe.MatchString(name) {
		return APIToken{}, "", ErrBadTokenName
	}
	cleanScopes, err := ParseTokenScopes(scopes)
	if err != nil {
		return APIToken{}, "", err
	}
	if !expiresAt.After(now) || expiresAt.Sub(now) > 366*24*time.Hour {
		return APIToken{}, "", ErrBadTokenExpiry
	}

	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return APIToken{}, "", fmt.Errorf("generate api token: %w", err)
	}
	plaintext := "inf_" + hex.EncodeToString(rnd[:])
	digest := hashAPIToken(plaintext)
	prefix := plaintext[:12] // "inf_" + 8 hex chars
	scopesCSV := strings.Join(cleanScopes, ",")

	res, err := db.Exec(
		`INSERT INTO api_tokens (name, token_hash, prefix, scopes, created_by, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		name, digest, prefix, scopesCSV, createdBy, expiresAt.Unix(), now.Unix(),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return APIToken{}, "", ErrTokenNameTaken
		}
		return APIToken{}, "", fmt.Errorf("create api token: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return APIToken{}, "", err
	}
	return APIToken{
		ID:        id,
		Name:      name,
		Prefix:    prefix,
		Scopes:    cleanScopes,
		CreatedBy: createdBy,
		ExpiresAt: expiresAt.Unix(),
		CreatedAt: now.Unix(),
	}, plaintext, nil
}

func ListAPITokens(db *sql.DB) ([]APIToken, error) {
	rows, err := db.Query(
		`SELECT id, name, prefix, scopes, created_by, expires_at, last_used_at, revoked_at, created_at
		 FROM api_tokens ORDER BY id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var tok APIToken
		var scopesCSV string
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.Prefix, &scopesCSV, &tok.CreatedBy, &tok.ExpiresAt, &tok.LastUsedAt, &tok.RevokedAt, &tok.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan api token: %w", err)
		}
		if scopesCSV != "" {
			tok.Scopes = strings.Split(scopesCSV, ",")
		} else {
			tok.Scopes = []string{}
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// AuthenticateAPIToken verifies a presented bearer token by SHA-256 digest,
// checks revocation, expiry, and creator account active status, and updates
// last_used_at.
func AuthenticateAPIToken(db *sql.DB, raw string, now time.Time) (APIToken, User, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "inf_") || len(raw) != 68 {
		return APIToken{}, User{}, ErrNotFound
	}
	digest := hashAPIToken(raw)
	var tok APIToken
	var scopesCSV string
	var u User
	var disabled int
	err := db.QueryRow(
		`SELECT t.id, t.name, t.prefix, t.scopes, t.created_by, t.expires_at, t.last_used_at, t.revoked_at, t.created_at,
		        u.id, u.username, u.role, u.disabled, u.totp_enabled, u.created_at
		 FROM api_tokens t
		 JOIN users u ON u.username = t.created_by
		 WHERE t.token_hash = ?`,
		digest,
	).Scan(
		&tok.ID, &tok.Name, &tok.Prefix, &scopesCSV, &tok.CreatedBy, &tok.ExpiresAt, &tok.LastUsedAt, &tok.RevokedAt, &tok.CreatedAt,
		&u.ID, &u.Username, &u.Role, &disabled, &u.TOTPEnabled, &u.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, User{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, User{}, fmt.Errorf("authenticate api token: %w", err)
	}
	u.Disabled = disabled != 0
	if u.Disabled || tok.RevokedAt > 0 || tok.ExpiresAt <= now.Unix() {
		return APIToken{}, User{}, ErrNotFound
	}
	if scopesCSV != "" {
		tok.Scopes = strings.Split(scopesCSV, ",")
	}
	_, _ = db.Exec(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now.Unix(), tok.ID)
	tok.LastUsedAt = now.Unix()
	return tok, u, nil
}

func RevokeAPIToken(db *sql.DB, id int64, now time.Time) error {
	res, err := db.Exec(`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, now.Unix(), id)
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		var exists int
		if err := db.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE id = ?`, id).Scan(&exists); err == nil && exists == 0 {
			return ErrNotFound
		}
	}
	return nil
}

func DeleteAPIToken(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete api token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
