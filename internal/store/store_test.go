package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func openTestDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	// Closed before the temp folder is removed: Windows cannot delete an open file.
	t.Cleanup(func() { db.Close() })
	return db
}

func schemaVersion(t *testing.T, db *sql.DB) int {
	t.Helper()
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

func TestNewDatabaseGetsEveryMigration(t *testing.T) {
	db := openTestDB(t, filepath.Join(t.TempDir(), DBFile))

	if got := schemaVersion(t, db); got != len(migrations) {
		t.Errorf("schema version = %d, want %d", got, len(migrations))
	}
	// The table of migration 1 exists and works.
	if _, err := db.Exec(`INSERT INTO settings (key, value) VALUES ('a', 'b')`); err != nil {
		t.Errorf("settings table: %v", err)
	}
}

// A migration must never run twice: opening again keeps the data and does not
// fail with "table already exists".
func TestOpeningAgainKeepsTheData(t *testing.T) {
	path := filepath.Join(t.TempDir(), DBFile)
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO settings (key, value) VALUES ('kept', 'yes')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db = openTestDB(t, path)
	var value string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'kept'`).Scan(&value); err != nil || value != "yes" {
		t.Fatalf("after the second open: value=%q err=%v", value, err)
	}
}

func TestDatabaseFromANewerVersionIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), DBFile)
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if db, err := OpenDB(path); err == nil {
		db.Close()
		t.Fatal("a database from a newer version was opened")
	} else if !strings.Contains(err.Error(), "newer version") {
		t.Errorf("the error does not say why: %v", err)
	}
}

func TestPrepareDirCreatesItPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	warning, err := PrepareDir(dir)
	if err != nil || warning != "" {
		t.Fatalf("warning=%q err=%v", warning, err)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("the directory was not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("mode %04o, want 0700", info.Mode().Perm())
	}
}

func TestPrepareDirWarnsAboutAnOpenOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits to check")
	}
	dir := t.TempDir()

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	warning, err := PrepareDir(dir)
	if err != nil || !strings.Contains(warning, "chmod 700") {
		t.Errorf("0755: warning=%q err=%v", warning, err)
	}
	// It only warns: the mode is the owner's to change.
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o755 {
		t.Errorf("PrepareDir changed the mode to %04o", info.Mode().Perm())
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if warning, err := PrepareDir(dir); err != nil || warning != "" {
		t.Errorf("0700: warning=%q err=%v", warning, err)
	}
}

func TestPrepareDirRefusesAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareDir(file); err == nil {
		t.Fatal("a file was accepted as the data directory")
	}
}

func TestMigration40PreservesDataAndAddsStage13Schema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), DBFile)

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 39; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 39`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO hosts (name, address, port, username, created_at) VALUES ('legacy-host', '10.0.0.5', 22, 'root', 1000)`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO groups (name, created_at) VALUES ('legacy-group', 1000)`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO tf_stacks (name, title, target_id, hcl_content, updated_at, created_at) VALUES ('legacy-stack', 'Legacy', 1, '', 1000, 1000)`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}

	hosts, err := ListHosts(db)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	if hosts[0].Name != "legacy-host" || hosts[0].Environment != EnvProd || hosts[0].JumpPort != 22 {
		t.Errorf("migrated host defaults = %+v", hosts[0])
	}

	groups, err := ListGroups(db)
	if err != nil || len(groups) != 1 {
		t.Fatalf("groups: %+v %v", groups, err)
	}
	if groups[0].Name != "legacy-group" || groups[0].Environment != EnvProd {
		t.Errorf("migrated group defaults = %+v", groups[0])
	}

	stacks, err := ListStacks(db)
	if err != nil || len(stacks) != 1 {
		t.Fatalf("stacks: %+v %v", stacks, err)
	}
	if stacks[0].Name != "legacy-stack" || stacks[0].Environment != EnvProd {
		t.Errorf("migrated stack defaults = %+v", stacks[0])
	}

	u, err := CreateUser(db, "scoped", "correct horse battery", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetUserGroupRoles(db, u.ID, []UserGroupRole{{GroupID: groups[0].ID, Role: RoleOperator}}); err != nil {
		t.Fatal(err)
	}
	gotRoles, err := ListUserGroupRoles(db, u.ID)
	if err != nil || len(gotRoles) != 1 || gotRoles[0].Role != RoleOperator || gotRoles[0].GroupName != "legacy-group" {
		t.Fatalf("user_group_roles = %+v, err=%v", gotRoles, err)
	}
}

func TestMigration41AddsTelegramAndDriftSnoozes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), DBFile)

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 40`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}

	u, err := CreateUser(db, "alice", "correct horse battery", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, _, err := NewTelegramCode(db, u.ID, now)
	if err != nil || code == "" {
		t.Fatalf("NewTelegramCode: %q, %v", code, err)
	}
	uid, uname, ok, err := ConsumeTelegramCode(db, code, 991234, now.Add(time.Minute))
	if err != nil || !ok || uid != u.ID || uname != "alice" {
		t.Fatalf("ConsumeTelegramCode: uid=%d uname=%q ok=%v err=%v", uid, uname, ok, err)
	}
	// Single-use: second consume returns false.
	if _, _, ok2, err := ConsumeTelegramCode(db, code, 991234, now.Add(time.Minute)); err != nil || ok2 {
		t.Fatalf("expected single-use failure, got ok=%v err=%v", ok2, err)
	}
	chatID, linked, err := LinkedTelegramChat(db, u.ID)
	if err != nil || !linked || chatID != 991234 {
		t.Fatalf("LinkedTelegramChat: chat=%d linked=%v err=%v", chatID, linked, err)
	}

	sn, err := UpsertDriftSnooze(db, DriftSnooze{
		Kind:      "terraform",
		TargetKey: "web-ct-1",
		TargetID:  1,
		Reason:    "Planned weekend resize",
		SnoozedBy: "alice",
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(24 * time.Hour).Unix(),
	})
	if err != nil || sn.ID == 0 {
		t.Fatalf("UpsertDriftSnooze: %+v %v", sn, err)
	}
	if snoozed, err := IsDriftSnoozed(db, "terraform", "web-ct-1", now.Add(time.Hour)); err != nil || !snoozed {
		t.Fatalf("IsDriftSnoozed = %v, %v", snoozed, err)
	}
	if snoozed, err := IsDriftSnoozed(db, "terraform", "web-ct-1", now.Add(25*time.Hour)); err != nil || snoozed {
		t.Fatalf("IsDriftSnoozed after expiry = %v, %v", snoozed, err)
	}
}

func TestMigration42Stage15Tables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), DBFile)

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 41; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 41`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}

	now := time.Now()
	r2, err := SaveStateBackendConfig(db, StateBackendConfig{
		Enabled:     true,
		Endpoint:    "https://acct123.r2.cloudflarestorage.com/",
		Bucket:      "infra-tf-state",
		Region:      "auto",
		Prefix:      "/prod-v1/",
		UseLockfile: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Enabled || r2.Endpoint != "https://acct123.r2.cloudflarestorage.com" || r2.Prefix != "prod-v1" || !r2.UseLockfile {
		t.Fatalf("unexpected R2 config: %+v", r2)
	}
	if err := MarkStateMigrated(db, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	r2Reloaded, err := GetStateBackendConfig(db)
	if err != nil || r2Reloaded.MigratedAt == 0 {
		t.Fatalf("GetStateBackendConfig after migrate: %+v err=%v", r2Reloaded, err)
	}

	gsync, err := SaveGitSyncConfig(db, GitSyncConfig{
		Enabled:    true,
		RepoURL:    "git@github.com:example/infra-mirror.git",
		Branch:     "main",
		KnownHosts: "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		AutoPush:   true,
	}, now)
	if err != nil || !gsync.Enabled || !gsync.AutoPush {
		t.Fatalf("SaveGitSyncConfig: %+v err=%v", gsync, err)
	}
	if err := UpdateGitSyncStatus(db, "abc1234", "", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	src, err := CreateGitSource(db, GitSource{
		Name:         "base-hardening",
		Kind:         "playbook",
		TargetName:   "Base Hardening",
		Environment:  EnvStaging,
		RepoURL:      "git@github.com:example/playbooks.git",
		Ref:          "v1.2.0",
		FilePath:     "playbooks/hardening.yml",
		ProviderKind: "proxmox",
	}, now)
	if err != nil || src.ID == 0 || src.Environment != EnvStaging {
		t.Fatalf("CreateGitSource: %+v err=%v", src, err)
	}
	if err := UpdateGitSourceStatus(db, src.ID, "deadbeef", "", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := ListGitSources(db)
	if err != nil || len(list) != 1 || list[0].LastCommit != "deadbeef" {
		t.Fatalf("ListGitSources: %+v err=%v", list, err)
	}
	if err := DeleteGitSource(db, src.ID); err != nil {
		t.Fatal(err)
	}
}

func TestMigration43Stage17RunsAndPruning(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), DBFile)

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 42; i++ {
		if _, err := rawDB.Exec(migrations[i]); err != nil {
			rawDB.Close()
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 42`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	db := openTestDB(t, dbPath)
	if got := schemaVersion(t, db); got != len(migrations) {
		t.Fatalf("schema version = %d, want %d", got, len(migrations))
	}

	now := time.Now()
	created, err := CreateRun(db, RunRecord{
		Kind:       "config",
		Action:     "config.apply",
		Target:     "group web",
		TargetMeta: RunTargetMeta{Endpoint: "/api/configure", GroupID: 1, Mode: "apply", Environment: EnvStaging},
		UserID:     1,
		Username:   "admin",
		Status:     RunStatusRunning,
		Tags:       "nginx,tls",
		LimitExpr:  "web-1,web-2",
		StartedAt:  now.Unix(),
	})
	if err != nil || created.ID == "" {
		t.Fatalf("CreateRun: %+v err=%v", created, err)
	}
	if err := FinishRun(db, created.ID, RunStatusFailed, []string{"web-2"}, "1 failed", "TASK [nginx] fatal: [web-2]", now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := GetRun(db, created.ID)
	if err != nil || got.Status != RunStatusFailed || len(got.FailedHosts) != 1 || got.FailedHosts[0] != "web-2" || got.TargetMeta.GroupID != 1 {
		t.Fatalf("GetRun: %+v err=%v", got, err)
	}

	// Create 3 more newer runs and prune to keep newest 2
	for i := 1; i <= 3; i++ {
		_, err := CreateRun(db, RunRecord{
			Kind:       "playbook",
			Action:     "playbook.preview",
			Target:     "smoke",
			Status:     RunStatusOK,
			DryRun:     true,
			StartedAt:  now.Add(time.Duration(i) * time.Minute).Unix(),
			FinishedAt: now.Add(time.Duration(i)*time.Minute + time.Second).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := PruneOldRuns(db, 2)
	if err != nil || pruned != 2 {
		t.Fatalf("PruneOldRuns = %d err=%v (want 2)", pruned, err)
	}
	rem, err := ListRuns(db, RunListFilter{})
	if err != nil || len(rem) != 2 {
		t.Fatalf("remaining runs = %+v err=%v", rem, err)
	}
}
