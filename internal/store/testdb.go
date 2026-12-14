package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var (
	testTemplateOnce sync.Once
	testTemplateData []byte
	testTemplateErr  error
)

func loadTestTemplate() ([]byte, error) {
	testTemplateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "store-template-*")
		if err != nil {
			testTemplateErr = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()

		tmplPath := filepath.Join(dir, DBFile)
		db, err := OpenDB(tmplPath)
		if err != nil {
			testTemplateErr = err
			return
		}
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = db.Close()

		testTemplateData, testTemplateErr = os.ReadFile(tmplPath) // #nosec G304 -- tmplPath is created inside os.MkdirTemp
	})
	return testTemplateData, testTemplateErr
}

// OpenTestDB opens a migrated test database at path, copying a pre-migrated
// template database when path does not exist yet so repeated test setups avoid
// re-running the full schema migration sequence.
func OpenTestDB(tb testing.TB, path string) *sql.DB {
	tb.Helper()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		data, tmplErr := loadTestTemplate()
		if tmplErr != nil {
			tb.Fatalf("prepare test template database: %v", tmplErr)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil { // #nosec G304,G703 -- path is a test database inside t.TempDir()
			tb.Fatalf("seed test database %s: %v", path, err)
		}
	}
	db, err := OpenDB(path)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	return db
}
