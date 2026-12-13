package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"infra-node/internal/store"
)

type memR2 struct {
	objs map[string][]byte
}

func (m *memR2) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	m.objs[aws.ToString(in.Key)] = b
	return &s3.PutObjectOutput{}, nil
}

func (m *memR2) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	b, ok := m.objs[aws.ToString(in.Key)]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (m *memR2) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	prefix := aws.ToString(in.Prefix)
	now := time.Now().UTC()
	var contents []types.Object
	for k, v := range m.objs {
		if strings.HasPrefix(k, prefix) {
			sz := int64(len(v))
			key := k
			contents = append(contents, types.Object{
				Key:          &key,
				Size:         &sz,
				LastModified: &now,
			})
		}
	}
	return &s3.ListObjectsV2Output{Contents: contents}, nil
}

func seedBackupDataDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keys", "id_ed25519"), []byte("PRIVATE-SSH-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keys", "id_ed25519.pub"), []byte("ssh-ed25519 AAAATEST\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets", "r2-backend.json"), []byte(`{"access_key_id":"ak","secret_access_key":"sk"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotAndRestoreRoundTripPassphraseAndX25519(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	seedBackupDataDir(t, srcDir)

	db, err := store.OpenDB(filepath.Join(srcDir, store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := store.CreateUser(db, "admin1", "correct horse battery", store.RoleAdmin); err != nil {
		t.Fatal(err)
	}

	// 1) Symmetric passphrase snapshot + mocked R2 upload/download + restore
	snap, err := CreateSnapshot(ctx, db, srcDir, SnapshotOptions{
		Passphrase: "very-strong-passphrase",
		Now:        time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("CreateSnapshot passphrase: %v", err)
	}
	defer os.Remove(snap.Path)
	if snap.FileCount != 4 || snap.SizeBytes == 0 {
		t.Fatalf("unexpected snapshot result: %+v", snap)
	}

	r2 := &memR2{objs: map[string][]byte{}}
	objKey := BackupPrefix("prod") + "/" + snap.Filename
	if err := UploadToR2(ctx, r2, "my-bucket", objKey, snap.Path); err != nil {
		t.Fatal(err)
	}
	listed, err := ListR2Backups(ctx, r2, "my-bucket", "prod")
	if err != nil || len(listed) != 1 || listed[0].Key != objKey {
		t.Fatalf("ListR2Backups = %+v err=%v", listed, err)
	}

	dlPath := filepath.Join(t.TempDir(), "downloaded.tar.gz.age")
	if err := DownloadFromR2(ctx, r2, "my-bucket", objKey, dlPath); err != nil {
		t.Fatal(err)
	}

	dstDir := t.TempDir()
	res, err := RestoreFromArchive(ctx, dlPath, dstDir, RestoreOptions{
		Passphrase: "very-strong-passphrase",
	})
	if err != nil {
		t.Fatalf("RestoreFromArchive passphrase: %v", err)
	}
	if res.FileCount != 4 {
		t.Fatalf("FileCount = %d, want 4", res.FileCount)
	}

	// Verify restored SQLite DB has admin1 and secrets match
	restoredDB, err := store.OpenDB(filepath.Join(dstDir, store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.CountUsers(restoredDB)
	restoredDB.Close()
	if err != nil || n != 1 {
		t.Fatalf("restored users = %d, err=%v", n, err)
	}
	secRaw, err := os.ReadFile(filepath.Join(dstDir, "secrets", "r2-backend.json"))
	if err != nil || !strings.Contains(string(secRaw), `"secret_access_key":"sk"`) {
		t.Fatalf("restored secret mismatch: %q err=%v", string(secRaw), err)
	}

	// Non-force restore over existing DB must refuse
	if _, err := RestoreFromArchive(ctx, dlPath, dstDir, RestoreOptions{
		Passphrase: "very-strong-passphrase",
	}); err == nil {
		t.Fatal("expected refusal without Force")
	}

	// 2) Asymmetric X25519 age recipient round-trip
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	snapX, err := CreateSnapshot(ctx, db, srcDir, SnapshotOptions{
		Recipient: id.Recipient().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(snapX.Path)

	dstX := t.TempDir()
	if _, err := RestoreFromArchive(ctx, snapX.Path, dstX, RestoreOptions{
		Identities: id.String(),
	}); err != nil {
		t.Fatalf("RestoreFromArchive X25519: %v", err)
	}
}

func TestRestoreRejectsPathTraversal(t *testing.T) {
	var buf bytes.Buffer
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	aw, err := age.Encrypt(&buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(aw)
	tw := tar.NewWriter(gz)
	payload := []byte("evil")
	_ = tw.WriteHeader(&tar.Header{
		Name: "../etc/cron.d/pwn",
		Size: int64(len(payload)),
		Mode: 0o600,
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	_ = aw.Close()

	badPath := filepath.Join(t.TempDir(), "bad.age")
	if err := os.WriteFile(badPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = RestoreFromArchive(context.Background(), badPath, t.TempDir(), RestoreOptions{
		Identities: id.String(),
		Force:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "unsafe archive path") {
		t.Fatalf("expected unsafe archive path rejection, got %v", err)
	}
}
