package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	_ "modernc.org/sqlite"

	"infra-node/internal/store"
)

const maxRestoreFileBytes = 512 << 20 // 512 MiB guard per restored file

// SnapshotOptions configures an age-encrypted tar.gz snapshot of SQLite + keys/ + secrets/.
type SnapshotOptions struct {
	Recipient  string // one or more age1... public recipients (newline or comma separated)
	Passphrase string // alternative symmetric passphrase encryption
	OutPath    string // optional destination file path; empty creates a temp file
	Now        time.Time
}

// SnapshotResult describes a created encrypted archive on local disk before/after R2 upload.
type SnapshotResult struct {
	Path      string    `json:"path"`
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	FileCount int       `json:"file_count"`
	CreatedAt time.Time `json:"created_at"`
}

// RestoreOptions configures decryption and safe extraction of an encrypted backup archive.
type RestoreOptions struct {
	IdentityFile string
	Identities   string
	Passphrase   string
	Force        bool
}

// RestoreResult summarizes what was restored into targetDataDir.
type RestoreResult struct {
	DataDir   string `json:"data_dir"`
	FileCount int    `json:"file_count"`
}

// BackupObject describes an off-site encrypted backup stored in R2.
type BackupObject struct {
	Key          string `json:"key"`
	Filename     string `json:"filename"`
	SizeBytes    int64  `json:"size_bytes"`
	LastModified int64  `json:"last_modified"`
}

// R2ObjectClient captures the subset of *s3.Client used for backup upload/list/download.
type R2ObjectClient interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

func parseRecipients(opts SnapshotOptions) ([]age.Recipient, error) {
	var recips []age.Recipient
	if raw := strings.TrimSpace(opts.Recipient); raw != "" {
		normalized := strings.ReplaceAll(raw, ",", "\n")
		parsed, err := age.ParseRecipients(strings.NewReader(normalized)) //nolint:staticcheck // accept both X25519 (age1) and post-quantum (age1pq1) recipients
		if err != nil {
			return nil, fmt.Errorf("invalid age recipient: %w", err)
		}
		recips = append(recips, parsed...)
	}
	if opts.Passphrase != "" {
		r, err := age.NewScryptRecipient(opts.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("configure scrypt passphrase: %w", err)
		}
		recips = append(recips, r)
	}
	if len(recips) == 0 {
		return nil, errors.New("backup requires an age public recipient or passphrase")
	}
	return recips, nil
}

// CreateSnapshot takes an online consistent SQLite snapshot (VACUUM INTO),
// streams it together with <dataDir>/keys and <dataDir>/secrets directly into a
// gzip-compressed tar inside a native filippo.io/age encrypted archive so no
// unencrypted tar archive touches disk.
func CreateSnapshot(ctx context.Context, db *sql.DB, dataDir string, opts SnapshotOptions) (SnapshotResult, error) {
	if db == nil {
		return SnapshotResult{}, errors.New("database handle is required")
	}
	recips, err := parseRecipients(opts)
	if err != nil {
		return SnapshotResult{}, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	stageDir, err := os.MkdirTemp("", "infra-node-snap-*")
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("create staging directory: %w", err)
	}
	defer os.RemoveAll(stageDir)

	snapDB := filepath.Join(stageDir, store.DBFile)
	quoted := strings.ReplaceAll(filepath.ToSlash(snapDB), "'", "''")
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+quoted+"'"); err != nil { // #nosec G202 -- snapDB is inside os.MkdirTemp staging directory with single-quote escaping
		return SnapshotResult{}, fmt.Errorf("SQLite VACUUM INTO snapshot: %w", err)
	}

	filename := fmt.Sprintf("infra-node-%s.tar.gz.age", now.UTC().Format("20060102-150405"))
	outPath := strings.TrimSpace(opts.OutPath)
	var outFile *os.File
	if outPath == "" {
		f, err := os.CreateTemp("", "infra-node-backup-*.tar.gz.age")
		if err != nil {
			return SnapshotResult{}, fmt.Errorf("create output archive: %w", err)
		}
		outFile = f
		outPath = f.Name()
	} else {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
			return SnapshotResult{}, fmt.Errorf("create output directory: %w", err)
		}
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- outPath configured by admin CLI/R2 backup handler
		if err != nil {
			return SnapshotResult{}, fmt.Errorf("open output archive: %w", err)
		}
		outFile = f
		filename = filepath.Base(outPath)
	}
	_ = os.Chmod(outPath, 0o600)

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.Remove(outPath)
		}
	}()

	ageW, err := age.Encrypt(outFile, recips...)
	if err != nil {
		_ = outFile.Close()
		return SnapshotResult{}, fmt.Errorf("start age encryption: %w", err)
	}
	gzW := gzip.NewWriter(ageW)
	tarW := tar.NewWriter(gzW)

	count := 0
	if err := addTarFile(tarW, snapDB, store.DBFile, 0o600, now); err != nil {
		_ = tarW.Close()
		_ = gzW.Close()
		_ = ageW.Close()
		_ = outFile.Close()
		return SnapshotResult{}, err
	}
	count++

	for _, sub := range []string{"keys", "secrets"} {
		base := filepath.Join(dataDir, sub)
		n, err := addTarDir(tarW, base, sub)
		if err != nil {
			_ = tarW.Close()
			_ = gzW.Close()
			_ = ageW.Close()
			_ = outFile.Close()
			return SnapshotResult{}, err
		}
		count += n
	}

	if err := tarW.Close(); err != nil {
		_ = gzW.Close()
		_ = ageW.Close()
		_ = outFile.Close()
		return SnapshotResult{}, fmt.Errorf("finalize tar: %w", err)
	}
	if err := gzW.Close(); err != nil {
		_ = ageW.Close()
		_ = outFile.Close()
		return SnapshotResult{}, fmt.Errorf("finalize gzip: %w", err)
	}
	if err := ageW.Close(); err != nil {
		_ = outFile.Close()
		return SnapshotResult{}, fmt.Errorf("finalize age encryption: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		return SnapshotResult{}, fmt.Errorf("flush archive: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return SnapshotResult{}, fmt.Errorf("close archive: %w", err)
	}
	st, err := os.Stat(outPath)
	if err != nil {
		return SnapshotResult{}, err
	}
	cleanupOnErr = false
	return SnapshotResult{
		Path:      outPath,
		Filename:  filename,
		SizeBytes: st.Size(),
		FileCount: count,
		CreatedAt: now,
	}, nil
}

func addTarFile(tw *tar.Writer, srcPath, arcName string, mode int64, modTime time.Time) error {
	f, err := os.Open(srcPath) // #nosec G304 -- srcPath comes from controlled staging dir / WalkDir under dataDir
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcPath, err)
	}
	if modTime.IsZero() {
		modTime = st.ModTime()
	}
	hdr := &tar.Header{
		Name:    path.Clean(filepath.ToSlash(arcName)),
		Size:    st.Size(),
		Mode:    mode,
		ModTime: modTime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header %s: %w", arcName, err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("write tar body %s: %w", arcName, err)
	}
	return nil
}

func addTarDir(tw *tar.Writer, rootDir, prefix string) (int, error) {
	if _, err := os.Stat(rootDir); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("stat %s: %w", rootDir, err)
	}
	count := 0
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			return err
		}
		arcName := path.Join(prefix, filepath.ToSlash(rel))
		mode := int64(0o600)
		if strings.HasSuffix(d.Name(), ".pub") || d.Name() == "known_hosts" {
			mode = 0o644
		}
		if err := addTarFile(tw, p, arcName, mode, info.ModTime()); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}

func parseIdentities(opts RestoreOptions) ([]age.Identity, error) {
	var ids []age.Identity
	if p := strings.TrimSpace(opts.IdentityFile); p != "" {
		f, err := os.Open(p) // #nosec G304 -- admin CLI identity file path
		if err != nil {
			return nil, fmt.Errorf("open age identity file: %w", err)
		}
		defer f.Close()
		parsed, err := age.ParseIdentities(f)
		if err != nil {
			return nil, fmt.Errorf("parse age identity file: %w", err)
		}
		ids = append(ids, parsed...)
	}
	if raw := strings.TrimSpace(opts.Identities); raw != "" {
		parsed, err := age.ParseIdentities(strings.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parse age identity: %w", err)
		}
		ids = append(ids, parsed...)
	}
	if opts.Passphrase != "" {
		id, err := age.NewScryptIdentity(opts.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("configure scrypt passphrase: %w", err)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("restore requires an age identity key or passphrase")
	}
	return ids, nil
}

func sanitizeArchiveMember(name string) (string, error) {
	cleaned := path.Clean(strings.TrimPrefix(filepath.ToSlash(name), "./"))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	if cleaned == store.DBFile || strings.HasPrefix(cleaned, "keys/") || strings.HasPrefix(cleaned, "secrets/") || cleaned == "keys" || cleaned == "secrets" {
		return cleaned, nil
	}
	return "", fmt.Errorf("unexpected archive member %q", name)
}

// RestoreFromArchive decrypts an age archive, validates SQLite integrity in a staging
// directory first, and installs infra-node.db, keys/, and secrets/ into targetDataDir.
func RestoreFromArchive(ctx context.Context, archivePath, targetDataDir string, opts RestoreOptions) (RestoreResult, error) {
	if strings.TrimSpace(archivePath) == "" {
		return RestoreResult{}, errors.New("archive path is required")
	}
	if strings.TrimSpace(targetDataDir) == "" {
		return RestoreResult{}, errors.New("target data directory is required")
	}
	ids, err := parseIdentities(opts)
	if err != nil {
		return RestoreResult{}, err
	}

	destDB := filepath.Join(targetDataDir, store.DBFile)
	if !opts.Force {
		if st, err := os.Stat(destDB); err == nil && st.Size() > 0 {
			return RestoreResult{}, fmt.Errorf("%s already exists (use --force to replace it)", destDB)
		}
	}

	f, err := os.Open(archivePath) // #nosec G304 -- archivePath supplied by restore caller/download temp file
	if err != nil {
		return RestoreResult{}, fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	dec, err := age.Decrypt(f, ids...)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("decrypt archive: %w", err)
	}
	gzR, err := gzip.NewReader(dec)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gzR.Close() }()

	stageDir, err := os.MkdirTemp("", "infra-node-restore-*")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("create restore staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	tr := tar.NewReader(gzR)
	filesRestored := 0
	hasDB := false
	for {
		if err := ctx.Err(); err != nil {
			return RestoreResult{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return RestoreResult{}, fmt.Errorf("read tar entry: %w", err)
		}
		safeRel, err := sanitizeArchiveMember(hdr.Name)
		if err != nil {
			return RestoreResult{}, err
		}
		if hdr.Typeflag == tar.TypeDir {
			if safeRel != "keys" && safeRel != "secrets" && !strings.HasPrefix(safeRel, "keys/") && !strings.HasPrefix(safeRel, "secrets/") {
				continue
			}
			if err := os.MkdirAll(filepath.Join(stageDir, filepath.FromSlash(safeRel)), 0o700); err != nil {
				return RestoreResult{}, err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return RestoreResult{}, fmt.Errorf("unsupported tar entry type %q for %s", hdr.Typeflag, safeRel)
		}
		if hdr.Size < 0 || hdr.Size > maxRestoreFileBytes {
			return RestoreResult{}, fmt.Errorf("archive member %s exceeds allowed size", safeRel)
		}

		dst := filepath.Join(stageDir, filepath.FromSlash(safeRel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return RestoreResult{}, err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- safeRel validated by cleanArchiveRelPath inside stageDir
		if err != nil {
			return RestoreResult{}, fmt.Errorf("stage %s: %w", safeRel, err)
		}
		n, copyErr := io.CopyN(out, tr, hdr.Size)
		closeErr := out.Close()
		if copyErr != nil {
			return RestoreResult{}, fmt.Errorf("extract %s: %w", safeRel, copyErr)
		}
		if n != hdr.Size {
			return RestoreResult{}, fmt.Errorf("extract %s: short read (%d/%d bytes)", safeRel, n, hdr.Size)
		}
		if closeErr != nil {
			return RestoreResult{}, closeErr
		}
		if safeRel == store.DBFile {
			hasDB = true
		}
		filesRestored++
	}
	if !hasDB {
		return RestoreResult{}, fmt.Errorf("archive does not contain %s", store.DBFile)
	}

	// Verify restored SQLite database opens and passes integrity check before touching targetDataDir.
	if err := verifySQLiteQuickCheck(ctx, filepath.Join(stageDir, store.DBFile)); err != nil {
		return RestoreResult{}, err
	}

	if err := os.MkdirAll(targetDataDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("prepare data directory: %w", err)
	}
	// Remove stale WAL/SHM files so SQLite never replays old transactions onto the restored DB.
	_ = os.Remove(destDB + "-wal")
	_ = os.Remove(destDB + "-shm")

	if err := copyTree(stageDir, targetDataDir); err != nil {
		return RestoreResult{}, fmt.Errorf("install restored files: %w", err)
	}
	return RestoreResult{
		DataDir:   targetDataDir,
		FileCount: filesRestored,
	}, nil
}

func verifySQLiteQuickCheck(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open restored database: %w", err)
	}
	defer db.Close()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&res); err != nil {
		return fmt.Errorf("verify restored database: %w", err)
	}
	if strings.ToLower(res) != "ok" {
		return fmt.Errorf("restored database failed quick_check: %s", res)
	}
	return nil
}

func copyTree(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		data, err := os.ReadFile(p) // #nosec G122,G304 -- p comes from WalkDir over internal MkdirTemp stageDir after rel check
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if strings.HasSuffix(d.Name(), ".pub") || d.Name() == "known_hosts" {
			mode = 0o644
		}
		if err := os.WriteFile(dst, data, mode); err != nil { // #nosec G703 -- dst is filepath.Join(dstRoot, rel) where rel came from stageDir WalkDir
			return err
		}
		return os.Chmod(dst, mode)
	})
}

// BackupPrefix joins the user's R2 prefix with the backups subfolder cleanly.
func BackupPrefix(prefix string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	if p == "" {
		p = "infra-node"
	}
	return path.Join(p, "backups")
}

// UploadToR2 streams archivePath directly to R2 at objectKey.
func UploadToR2(ctx context.Context, client R2ObjectClient, bucket, objectKey, archivePath string) error {
	f, err := os.Open(archivePath) // #nosec G304 -- archivePath is local snapshot file created by CreateSnapshot // #nosec G304 -- archivePath supplied by restore caller/download temp file
	if err != nil {
		return fmt.Errorf("open archive for upload: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat archive for upload: %w", err)
	}
	contentType := "application/octet-stream"
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(objectKey),
		Body:          f,
		ContentLength: aws.Int64(st.Size()),
		ContentType:   aws.String(contentType),
	})
	if err != nil {
		return fmt.Errorf("upload %s to R2 bucket %q: %w", objectKey, bucket, err)
	}
	return nil
}

// DownloadFromR2 fetches objectKey from R2 into dstPath with mode 0600.
func DownloadFromR2(ctx context.Context, client R2ObjectClient, bucket, objectKey, dstPath string) error {
	out, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(objectKey),
	})
	if err != nil {
		return fmt.Errorf("download %s from R2 bucket %q: %w", objectKey, bucket, err)
	}
	defer out.Body.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- dstPath controlled by restore caller/temp file
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, out.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return err
	}
	return f.Close()
}

// ListR2Backups lists off-site backup archives stored under prefix newest-first.
func ListR2Backups(ctx context.Context, client R2ObjectClient, bucket, prefix string) ([]BackupObject, error) {
	bPrefix := BackupPrefix(prefix) + "/"
	resp, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket),
		Prefix: aws.String(bPrefix),
	})
	if err != nil {
		return nil, fmt.Errorf("list R2 backups: %w", err)
	}
	out := make([]BackupObject, 0, len(resp.Contents))
	for _, obj := range resp.Contents {
		key := aws.ToString(obj.Key)
		if key == "" || strings.HasSuffix(key, "/") {
			continue
		}
		var lm int64
		if obj.LastModified != nil {
			lm = obj.LastModified.Unix()
		}
		out = append(out, BackupObject{
			Key:          key,
			Filename:     path.Base(key),
			SizeBytes:    aws.ToInt64(obj.Size),
			LastModified: lm,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastModified != out[j].LastModified {
			return out[i].LastModified > out[j].LastModified
		}
		return out[i].Key > out[j].Key
	})
	return out, nil
}
