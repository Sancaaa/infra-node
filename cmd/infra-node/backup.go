package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"infra-node/internal/backup"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func backupCommand(args []string) error {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := flags.String("data", defaultData, "the folder with the database, keys and secrets")
	outPath := flags.String("out", "", "optional local output path (.tar.gz.age)")
	recipient := flags.String("recipient", "", "age public recipient (age1...); defaults to Settings if configured")
	passEnv := flags.String("passphrase-env", "INFRA_NODE_BACKUP_PASSPHRASE", "environment variable holding an optional encryption passphrase")
	localOnly := flags.Bool("local-only", false, "write local encrypted archive without uploading to Cloudflare R2")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return errors.New("do not run this as root. Run it as the service's user: sudo -u infra-node infra-node backup ...")
	}

	dbPath := filepath.Join(*dataDir, store.DBFile)
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no database found at %s (pass -data DIR)", dbPath)
		}
		return err
	}
	db, err := store.OpenDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	recip := strings.TrimSpace(*recipient)
	if recip == "" {
		if cfg, err := store.GetSettings(db, "backup_"); err == nil {
			recip = strings.TrimSpace(cfg["backup_age_recipient"])
		}
	}

	var passphrase string
	if recip == "" {
		if *passEnv != "" {
			passphrase = os.Getenv(*passEnv)
		}
		if passphrase == "" {
			pw, err := askNewPassword()
			if err != nil {
				return err
			}
			passphrase = pw
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	dest := strings.TrimSpace(*outPath)
	if *localOnly && dest == "" {
		dest = fmt.Sprintf("infra-node-%s.tar.gz.age", time.Now().UTC().Format("20060102-150405"))
	}

	snap, err := backup.CreateSnapshot(ctx, db, *dataDir, backup.SnapshotOptions{
		Recipient:  recip,
		Passphrase: passphrase,
		OutPath:    dest,
	})
	if err != nil {
		return err
	}
	keepLocal := dest != ""
	if !keepLocal {
		defer os.Remove(snap.Path)
	}

	if *localOnly {
		fmt.Printf("Encrypted local backup created: %s (%d files, %d bytes)\n", snap.Path, snap.FileCount, snap.SizeBytes)
		return nil
	}

	r2Cfg, err := store.GetStateBackendConfig(db)
	if err != nil {
		return err
	}
	if strings.TrimSpace(r2Cfg.Endpoint) == "" || strings.TrimSpace(r2Cfg.Bucket) == "" {
		return errors.New("Cloudflare R2 endpoint/bucket is not configured in Settings (or pass -local-only -out FILE)")
	}
	sec, err := tf.LoadR2Secrets(tf.R2SecretPath(*dataDir))
	if err != nil {
		return fmt.Errorf("load R2 credentials: %w", err)
	}
	client, err := tf.NewR2S3Client(ctx, r2Cfg.Endpoint, r2Cfg.Region, sec)
	if err != nil {
		return err
	}
	objKey := backup.BackupPrefix(r2Cfg.Prefix) + "/" + snap.Filename
	if err := backup.UploadToR2(ctx, client, r2Cfg.Bucket, objKey, snap.Path); err != nil {
		return err
	}

	_ = store.SetSetting(db, "backup_last_at", fmt.Sprintf("%d", time.Now().Unix()))
	_ = store.SetSetting(db, "backup_last_error", "")
	_ = store.SetSetting(db, "backup_last_key", objKey)
	fmt.Printf("Uploaded encrypted backup to r2://%s/%s (%d files, %d bytes)\n", r2Cfg.Bucket, objKey, snap.FileCount, snap.SizeBytes)
	if keepLocal {
		fmt.Printf("Local copy kept at: %s\n", snap.Path)
	}
	return nil
}

func restoreCommand(args []string) error {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := flags.String("data", defaultData, "target folder where infra-node.db, keys/ and secrets/ will be restored")
	fromFile := flags.String("from", "", "local encrypted archive path (.tar.gz.age)")
	r2Key := flags.String("r2-key", "", "R2 object key to download and restore (e.g. infra-node/backups/infra-node-....tar.gz.age)")
	r2Endpoint := flags.String("r2-endpoint", os.Getenv("INFRA_NODE_R2_ENDPOINT"), "Cloudflare R2 S3 endpoint URL (for bare-metal R2 restore)")
	r2Bucket := flags.String("r2-bucket", os.Getenv("INFRA_NODE_R2_BUCKET"), "Cloudflare R2 bucket name (for bare-metal R2 restore)")
	identityFile := flags.String("identity", "", "path to age identity private key file")
	passEnv := flags.String("passphrase-env", "INFRA_NODE_BACKUP_PASSPHRASE", "environment variable holding the decryption passphrase")
	force := flags.Bool("force", false, "overwrite an existing infra-node.db in -data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return errors.New("do not run this as root. Run it as the service's user: sudo -u infra-node infra-node restore ...")
	}

	srcPath := strings.TrimSpace(*fromFile)
	key := strings.TrimSpace(*r2Key)
	if (srcPath == "" && key == "") || (srcPath != "" && key != "") {
		return errors.New("specify exactly one of -from FILE or -r2-key KEY")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if key != "" {
		endpoint := strings.TrimSpace(*r2Endpoint)
		bucket := strings.TrimSpace(*r2Bucket)
		sec := tf.R2Secrets{
			AccessKeyID:     strings.TrimSpace(os.Getenv("INFRA_NODE_R2_ACCESS_KEY_ID")),
			SecretAccessKey: strings.TrimSpace(os.Getenv("INFRA_NODE_R2_SECRET_ACCESS_KEY")),
		}
		if sec.AccessKeyID == "" {
			if diskSec, err := tf.LoadR2Secrets(tf.R2SecretPath(*dataDir)); err == nil {
				sec = diskSec
			}
		}
		if endpoint == "" || bucket == "" || sec.AccessKeyID == "" || sec.SecretAccessKey == "" {
			return errors.New("R2 restore requires -r2-endpoint, -r2-bucket, INFRA_NODE_R2_ACCESS_KEY_ID, and INFRA_NODE_R2_SECRET_ACCESS_KEY")
		}
		client, err := tf.NewR2S3Client(ctx, endpoint, "auto", sec)
		if err != nil {
			return err
		}
		tmpFile, err := os.CreateTemp("", "infra-node-restore-*.tar.gz.age")
		if err != nil {
			return err
		}
		srcPath = tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(srcPath)

		if err := backup.DownloadFromR2(ctx, client, bucket, key, srcPath); err != nil {
			return err
		}
	}

	var passphrase string
	if strings.TrimSpace(*identityFile) == "" {
		if *passEnv != "" {
			passphrase = os.Getenv(*passEnv)
		}
		if passphrase == "" {
			pw, _, err := readPassword("Backup decryption passphrase: ")
			if err != nil {
				return err
			}
			passphrase = pw
		}
	}

	res, err := backup.RestoreFromArchive(ctx, srcPath, *dataDir, backup.RestoreOptions{
		IdentityFile: strings.TrimSpace(*identityFile),
		Passphrase:   passphrase,
		Force:        *force,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Restored %d files into %s\n", res.FileCount, res.DataDir)
	return nil
}
