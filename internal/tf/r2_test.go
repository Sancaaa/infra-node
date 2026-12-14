package tf

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestR2SecretsAndBackendConfigIsolation(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	secPath := R2SecretPath(dataDir)
	want := R2Secrets{
		AccessKeyID:     "r2-access-key-123",
		SecretAccessKey: "r2-secret-key-xyz-987",
	}
	if err := SaveR2Secrets(secPath, want); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(secPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("secret file mode = %o, want 0600", info.Mode().Perm())
		}
	}
	got, err := LoadR2Secrets(secPath)
	if err != nil || got != want {
		t.Fatalf("LoadR2Secrets = %+v, err=%v", got, err)
	}

	cfg := R2BackendConfig{
		Enabled:     true,
		Endpoint:    "https://acct123.r2.cloudflarestorage.com/",
		Bucket:      "infra-tf",
		Region:      "auto",
		Prefix:      "/prod-cluster/",
		UseLockfile: true,
	}
	validated, err := ValidateR2Config(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if validated.Endpoint != "https://acct123.r2.cloudflarestorage.com" || validated.Prefix != "prod-cluster" {
		t.Fatalf("unexpected validated config: %+v", validated)
	}
	if gotKey := BackendKey(validated.Prefix, "aws", 7); gotKey != "prod-cluster/aws/7/terraform.tfstate" {
		t.Fatalf("BackendKey = %q", gotKey)
	}

	// Ensure ephemeral -backend-config embeds explicit R2 keys & endpoints rather than AWS_* env.
	tempCfgPath, err := WriteBackendConfigTemp("prod-cluster/aws/7/terraform.tfstate", validated, want)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tempCfgPath)
	raw, err := os.ReadFile(tempCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, needle := range []string{
		`bucket                      = "infra-tf"`,
		`key                         = "prod-cluster/aws/7/terraform.tfstate"`,
		`access_key                  = "r2-access-key-123"`,
		`secret_key                  = "r2-secret-key-xyz-987"`,
		`endpoints                   = { s3 = "https://acct123.r2.cloudflarestorage.com" }`,
		`use_lockfile                = true`,
		`skip_credentials_validation = true`,
		`use_path_style              = true`,
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("temp backend config missing %q\n%s", needle, text)
		}
	}

	// Workspace backend.tf toggle
	wsDir := filepath.Join(t.TempDir(), "ws")
	if err := SyncWorkspaceBackend(wsDir, true); err != nil {
		t.Fatal(err)
	}
	braw, err := os.ReadFile(filepath.Join(wsDir, "backend.tf"))
	if err != nil || !strings.Contains(string(braw), `backend "s3" {}`) {
		t.Fatalf("backend.tf = %q err=%v", string(braw), err)
	}
	if err := SyncWorkspaceBackend(wsDir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "backend.tf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected backend.tf removed, stat err = %v", err)
	}

	// Delete R2 secrets
	if err := DeleteR2Secrets(secPath); err != nil {
		t.Fatal(err)
	}
	if HasR2Secrets(secPath) {
		t.Fatal("expected R2 secrets deleted")
	}
}

func TestValidateR2ConfigRejectsInvalid(t *testing.T) {
	t.Parallel()
	if _, err := ValidateR2Config(R2BackendConfig{Endpoint: "http://insecure.example.com", Bucket: "b"}); err == nil {
		t.Fatal("expected http endpoint rejection")
	}
	if _, err := ValidateR2Config(R2BackendConfig{Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "bad/bucket"}); err == nil {
		t.Fatal("expected bucket with slash rejection")
	}
}

func TestTestR2ConnectionWithMock(t *testing.T) {
	t.Parallel()
	var seen string
	err := TestR2ConnectionWith(context.Background(), "my-bucket", func(ctx context.Context, bucket string) error {
		seen = bucket
		return nil
	})
	if err != nil || seen != "my-bucket" {
		t.Fatalf("expected success for my-bucket, got err=%v seen=%q", err, seen)
	}
	err = TestR2ConnectionWith(context.Background(), "my-bucket", func(ctx context.Context, bucket string) error {
		return errors.New("403 Forbidden")
	})
	if err == nil || !strings.Contains(err.Error(), "403 Forbidden") {
		t.Fatalf("expected wrapped HeadBucket error, got %v", err)
	}
}
