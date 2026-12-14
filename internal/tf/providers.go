package tf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Provider kinds supported by Custom Terraform Stacks (OD-49 Stage 10).
const (
	ProviderProxmox    = "proxmox"
	ProviderCloudflare = "cloudflare"
	ProviderAWS        = "aws"
)

var (
	cfAccountIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	awsRegionRe    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	awsAccessKeyRe = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
)

// CheckProviderKind validates a stack provider kind (defaulting empty to proxmox).
func CheckProviderKind(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return ProviderProxmox, nil
	}
	switch k {
	case ProviderProxmox, ProviderCloudflare, ProviderAWS:
		return k, nil
	default:
		return "", CheckError("Provider kind must be proxmox, cloudflare, or aws.")
	}
}

// CheckNonProxmoxKind validates a provider_targets row kind (cloudflare or aws).
func CheckNonProxmoxKind(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case ProviderCloudflare, ProviderAWS:
		return k, nil
	default:
		return "", CheckError("Provider target kind must be cloudflare or aws.")
	}
}

// ------------------------------------------------------------------ Cloudflare

type CloudflareTargetConfig struct {
	AccountID string `json:"account_id,omitempty"`
}

func CheckCloudflareAccountID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if !cfAccountIDRe.MatchString(s) {
		return "", CheckError("Cloudflare account ID must be 1 to 64 letters, digits, hyphens, or underscores.")
	}
	return s, nil
}

func CheckCloudflareAPIToken(token string) error {
	s := strings.TrimSpace(token)
	if s == "" || len(s) > 500 || strings.ContainsAny(s, " \t\r\n\x00") {
		return CheckError("Cloudflare API token must be one line with no spaces.")
	}
	return nil
}

func CloudflareSecretPath(dataDir string, targetID int64) string {
	return filepath.Join(dataDir, "secrets", fmt.Sprintf("cloudflare-%d.secret", targetID))
}

func SaveCloudflareSecret(path, token string) error {
	return writePrivate(path, []byte(strings.TrimSpace(token)+"\n"))
}

func LoadCloudflareSecret(path string) (string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path built from controlled dataDir/secrets
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read Cloudflare API token: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func HasCloudflareSecret(path string) bool {
	tok, err := LoadCloudflareSecret(path)
	return err == nil && tok != ""
}

// CloudflareEnv returns environment variables injected into Terraform subprocesses
// without logging or writing credentials into .tfvars.
func CloudflareEnv(token string) []string {
	if token == "" {
		return nil
	}
	return []string{"CLOUDFLARE_API_TOKEN=" + token}
}

// ------------------------------------------------------------------ AWS

type AWSTargetConfig struct {
	Region string `json:"region"`
}

type AWSCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

func CheckAWSRegion(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !awsRegionRe.MatchString(s) {
		return "", CheckError("Enter a valid AWS region (for example us-east-1 or ap-southeast-1).")
	}
	return s, nil
}

func CheckAWSAccessKeyID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !awsAccessKeyRe.MatchString(s) {
		return "", CheckError("AWS Access Key ID must be 16 to 128 uppercase letters and digits (for example AKIA...).")
	}
	return s, nil
}

func CheckAWSSecretKey(secret string) error {
	if secret == "" || len(secret) > 500 || strings.ContainsAny(secret, " \t\r\n\x00") {
		return CheckError("AWS Secret Access Key must be one line with no spaces.")
	}
	return nil
}

func CheckAWSSessionToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > 4096 || strings.ContainsAny(token, " \t\r\n\x00") {
		return CheckError("AWS Session Token must be one line with no spaces.")
	}
	return nil
}

func AWSSecretPath(dataDir string, targetID int64) string {
	return filepath.Join(dataDir, "secrets", fmt.Sprintf("aws-%d.json", targetID))
}

func SaveAWSSecrets(path string, creds AWSCredentials) error {
	raw, err := json.MarshalIndent(creds, "", "  ") // #nosec G117 -- intentionally serializes write-only STS credentials to mode-0600 file
	if err != nil {
		return fmt.Errorf("encode AWS credentials: %w", err)
	}
	return writePrivate(path, append(raw, '\n'))
}

func LoadAWSSecrets(path string) (AWSCredentials, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path built from controlled dataDir/secrets
	if errors.Is(err, fs.ErrNotExist) {
		return AWSCredentials{}, nil
	}
	if err != nil {
		return AWSCredentials{}, fmt.Errorf("read AWS credentials: %w", err)
	}
	var creds AWSCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return AWSCredentials{}, fmt.Errorf("parse AWS credentials: %w", err)
	}
	return creds, nil
}

func HasAWSSecrets(path string) bool {
	c, err := LoadAWSSecrets(path)
	return err == nil && c.AccessKeyID != "" && c.SecretAccessKey != ""
}

// AWSEnv returns environment variables injected into Terraform subprocesses
// without logging or writing credentials into .tfvars.
func AWSEnv(creds AWSCredentials, region string) []string {
	var env []string
	if creds.AccessKeyID != "" {
		env = append(env, "AWS_ACCESS_KEY_ID="+creds.AccessKeyID)
	}
	if creds.SecretAccessKey != "" {
		env = append(env, "AWS_SECRET_ACCESS_KEY="+creds.SecretAccessKey)
	}
	if creds.SessionToken != "" {
		env = append(env, "AWS_SESSION_TOKEN="+creds.SessionToken)
	}
	if region != "" {
		env = append(env, "AWS_DEFAULT_REGION="+region)
	}
	return env
}
