package tf

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Proxmox VE API client, validation, and 0600 secret storage (IM7). Everything
// uses stdlib net/http. The API token secret lives only in
// <data>/secrets/proxmox.tfvars.json and is scrubbed from errors.

type CheckError string

func (e CheckError) Error() string { return string(e) }

var (
	tokenIDRe       = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$`)
	targetNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	namingPrefixRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	proxmoxTagRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	machineNameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	pveIdentRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	templateRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:vztmpl/[A-Za-z0-9._+-]{1,200}$`)
	cloudImageRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:(import|iso)/[A-Za-z0-9._+-]{1,200}\.(?i:qcow2|img|raw)$`)
	snippetRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:snippets/[A-Za-z0-9._+-]{1,200}$`)
	mountSizeRe     = regexp.MustCompile(`^[1-9][0-9]{0,5}[MG]$`)
	cloudPkgRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,63}$`)
	sshUserRe       = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)
	diskInterfaceRe = regexp.MustCompile(`^(scsi([0-9]|[12][0-9]|30)|virtio([0-9]|1[0-5])|sata[0-5])$`)
	snapshotNameRe  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,39}$`)
)

func CheckTargetName(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !targetNameRe.MatchString(s) {
		return "", CheckError("Target name must be 1 to 63 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit (for example homelab-pve).")
	}
	return s, nil
}

func CheckNamingPrefix(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if !namingPrefixRe.MatchString(s) {
		return "", CheckError("Naming prefix must be 1 to 24 lowercase letters, digits, or hyphens, starting with a letter or digit (for example lab-).")
	}
	return s, nil
}

func CheckTags(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	if len(parts) > 8 {
		return "", CheckError("Specify at most 8 default tags.")
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		if !proxmoxTagRe.MatchString(p) {
			return "", CheckError("Each Proxmox tag must be 1 to 32 letters, digits, dots, hyphens, or underscores.")
		}
		low := strings.ToLower(p)
		if !seen[low] {
			seen[low] = true
			out = append(out, low)
		}
	}
	return strings.Join(out, ","), nil
}

func CheckEndpoint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00'\"") {
		return "", CheckError("Enter a Proxmox endpoint such as https://192.168.1.10:8006.")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", CheckError("The Proxmox endpoint must be an https:// address with no credentials or query, such as https://192.168.1.10:8006.")
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api2/json")
	return u.String(), nil
}

func CheckTokenID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !tokenIDRe.MatchString(s) {
		return "", CheckError("The API token ID must look like user@realm!tokenname (for example terraform@pve!infra).")
	}
	return s, nil
}

func CheckTokenSecret(secret string) error {
	if secret == "" || len(secret) > 500 || strings.ContainsAny(secret, " \t\r\n\x00") {
		return CheckError("The API token secret must be one line with no spaces.")
	}
	return nil
}

func CheckMachineName(name string) error {
	if !machineNameRe.MatchString(name) {
		return CheckError("A machine name is 1 to 63 characters: lowercase letters, digits and hyphens, starting and ending with a letter or digit.")
	}
	return nil
}

func CheckIdent(value, what string) error {
	if !pveIdentRe.MatchString(value) {
		return CheckError("Pick a valid " + what + ".")
	}
	return nil
}

func CheckTemplateID(tmpl string) error {
	if !templateRe.MatchString(tmpl) || strings.Contains(tmpl, "..") {
		return CheckError("Pick a valid container template (such as local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst).")
	}
	return nil
}

func CheckSSHUser(user string) error {
	if !sshUserRe.MatchString(user) {
		return CheckError("The SSH user is 1 to 32 characters: lowercase letters, digits, dot, dash or underscore, starting with a letter or underscore.")
	}
	return nil
}

func CheckVMSource(source string) error {
	if source != "clone" && source != "cloud_image" {
		return CheckError("Choose a VM image source: clone a VM template or use a cloud image.")
	}
	return nil
}

func CheckTemplateVMID(vmid int) error {
	if vmid < 100 || vmid > 999999999 {
		return CheckError("Template VM ID must be 100 or higher.")
	}
	return nil
}

func CheckCloudImage(volid string) error {
	if !cloudImageRe.MatchString(volid) || strings.Contains(volid, "..") {
		return CheckError("Pick a valid cloud image volume ID (.qcow2, .img, or .raw, such as local:import/ubuntu-24.04-cloudimg.qcow2).")
	}
	return nil
}

func CheckVLANID(vlan int) error {
	if vlan == 0 {
		return nil
	}
	if vlan < 1 || vlan > 4094 {
		return CheckError("VLAN ID must be between 1 and 4094, or 0 for untagged.")
	}
	return nil
}

func CheckDiskInterface(iface string) error {
	if !diskInterfaceRe.MatchString(iface) {
		return CheckError("Disk interface must be scsi0..30, virtio0..15, or sata0..5.")
	}
	return nil
}

func CheckSnapshotName(name string) error {
	if !snapshotNameRe.MatchString(name) || strings.EqualFold(name, "current") {
		return CheckError("Snapshot name must start with a letter and use 1 to 40 letters, digits, hyphens, or underscores (not 'current').")
	}
	return nil
}

func CheckDNSServers(servers []string) ([]string, error) {
	if len(servers) > 4 {
		return nil, CheckError("Specify at most 4 DNS servers.")
	}
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip == nil {
			return nil, CheckError("Each DNS server must be a valid IPv4 or IPv6 address.")
		}
		out = append(out, s)
	}
	return out, nil
}

func CheckMachineSize(cores, memoryMB, diskGB int) error {
	switch {
	case cores < 1 || cores > 64:
		return CheckError("CPU cores must be between 1 and 64.")
	case memoryMB < 128 || memoryMB > 262144:
		return CheckError("Memory must be between 128 MB and 262144 MB.")
	case diskGB < 2 || diskGB > 4096:
		return CheckError("Disk size must be between 2 GB and 4096 GB.")
	}
	return nil
}

func CheckIPConfig(mode, cidr, gateway string) (cleanCIDR, cleanIP, cleanGW string, err error) {
	if mode == "dhcp" {
		return "", "", "", nil
	}
	if mode != "static" {
		return "", "", "", CheckError("Choose either static IP or DHCP.")
	}
	ip, ipNet, perr := net.ParseCIDR(strings.TrimSpace(cidr))
	if perr != nil || ip.To4() == nil {
		return "", "", "", CheckError("Enter a static IPv4 address with its prefix, such as 192.168.1.50/24.")
	}
	ones, _ := ipNet.Mask.Size()
	cleanIP = ip.To4().String()
	cleanCIDR = fmt.Sprintf("%s/%d", cleanIP, ones)
	if gw := strings.TrimSpace(gateway); gw != "" {
		parsed := net.ParseIP(gw)
		if parsed == nil || parsed.To4() == nil {
			return "", "", "", CheckError("The gateway must be an IPv4 address such as 192.168.1.1, or left empty.")
		}
		cleanGW = parsed.To4().String()
	}
	return cleanCIDR, cleanIP, cleanGW, nil
}

func CheckSnippetID(volid string) error {
	s := strings.TrimSpace(volid)
	if s == "" {
		return nil
	}
	if !snippetRe.MatchString(s) || strings.Contains(s, "..") {
		return CheckError("User-data snippet ID must look like local:snippets/cloud-init.yaml.")
	}
	return nil
}

func CheckSwapMB(swap int) error {
	if swap < 0 || swap > 262144 {
		return CheckError("Swap must be between 0 MB and 262144 MB.")
	}
	return nil
}

func CheckInitialPassword(pw string) error {
	if pw == "" {
		return nil
	}
	if len(pw) > 128 || strings.ContainsAny(pw, "\r\n\x00") {
		return CheckError("Initial password must be at most 128 characters on a single line.")
	}
	return nil
}

func CheckTagsList(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	joined, err := CheckTags(strings.Join(in, ","))
	if err != nil {
		return nil, err
	}
	if joined == "" {
		return nil, nil
	}
	return strings.Split(joined, ","), nil
}

func CheckCloudInitPackages(in []string) ([]string, error) {
	if len(in) > 32 {
		return nil, CheckError("Specify at most 32 cloud-init packages.")
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		pkg := strings.TrimSpace(raw)
		if pkg == "" {
			continue
		}
		if !cloudPkgRe.MatchString(pkg) {
			return nil, CheckError("Invalid cloud-init package name: " + pkg)
		}
		if !seen[pkg] {
			seen[pkg] = true
			out = append(out, pkg)
		}
	}
	return out, nil
}

func CheckMountPath(path string) error {
	p := strings.TrimSpace(path)
	if p == "" || p == "/" || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n\x00") {
		return CheckError("Mount path must be an absolute path inside the container (such as /mnt/data).")
	}
	return nil
}

func CheckMountPoint(volume, size, path string) (cleanVol, cleanSize, cleanPath string, isBind bool, err error) {
	cleanVol = strings.TrimSpace(volume)
	cleanSize = strings.ToUpper(strings.TrimSpace(size))
	cleanPath = strings.TrimSpace(path)
	if err := CheckMountPath(cleanPath); err != nil {
		return "", "", "", false, err
	}
	if strings.HasPrefix(cleanVol, "/") {
		if cleanVol == "/" || strings.Contains(cleanVol, "..") || strings.ContainsAny(cleanVol, " \t\r\n\x00") {
			return "", "", "", true, CheckError("Bind mount host path must be an absolute path without '..'.")
		}
		return cleanVol, "", cleanPath, true, nil
	}
	if err := CheckIdent(cleanVol, "mount point storage"); err != nil {
		return "", "", "", false, err
	}
	if !mountSizeRe.MatchString(cleanSize) {
		return "", "", "", false, CheckError("Storage mount point size must look like 10G or 512M.")
	}
	return cleanVol, cleanSize, cleanPath, false, nil
}

// ---------------------------------------------------------------- secret file

// SecretPath is the legacy single-target Proxmox secret path (kept for
// migration and unassigned fallback).
func SecretPath(dataDir string) string {
	return filepath.Join(dataDir, "secrets", "proxmox.tfvars.json")
}

// SecretPathForTarget returns the 0600 API token secret path for targetID.
func SecretPathForTarget(dataDir string, targetID int64) string {
	if targetID <= 0 {
		return SecretPath(dataDir)
	}
	return filepath.Join(dataDir, "secrets", fmt.Sprintf("proxmox-%d.tfvars.json", targetID))
}

// PasswordSecretPathForTarget returns the 0600 ephemeral LXC initial-password
// tfvars file for targetID (only exists while unapplied containers have an
// initial password pending creation).
func PasswordSecretPathForTarget(dataDir string, targetID int64) string {
	if targetID <= 0 {
		return filepath.Join(dataDir, "secrets", "proxmox-passwords.tfvars.json")
	}
	return filepath.Join(dataDir, "secrets", fmt.Sprintf("proxmox-%d-passwords.tfvars.json", targetID))
}

func LoadLXCPasswords(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path built from controlled dataDir/secrets
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read lxc passwords secret: %w", err)
	}
	var doc struct {
		Passwords map[string]string `json:"lxc_passwords"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse lxc passwords secret: %w", err)
	}
	if doc.Passwords == nil {
		return map[string]string{}, nil
	}
	return doc.Passwords, nil
}

func SaveLXCPassword(path, machineName, password string) error {
	if err := CheckInitialPassword(password); err != nil {
		return err
	}
	cur, err := LoadLXCPasswords(path)
	if err != nil {
		return err
	}
	if password == "" {
		delete(cur, machineName)
	} else {
		cur[machineName] = password
	}
	if len(cur) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.MarshalIndent(map[string]any{"lxc_passwords": cur}, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(raw, '\n'))
}

func HasLXCPasswordsFile(path string) bool {
	m, err := LoadLXCPasswords(path)
	return err == nil && len(m) > 0
}

// WorkspaceDirForTarget returns the isolated Terraform workspace directory for targetID.
func WorkspaceDirForTarget(dataDir string, targetID int64) string {
	if targetID <= 0 {
		return filepath.Join(dataDir, "terraform")
	}
	return filepath.Join(dataDir, "terraform", "targets", strconv.FormatInt(targetID, 10))
}

// MigrateLegacyTarget safely moves a single-target installation's secret file
// and Terraform workspace (state, 30-deep backups, .terraform cache, and
// generated files) into targetID's isolated paths without losing state.
func MigrateLegacyTarget(dataDir string, targetID int64) error {
	if targetID <= 0 {
		return nil
	}
	// 1. Migrate secrets/proxmox.tfvars.json -> secrets/proxmox-<id>.tfvars.json.
	oldSecret := SecretPath(dataDir)
	newSecret := SecretPathForTarget(dataDir, targetID)
	if _, err := os.Stat(newSecret); errors.Is(err, fs.ErrNotExist) {
		if data, rerr := os.ReadFile(oldSecret); rerr == nil && len(data) > 0 { // #nosec G304 -- oldSecret comes from fixed SecretPath(dataDir)
			if werr := writePrivate(newSecret, data); werr != nil {
				return fmt.Errorf("migrate proxmox secret: %w", werr)
			}
			_ = os.Remove(oldSecret)
		}
	}

	// 2. Migrate <data>/terraform/* -> <data>/terraform/targets/<id>/*.
	legacyDir := filepath.Join(dataDir, "terraform")
	targetDir := WorkspaceDirForTarget(dataDir, targetID)
	if _, err := os.Stat(targetDir); err == nil {
		return nil // already initialized or migrated
	}
	legacyItems := []string{
		"terraform.tfstate",
		"terraform.tfstate.backup",
		"backups",
		".terraform",
		".terraform.lock.hcl",
		"versions.tf",
		"provider.tf",
		"main.tf",
		"machines.auto.tfvars.json",
		"imports.tf",
		"plans",
	}
	if entries, rerr := os.ReadDir(legacyDir); rerr == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".stub.") {
				legacyItems = append(legacyItems, e.Name())
			}
		}
	}
	hasLegacy := false
	for _, item := range legacyItems {
		if _, err := os.Stat(filepath.Join(legacyDir, item)); err == nil {
			hasLegacy = true
			break
		}
	}
	if !hasLegacy {
		return nil
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return fmt.Errorf("create target workspace %s: %w", targetDir, err)
	}
	for _, item := range legacyItems {
		src := filepath.Join(legacyDir, item)
		if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		dst := filepath.Join(targetDir, item)
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("migrate %s to target workspace: %w", item, err)
		}
	}
	return nil
}

// writePrivate writes data atomically with mode 0600 inside a 0700 folder,
// skipping unchanged files. Shared by SaveTokenSecret and Write.
func writePrivate(path string, data []byte) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) { // #nosec G304 -- path built under controlled dataDir
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func SaveTokenSecret(path, secret string) error {
	if err := CheckTokenSecret(secret); err != nil {
		return err
	}
	data, err := json.MarshalIndent(map[string]string{"proxmox_token_secret": secret}, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(data, '\n'))
}

func LoadTokenSecret(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path built from controlled dataDir/secrets
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read proxmox secret: %w", err)
	}
	var sf struct {
		Secret string `json:"proxmox_token_secret"`
	}
	if err := json.Unmarshal(data, &sf); err != nil {
		return "", fmt.Errorf("parse proxmox secret: %w", err)
	}
	return sf.Secret, nil
}

func HasTokenSecret(path string) bool {
	s, err := LoadTokenSecret(path)
	return err == nil && s != ""
}

// ------------------------------------------------------------ Proxmox client

type ProxmoxConfig struct {
	Endpoint    string
	TokenID     string
	TokenSecret string
	Insecure    bool
}

type ProxmoxClient struct {
	endpoint string
	tokenID  string
	secret   string
	http     *http.Client
	TaskPoll time.Duration
}

func NewProxmoxClient(cfg ProxmoxConfig) *ProxmoxClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit opt-in insecure_tls per Proxmox target for self-signed PVE certs
	}
	return &ProxmoxClient{
		endpoint: strings.TrimRight(cfg.Endpoint, "/"),
		tokenID:  cfg.TokenID,
		secret:   cfg.TokenSecret,
		http:     &http.Client{Timeout: 20 * time.Second, Transport: tr},
		TaskPoll: 500 * time.Millisecond,
	}
}

func (c *ProxmoxClient) scrub(msg string) string {
	if c.secret != "" {
		return strings.ReplaceAll(msg, c.secret, "…")
	}
	return msg
}

func (c *ProxmoxClient) doJSON(ctx context.Context, method, apiPath string, form url.Values, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+"/api2/json"+apiPath, body)
	if err != nil {
		return fmt.Errorf("build Proxmox request: %s", c.scrub(err.Error()))
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.tokenID+"="+c.secret)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New(explainProxmoxNetErr(c.scrub(err.Error())))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read Proxmox response: %s", c.scrub(err.Error()))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Proxmox refused the API token (HTTP %d). Check the token ID, secret, and permissions.", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		text := strings.TrimSpace(c.scrub(string(raw)))
		if len(text) > 300 {
			text = text[:300]
		}
		return fmt.Errorf("Proxmox answered HTTP %d: %s", resp.StatusCode, text)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("Proxmox did not return JSON: %s", c.scrub(err.Error()))
	}
	return json.Unmarshal(env.Data, out)
}

func explainProxmoxNetErr(raw string) string {
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "x509:"), strings.Contains(low, "certificate"), strings.Contains(low, "tls:"):
		return "The Proxmox server's TLS certificate is not trusted. If it uses a self-signed certificate, tick \"Allow self-signed TLS certificate\"."
	case strings.Contains(low, "connection refused"):
		return "Could not connect to the Proxmox API (connection refused). Check the endpoint address and port (usually 8006)."
	case strings.Contains(low, "no such host"):
		return "Could not resolve the Proxmox host name. Check the endpoint address."
	case strings.Contains(low, "deadline exceeded"), strings.Contains(low, "timeout"):
		return "Proxmox did not answer in time. Check that the VPS can reach port 8006."
	}
	return "Could not reach Proxmox: " + raw
}

// Discovery is cached from Test connection so Create machine can offer dropdowns.
type Discovery struct {
	Version     string              `json:"version"`
	Nodes       []ProxmoxNode       `json:"nodes"`
	Pools       []ProxmoxPool       `json:"pools,omitempty"`
	Storages    []ProxmoxStorage    `json:"storages"`
	VMStorages  []ProxmoxStorage    `json:"vm_storages"`
	AllStorages []ProxmoxStorage    `json:"all_storages,omitempty"`
	Bridges     []ProxmoxBridge     `json:"bridges"`
	Templates   []ProxmoxTemplate   `json:"templates"`
	VMTemplates []ProxmoxVMTemplate `json:"vm_templates"`
	CloudImages []ProxmoxTemplate   `json:"cloud_images"`
	Snippets    []ProxmoxTemplate   `json:"snippets,omitempty"`
	NextVMID    int                 `json:"next_vmid,omitempty"`
	CheckedAt   int64               `json:"checked_at"`
}

type ProxmoxNode struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type ProxmoxPool struct {
	PoolID  string `json:"poolid"`
	Comment string `json:"comment,omitempty"`
}

type ProxmoxStorage struct {
	Node          string   `json:"node"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Content       []string `json:"content,omitempty"`
	Shared        bool     `json:"shared,omitempty"`
	Thin          bool     `json:"thin,omitempty"`
	Snapshottable bool     `json:"snapshottable,omitempty"`
	AvailBytes    int64    `json:"avail_bytes,omitempty"`
	TotalBytes    int64    `json:"total_bytes,omitempty"`
}

type ProxmoxBridge struct {
	Node      string `json:"node"`
	Name      string `json:"name"`
	CIDR      string `json:"cidr,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	Ports     string `json:"ports,omitempty"`
	VLANAware bool   `json:"vlan_aware,omitempty"`
	Comment   string `json:"comment,omitempty"`
}

type ProxmoxTemplate struct {
	Node  string `json:"node"`
	VolID string `json:"volid"`
}

type ProxmoxVMTemplate struct {
	Node string `json:"node"`
	VMID int    `json:"vmid"`
	Name string `json:"name"`
}

func splitContentCSV(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func storageCapabilities(stType string) (thin, snapshottable bool) {
	switch strings.ToLower(strings.TrimSpace(stType)) {
	case "lvmthin", "zfspool", "rbd", "btrfs":
		return true, true
	case "cephfs", "nfs", "cifs", "glusterfs":
		// Network/shared filesystems support qcow2 snapshots for VMs, though not raw thin blocks.
		return false, false
	default:
		return false, false
	}
}

func (c *ProxmoxClient) Discover(ctx context.Context) (Discovery, error) {
	var ver struct {
		Version string `json:"version"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/version", nil, &ver); err != nil {
		return Discovery{}, err
	}
	var rawNodes []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/nodes", nil, &rawNodes); err != nil {
		return Discovery{}, err
	}

	d := Discovery{
		Version: ver.Version, Nodes: []ProxmoxNode{}, Pools: []ProxmoxPool{},
		Storages: []ProxmoxStorage{}, VMStorages: []ProxmoxStorage{}, AllStorages: []ProxmoxStorage{},
		Bridges: []ProxmoxBridge{}, Templates: []ProxmoxTemplate{},
		VMTemplates: []ProxmoxVMTemplate{}, CloudImages: []ProxmoxTemplate{},
		Snippets:  []ProxmoxTemplate{},
		CheckedAt: time.Now().Unix(),
	}

	// Best-effort resource pools discovery (/pools).
	var rawPools []struct {
		PoolID  string `json:"poolid"`
		Comment string `json:"comment"`
	}
	if c.doJSON(ctx, http.MethodGet, "/pools", nil, &rawPools) == nil {
		for _, rp := range rawPools {
			if rp.PoolID != "" {
				d.Pools = append(d.Pools, ProxmoxPool{PoolID: rp.PoolID, Comment: strings.TrimSpace(rp.Comment)})
			}
		}
		sort.Slice(d.Pools, func(i, j int) bool { return d.Pools[i].PoolID < d.Pools[j].PoolID })
	}

	// Best-effort cluster next VMID lookup (/cluster/nextid).
	var nextRaw any
	if c.doJSON(ctx, http.MethodGet, "/cluster/nextid", nil, &nextRaw) == nil {
		if n := parseIntAny(nextRaw); n >= 100 {
			d.NextVMID = n
		}
	}

	maxVMID := 99
	seenCloud := map[string]bool{}
	sort.Slice(rawNodes, func(i, j int) bool { return rawNodes[i].Node < rawNodes[j].Node })
	for _, rn := range rawNodes {
		if rn.Node == "" {
			continue
		}
		d.Nodes = append(d.Nodes, ProxmoxNode{Name: rn.Node, Status: rn.Status})
		if rn.Status != "" && rn.Status != "online" {
			continue
		}
		nodeEsc := url.PathEscape(rn.Node)

		var rawStorages []struct {
			Storage string `json:"storage"`
			Type    string `json:"type"`
			Content string `json:"content"`
			Shared  any    `json:"shared"`
			Active  *int   `json:"active"`
			Enabled *int   `json:"enabled"`
			Avail   any    `json:"avail"`
			Total   any    `json:"total"`
		}
		if c.doJSON(ctx, http.MethodGet, "/nodes/"+nodeEsc+"/storage", nil, &rawStorages) == nil {
			sort.Slice(rawStorages, func(i, j int) bool { return rawStorages[i].Storage < rawStorages[j].Storage })
			for _, st := range rawStorages {
				if (st.Active != nil && *st.Active == 0) || (st.Enabled != nil && *st.Enabled == 0) {
					continue
				}
				thin, snap := storageCapabilities(st.Type)
				ps := ProxmoxStorage{
					Node:          rn.Node,
					Name:          st.Storage,
					Type:          st.Type,
					Content:       splitContentCSV(st.Content),
					Shared:        parseBoolAny(st.Shared),
					Thin:          thin,
					Snapshottable: snap,
					AvailBytes:    parseInt64Any(st.Avail),
					TotalBytes:    parseInt64Any(st.Total),
				}
				d.AllStorages = append(d.AllStorages, ps)
				if hasContent(st.Content, "rootdir") {
					d.Storages = append(d.Storages, ps)
				}
				if hasContent(st.Content, "images") {
					d.VMStorages = append(d.VMStorages, ps)
				}
				if hasContent(st.Content, "vztmpl") {
					var items []struct {
						VolID string `json:"volid"`
					}
					if c.doJSON(ctx, http.MethodGet, "/nodes/"+nodeEsc+"/storage/"+url.PathEscape(st.Storage)+"/content?content=vztmpl", nil, &items) == nil {
						for _, item := range items {
							if item.VolID != "" {
								d.Templates = append(d.Templates, ProxmoxTemplate{Node: rn.Node, VolID: item.VolID})
							}
						}
					}
				}
				for _, contentKind := range []string{"import", "iso"} {
					if !hasContent(st.Content, contentKind) {
						continue
					}
					var items []struct {
						VolID string `json:"volid"`
					}
					if c.doJSON(ctx, http.MethodGet, "/nodes/"+nodeEsc+"/storage/"+url.PathEscape(st.Storage)+"/content?content="+contentKind, nil, &items) == nil {
						for _, item := range items {
							if CheckCloudImage(item.VolID) == nil {
								key := rn.Node + "/" + item.VolID
								if !seenCloud[key] {
									seenCloud[key] = true
									d.CloudImages = append(d.CloudImages, ProxmoxTemplate{Node: rn.Node, VolID: item.VolID})
								}
							}
						}
					}
				}
				if hasContent(st.Content, "snippets") {
					var items []struct {
						VolID string `json:"volid"`
					}
					if c.doJSON(ctx, http.MethodGet, "/nodes/"+nodeEsc+"/storage/"+url.PathEscape(st.Storage)+"/content?content=snippets", nil, &items) == nil {
						for _, item := range items {
							if CheckSnippetID(item.VolID) == nil {
								d.Snippets = append(d.Snippets, ProxmoxTemplate{Node: rn.Node, VolID: item.VolID})
							}
						}
					}
				}
			}
		}

		if cts, err := c.ListContainers(ctx, rn.Node); err == nil {
			for _, ct := range cts {
				if ct.VMID > maxVMID {
					maxVMID = ct.VMID
				}
			}
		}

		if vms, err := c.ListVMs(ctx, rn.Node); err == nil {
			for _, vm := range vms {
				if vm.VMID > maxVMID {
					maxVMID = vm.VMID
				}
				if vm.Template && vm.VMID > 0 {
					d.VMTemplates = append(d.VMTemplates, ProxmoxVMTemplate{
						Node: rn.Node, VMID: vm.VMID, Name: vm.Name,
					})
				}
			}
		}

		var rawNet []struct {
			Iface     string `json:"iface"`
			Type      string `json:"type"`
			CIDR      string `json:"cidr"`
			Gateway   string `json:"gateway"`
			Ports     string `json:"bridge_ports"`
			VLANAware any    `json:"bridge_vlan_aware"`
			Comments  string `json:"comments"`
		}
		if c.doJSON(ctx, http.MethodGet, "/nodes/"+nodeEsc+"/network?type=bridge", nil, &rawNet) == nil {
			sort.Slice(rawNet, func(i, j int) bool { return rawNet[i].Iface < rawNet[j].Iface })
			for _, iface := range rawNet {
				if iface.Type == "bridge" && iface.Iface != "" {
					d.Bridges = append(d.Bridges, ProxmoxBridge{
						Node:      rn.Node,
						Name:      iface.Iface,
						CIDR:      iface.CIDR,
						Gateway:   iface.Gateway,
						Ports:     strings.TrimSpace(iface.Ports),
						VLANAware: parseBoolAny(iface.VLANAware),
						Comment:   strings.TrimSpace(iface.Comments),
					})
				}
			}
		}
	}
	if d.NextVMID == 0 {
		d.NextVMID = maxVMID + 1
	}
	sort.Slice(d.Templates, func(i, j int) bool {
		return d.Templates[i].Node+d.Templates[i].VolID < d.Templates[j].Node+d.Templates[j].VolID
	})
	sort.Slice(d.CloudImages, func(i, j int) bool {
		return d.CloudImages[i].Node+d.CloudImages[i].VolID < d.CloudImages[j].Node+d.CloudImages[j].VolID
	})
	sort.Slice(d.Snippets, func(i, j int) bool {
		return d.Snippets[i].Node+d.Snippets[i].VolID < d.Snippets[j].Node+d.Snippets[j].VolID
	})
	sort.Slice(d.VMTemplates, func(i, j int) bool {
		if d.VMTemplates[i].Node != d.VMTemplates[j].Node {
			return d.VMTemplates[i].Node < d.VMTemplates[j].Node
		}
		return d.VMTemplates[i].VMID < d.VMTemplates[j].VMID
	})
	return d, nil
}

func hasContent(csv, want string) bool {
	for _, p := range strings.Split(csv, ",") {
		if strings.TrimSpace(p) == want {
			return true
		}
	}
	return false
}

type ContainerStatus struct {
	VMID   int
	Name   string
	Status string // "running" or "stopped"
}

type VMStatus struct {
	VMID     int
	Name     string
	Status   string // "running" or "stopped"
	Template bool
}

func parseIntAny(v any) int {
	return int(parseInt64Any(v))
}

func parseInt64Any(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	}
	return 0
}

func parseBoolAny(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case string:
		s := strings.TrimSpace(x)
		return s == "1" || strings.EqualFold(s, "true")
	}
	return false
}

func validGuestIPv4(raw string) string {
	addr, _, _ := strings.Cut(strings.TrimSpace(raw), "/")
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return ""
	}
	return ip.To4().String()
}

func (c *ProxmoxClient) ListContainers(ctx context.Context, node string) ([]ContainerStatus, error) {
	var raw []struct {
		VMID   any    `json:"vmid"` // Proxmox returns int or string depending on version
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/lxc", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]ContainerStatus, len(raw))
	for i, r := range raw {
		out[i] = ContainerStatus{VMID: parseIntAny(r.VMID), Name: r.Name, Status: r.Status}
	}
	return out, nil
}

func (c *ProxmoxClient) ListVMs(ctx context.Context, node string) ([]VMStatus, error) {
	var raw []struct {
		VMID     any    `json:"vmid"`
		Name     string `json:"name"`
		Status   string `json:"status"`
		Template any    `json:"template"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/qemu", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]VMStatus, len(raw))
	for i, r := range raw {
		out[i] = VMStatus{
			VMID:     parseIntAny(r.VMID),
			Name:     r.Name,
			Status:   r.Status,
			Template: parseBoolAny(r.Template),
		}
	}
	return out, nil
}

func (c *ProxmoxClient) ContainerInterfaces(ctx context.Context, node string, vmid int) ([]string, error) {
	var raw []struct {
		Name string `json:"name"`
		Inet string `json:"inet"`
	}
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/lxc/%d/interfaces", url.PathEscape(node), vmid), nil, &raw); err != nil {
		return nil, err
	}
	var ips []string
	for _, iface := range raw {
		if iface.Name == "lo" || iface.Inet == "" {
			continue
		}
		if ip := validGuestIPv4(iface.Inet); ip != "" {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

func (c *ProxmoxClient) VMInterfaces(ctx context.Context, node string, vmid int) ([]string, error) {
	type agentIface struct {
		Name        string `json:"name"`
		IPAddresses []struct {
			IPAddress string `json:"ip-address"`
			Type      string `json:"ip-address-type"`
		} `json:"ip-addresses"`
	}
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", url.PathEscape(node), vmid), nil, &raw); err != nil {
		return nil, err
	}
	var wrapped struct {
		Result []agentIface `json:"result"`
	}
	ifaces := []agentIface{}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Result != nil {
		ifaces = wrapped.Result
	} else {
		_ = json.Unmarshal(raw, &ifaces)
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Name == "lo" {
			continue
		}
		for _, addr := range iface.IPAddresses {
			if addr.Type != "" && addr.Type != "ipv4" {
				continue
			}
			if ip := validGuestIPv4(addr.IPAddress); ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	return ips, nil
}

func (c *ProxmoxClient) guestPower(ctx context.Context, guestType, node string, vmid int, start bool) error {
	var upid string
	action := "shutdown"
	var form url.Values
	if start {
		action = "start"
	} else {
		form = url.Values{"forceStop": {"1"}, "timeout": {"30"}}
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/status/%s", url.PathEscape(node), guestType, vmid, action)
	if err := c.doJSON(ctx, http.MethodPost, path, form, &upid); err != nil {
		return err
	}
	return c.waitTask(ctx, node, upid)
}

func (c *ProxmoxClient) StartContainer(ctx context.Context, node string, vmid int) error {
	return c.guestPower(ctx, "lxc", node, vmid, true)
}

func (c *ProxmoxClient) StopContainer(ctx context.Context, node string, vmid int) error {
	return c.guestPower(ctx, "lxc", node, vmid, false)
}

func (c *ProxmoxClient) StartVM(ctx context.Context, node string, vmid int) error {
	return c.guestPower(ctx, "qemu", node, vmid, true)
}

func (c *ProxmoxClient) StopVM(ctx context.Context, node string, vmid int) error {
	return c.guestPower(ctx, "qemu", node, vmid, false)
}

// ------------------------------------------------------------------ snapshots

type ProxmoxSnapshot struct {
	Name        string `json:"name"`
	SnapTime    int64  `json:"snaptime,omitempty"`
	Description string `json:"description,omitempty"`
	VMState     bool   `json:"vmstate,omitempty"`
	Parent      string `json:"parent,omitempty"`
}

func guestTypeOf(kind string) string {
	if kind == "vm" || kind == "qemu" {
		return "qemu"
	}
	return "lxc"
}

func explainSnapshotErr(err error) error {
	if err == nil {
		return nil
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "not supported") ||
		strings.Contains(low, "does not support") ||
		strings.Contains(low, "can't snapshot") ||
		strings.Contains(low, "cannot snapshot") ||
		(strings.Contains(low, "snapshot") && (strings.Contains(low, "feature") || strings.Contains(low, "unsupported") || strings.Contains(low, "not possible"))) {
		return fmt.Errorf("This machine's storage backend does not support Proxmox snapshots (for example non-thin LVM or raw dir storage). Original error: %w", err)
	}
	return err
}

func (c *ProxmoxClient) ListSnapshots(ctx context.Context, node, kind string, vmid int) ([]ProxmoxSnapshot, error) {
	var raw []struct {
		Name        string `json:"name"`
		SnapTime    any    `json:"snaptime"`
		Description string `json:"description"`
		VMState     any    `json:"vmstate"`
		Parent      string `json:"parent"`
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot", url.PathEscape(node), guestTypeOf(kind), vmid)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, explainSnapshotErr(err)
	}
	out := make([]ProxmoxSnapshot, 0, len(raw))
	for _, r := range raw {
		if r.Name == "" || strings.EqualFold(r.Name, "current") {
			continue
		}
		out = append(out, ProxmoxSnapshot{
			Name:        r.Name,
			SnapTime:    int64(parseIntAny(r.SnapTime)),
			Description: r.Description,
			VMState:     parseBoolAny(r.VMState),
			Parent:      r.Parent,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SnapTime != out[j].SnapTime {
			return out[i].SnapTime > out[j].SnapTime
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}

func (c *ProxmoxClient) CreateSnapshot(ctx context.Context, node, kind string, vmid int, snapName, description string, vmstate bool) error {
	if err := CheckSnapshotName(snapName); err != nil {
		return err
	}
	form := url.Values{"snapname": {snapName}}
	if d := strings.TrimSpace(description); d != "" {
		if len(d) > 256 {
			d = d[:256]
		}
		form.Set("description", d)
	}
	gt := guestTypeOf(kind)
	if gt == "qemu" && vmstate {
		form.Set("vmstate", "1")
	}
	var upid string
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot", url.PathEscape(node), gt, vmid)
	if err := c.doJSON(ctx, http.MethodPost, path, form, &upid); err != nil {
		return explainSnapshotErr(err)
	}
	return explainSnapshotErr(c.waitTask(ctx, node, upid))
}

func (c *ProxmoxClient) RollbackSnapshot(ctx context.Context, node, kind string, vmid int, snapName string) error {
	if err := CheckSnapshotName(snapName); err != nil {
		return err
	}
	var upid string
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot/%s/rollback", url.PathEscape(node), guestTypeOf(kind), vmid, url.PathEscape(snapName))
	if err := c.doJSON(ctx, http.MethodPost, path, nil, &upid); err != nil {
		return explainSnapshotErr(err)
	}
	return explainSnapshotErr(c.waitTask(ctx, node, upid))
}

func (c *ProxmoxClient) DeleteSnapshot(ctx context.Context, node, kind string, vmid int, snapName string) error {
	if err := CheckSnapshotName(snapName); err != nil {
		return err
	}
	var upid string
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot/%s", url.PathEscape(node), guestTypeOf(kind), vmid, url.PathEscape(snapName))
	if err := c.doJSON(ctx, http.MethodDelete, path, nil, &upid); err != nil {
		return explainSnapshotErr(err)
	}
	return explainSnapshotErr(c.waitTask(ctx, node, upid))
}

func (c *ProxmoxClient) waitTask(ctx context.Context, node, upid string) error {
	if upid == "" {
		return nil
	}
	poll := c.TaskPoll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	path := fmt.Sprintf("/nodes/%s/tasks/%s/status", url.PathEscape(node), url.PathEscape(upid))
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "" && st.ExitStatus != "OK" {
				return fmt.Errorf("Proxmox task failed: %s", st.ExitStatus)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("Proxmox task did not finish in time")
		case <-time.After(poll):
		}
	}
}
