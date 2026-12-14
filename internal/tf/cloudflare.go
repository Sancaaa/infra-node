package tf

import (
	"context"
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

// Cloudflare REST API v4 client (stdlib net/http only, OD-49 Stage 11) plus
// Guided DNS Terraform workspace generation and standalone .zip export.

const defaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"

var (
	cfZoneIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	dnsHostnameRe = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$`)
	dnsRecKeyRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

type CloudflareConfig struct {
	APIToken string
	BaseURL  string // optional override for tests; defaults to https://api.cloudflare.com/client/v4
}

type CloudflareClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func NewCloudflareClient(cfg CloudflareConfig) *CloudflareClient {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultCloudflareAPIBase
	}
	return &CloudflareClient{
		baseURL: base,
		token:   strings.TrimSpace(cfg.APIToken),
		http:    &http.Client{Timeout: 20 * time.Second},
	}
}

type CloudflareTokenStatus struct {
	ID     string `json:"id,omitempty"`
	Status string `json:"status"`
}

type CloudflareZone struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	AccountID   string `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
}

type CloudflareLiveRecord struct {
	ID       string `json:"id"`
	ZoneID   string `json:"zone_id"`
	ZoneName string `json:"zone_name,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Proxied  bool   `json:"proxied"`
	Priority int    `json:"priority,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

type CloudflareDiscovery struct {
	CheckedAt   int64            `json:"checked_at"`
	TokenStatus string           `json:"token_status"`
	Zones       []CloudflareZone `json:"zones"`
}

type CloudflareDefaults struct {
	DefaultZoneID  string `json:"default_zone_id,omitempty"`
	DefaultTTL     int    `json:"default_ttl,omitempty"`
	DefaultProxied *bool  `json:"default_proxied,omitempty"`
}

func CheckCloudflareDefaults(d CloudflareDefaults) (CloudflareDefaults, error) {
	var out CloudflareDefaults
	if z := strings.TrimSpace(d.DefaultZoneID); z != "" {
		if !cfZoneIDRe.MatchString(z) {
			return out, CheckError("Default Cloudflare zone ID must be 1 to 64 letters, digits, hyphens, or underscores.")
		}
		out.DefaultZoneID = z
	}
	if d.DefaultTTL != 0 {
		if err := CheckDNSTTL(d.DefaultTTL); err != nil {
			return out, err
		}
		out.DefaultTTL = d.DefaultTTL
	}
	if d.DefaultProxied != nil {
		v := *d.DefaultProxied
		out.DefaultProxied = &v
	}
	return out, nil
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
}

type cfEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     T             `json:"result"`
	ResultInfo *cfResultInfo `json:"result_info,omitempty"`
}

func (c *CloudflareClient) getJSON(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare request failed: %s", scrubToken(err.Error(), c.token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read cloudflare response: %s", scrubToken(err.Error(), c.token))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("cloudflare rejected the API token (HTTP %d)", resp.StatusCode)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("decode cloudflare response (HTTP %d): %w", resp.StatusCode, err)
	}
	return nil
}

func scrubToken(text, tok string) string {
	if tok != "" {
		return strings.ReplaceAll(text, tok, "…")
	}
	return text
}

func (c *CloudflareClient) VerifyToken(ctx context.Context) (CloudflareTokenStatus, error) {
	var env cfEnvelope[CloudflareTokenStatus]
	if err := c.getJSON(ctx, "/user/tokens/verify", &env); err != nil {
		return CloudflareTokenStatus{}, err
	}
	if !env.Success {
		return CloudflareTokenStatus{}, cfAPIError("verify token", env.Errors)
	}
	if env.Result.Status != "" && !strings.EqualFold(env.Result.Status, "active") {
		return env.Result, fmt.Errorf("cloudflare API token is %q (not active)", env.Result.Status)
	}
	return env.Result, nil
}

func (c *CloudflareClient) ListZones(ctx context.Context) ([]CloudflareZone, error) {
	var out []CloudflareZone
	for page := 1; page <= 20; page++ {
		var env cfEnvelope[[]struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Status  string `json:"status"`
			Account struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"account"`
		}]
		path := fmt.Sprintf("/zones?per_page=50&page=%d", page)
		if err := c.getJSON(ctx, path, &env); err != nil {
			return nil, err
		}
		if !env.Success {
			return nil, cfAPIError("list zones", env.Errors)
		}
		for _, z := range env.Result {
			out = append(out, CloudflareZone{
				ID:          z.ID,
				Name:        strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Name), ".")),
				Status:      z.Status,
				AccountID:   z.Account.ID,
				AccountName: z.Account.Name,
			})
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if out == nil {
		out = []CloudflareZone{}
	}
	return out, nil
}

func (c *CloudflareClient) ListDNSRecords(ctx context.Context, zoneID string) ([]CloudflareLiveRecord, error) {
	if !cfZoneIDRe.MatchString(zoneID) {
		return nil, CheckError("Invalid Cloudflare zone ID.")
	}
	var out []CloudflareLiveRecord
	for page := 1; page <= 20; page++ {
		var env cfEnvelope[[]struct {
			ID       string `json:"id"`
			ZoneID   string `json:"zone_id"`
			ZoneName string `json:"zone_name"`
			Name     string `json:"name"`
			Type     string `json:"type"`
			Content  string `json:"content"`
			TTL      int    `json:"ttl"`
			Proxied  bool   `json:"proxied"`
			Priority *int   `json:"priority"`
			Comment  string `json:"comment"`
		}]
		path := fmt.Sprintf("/zones/%s/dns_records?per_page=100&page=%d", url.PathEscape(zoneID), page)
		if err := c.getJSON(ctx, path, &env); err != nil {
			return nil, err
		}
		if !env.Success {
			return nil, cfAPIError("list DNS records", env.Errors)
		}
		for _, r := range env.Result {
			prio := 0
			if r.Priority != nil {
				prio = *r.Priority
			}
			zid := r.ZoneID
			if zid == "" {
				zid = zoneID
			}
			out = append(out, CloudflareLiveRecord{
				ID:       r.ID,
				ZoneID:   zid,
				ZoneName: strings.ToLower(strings.TrimSuffix(r.ZoneName, ".")),
				Name:     strings.ToLower(strings.TrimSuffix(r.Name, ".")),
				Type:     strings.ToUpper(r.Type),
				Content:  r.Content,
				TTL:      r.TTL,
				Proxied:  r.Proxied,
				Priority: prio,
				Comment:  r.Comment,
			})
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Content < out[j].Content
	})
	if out == nil {
		out = []CloudflareLiveRecord{}
	}
	return out, nil
}

func (c *CloudflareClient) Discover(ctx context.Context) (CloudflareDiscovery, error) {
	st, err := c.VerifyToken(ctx)
	if err != nil {
		return CloudflareDiscovery{}, err
	}
	zones, err := c.ListZones(ctx)
	if err != nil {
		return CloudflareDiscovery{}, err
	}
	status := st.Status
	if status == "" {
		status = "active"
	}
	return CloudflareDiscovery{
		CheckedAt:   time.Now().Unix(),
		TokenStatus: status,
		Zones:       zones,
	}, nil
}

func cfAPIError(op string, errs []struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}) error {
	if len(errs) == 0 {
		return fmt.Errorf("cloudflare %s failed", op)
	}
	return fmt.Errorf("cloudflare %s failed: %s (code %d)", op, errs[0].Message, errs[0].Code)
}

// ------------------------------------------------------------------ DNS Validation

var supportedDNSRecordTypes = map[string]bool{
	"A":     true,
	"AAAA":  true,
	"CNAME": true,
	"TXT":   true,
	"MX":    true,
}

func CheckDNSRecordType(raw string) (string, error) {
	t := strings.ToUpper(strings.TrimSpace(raw))
	if !supportedDNSRecordTypes[t] {
		return "", CheckError("DNS record type must be A, AAAA, CNAME, TXT, or MX.")
	}
	return t, nil
}

func CheckDNSTTL(ttl int) error {
	if ttl == 1 || (ttl >= 60 && ttl <= 86400) {
		return nil
	}
	return CheckError("TTL must be 1 (Auto) or between 60 and 86400 seconds.")
}

// NormalizeDNSRecordName normalizes "@" or relative subdomain labels against
// zoneName into a canonical lowercase FQDN (matching Cloudflare's API).
func NormalizeDNSRecordName(rawName, zoneName string) (string, error) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawName), "."))
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	if s == "" {
		return "", CheckError("Enter a DNS record name (use @ for zone apex).")
	}
	if strings.ContainsAny(s, " \t\r\n\x00/:@?") && s != "@" {
		return "", CheckError("DNS record name contains invalid characters.")
	}
	if s == "@" {
		if z == "" {
			return "@", nil
		}
		return z, nil
	}
	if strings.Contains(s, "..") || strings.HasPrefix(s, ".") {
		return "", CheckError("Enter a valid DNS record name (for example app, @, or *.dev).")
	}
	if s != "*" && !dnsHostnameRe.MatchString(s) {
		return "", CheckError("Enter a valid DNS record name (for example app, @, or *.dev).")
	}
	if z != "" && s != z && !strings.HasSuffix(s, "."+z) {
		s = s + "." + z
	}
	if len(s) > 253 {
		return "", CheckError("DNS record name must be at most 253 characters.")
	}
	return s, nil
}

type DNSRecordInput struct {
	ZoneID   string
	ZoneName string
	Name     string
	Type     string
	Content  string
	TTL      int
	Proxied  bool
	Priority int
	Comment  string
}

// ValidateDNSRecord enforces strict per-type validation on DNS records.
func ValidateDNSRecord(in DNSRecordInput) (DNSRecordInput, error) {
	out := in
	out.ZoneID = strings.TrimSpace(in.ZoneID)
	if !cfZoneIDRe.MatchString(out.ZoneID) {
		return out, CheckError("Pick a valid Cloudflare zone.")
	}
	out.ZoneName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.ZoneName), "."))
	typ, err := CheckDNSRecordType(in.Type)
	if err != nil {
		return out, err
	}
	out.Type = typ

	fqdn, err := NormalizeDNSRecordName(in.Name, out.ZoneName)
	if err != nil {
		return out, err
	}
	out.Name = fqdn

	if out.TTL == 0 {
		out.TTL = 1
	}
	if err := CheckDNSTTL(out.TTL); err != nil {
		return out, err
	}

	content := strings.TrimSpace(in.Content)
	if content == "" || strings.ContainsAny(content, "\r\n\x00") {
		return out, CheckError("Enter a valid record value.")
	}
	switch typ {
	case "A":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() == nil {
			return out, CheckError("A records require a valid IPv4 address (for example 203.0.113.10).")
		}
		content = ip.To4().String()
		out.Priority = 0
	case "AAAA":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() != nil {
			return out, CheckError("AAAA records require a valid IPv6 address (for example 2001:db8::1).")
		}
		content = ip.String()
		out.Priority = 0
	case "CNAME":
		host := strings.ToLower(strings.TrimSuffix(content, "."))
		if !dnsHostnameRe.MatchString(host) || strings.HasPrefix(host, "*.") || net.ParseIP(host) != nil {
			return out, CheckError("CNAME records require a valid target hostname (not an IP address or URL).")
		}
		content = host
		out.Priority = 0
	case "TXT":
		if len(content) > 2048 {
			return out, CheckError("TXT record value must be at most 2048 characters.")
		}
		if out.Proxied {
			return out, CheckError("Cloudflare proxy can only be enabled on A, AAAA, or CNAME records.")
		}
		out.Priority = 0
	case "MX":
		host := strings.ToLower(strings.TrimSuffix(content, "."))
		if !dnsHostnameRe.MatchString(host) || strings.HasPrefix(host, "*.") || net.ParseIP(host) != nil {
			return out, CheckError("MX records require a valid mail server hostname.")
		}
		if out.Priority < 0 || out.Priority > 65535 {
			return out, CheckError("MX priority must be between 0 and 65535.")
		}
		content = host
		if out.Proxied {
			return out, CheckError("Cloudflare proxy can only be enabled on A, AAAA, or CNAME records.")
		}
	}
	out.Content = content
	out.Comment = strings.TrimSpace(in.Comment)
	if len(out.Comment) > 255 || strings.ContainsAny(out.Comment, "\r\n\x00") {
		return out, CheckError("Comment must be a single line of at most 255 characters.")
	}
	return out, nil
}

// ------------------------------------------------------------------ Guided DNS Terraform Generator

type DNSRecordSpec struct {
	ZoneID   string `json:"zone_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Proxied  *bool  `json:"proxied,omitempty"`
	Priority *int   `json:"priority,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

var dnsManagedFiles = []string{"versions.tf", "provider.tf", "variables.tf", "main.tf", "outputs.tf", "dns.auto.tfvars.json"}

func DNSWorkspaceDir(dataDir string, targetID int64) string {
	return filepath.Join(dataDir, "terraform", "cloudflare", strconv.FormatInt(targetID, 10))
}

const dnsVarsHCL = `variable "dns_records" {
  type = map(object({
    zone_id  = string
    name     = string
    type     = string
    content  = string
    ttl      = number
    proxied  = optional(bool)
    priority = optional(number)
    comment  = optional(string)
  }))
  default = {}
}
`

const dnsResourceHCL = `resource "cloudflare_dns_record" "record" {
  for_each = var.dns_records

  zone_id  = each.value.zone_id
  name     = each.value.name
  type     = each.value.type
  content  = each.value.content
  ttl      = each.value.ttl
  proxied  = contains(["A", "AAAA", "CNAME"], each.value.type) ? coalesce(each.value.proxied, false) : null
  priority = each.value.type == "MX" ? coalesce(each.value.priority, 10) : null
  comment  = each.value.comment != null && each.value.comment != "" ? each.value.comment : null
}
`

const dnsOutputsHCL = `output "dns_records" {
  value = {
    for k, r in cloudflare_dns_record.record : k => {
      id      = r.id
      zone_id = r.zone_id
      name    = r.name
      type    = r.type
      content = r.content
      ttl     = r.ttl
      proxied = try(r.proxied, false)
    }
  }
}
`

const dnsMainTF = "# Generated by infra-node. Do not edit by hand.\n\n" + dnsResourceHCL + "\n" + dnsOutputsHCL

func RenderDNS(records map[string]DNSRecordSpec) (map[string]string, error) {
	if records == nil {
		records = map[string]DNSRecordSpec{}
	}
	rawVars, err := json.MarshalIndent(map[string]any{"dns_records": records}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode dns.auto.tfvars.json: %w", err)
	}
	return map[string]string{
		"versions.tf":          cloudflareVersionsTF,
		"provider.tf":          cloudflareProviderTF,
		"variables.tf":         "# Generated by infra-node. Do not edit by hand.\n\n" + dnsVarsHCL,
		"main.tf":              dnsMainTF,
		"outputs.tf":           "# Generated by infra-node. Do not edit by hand.\n\n" + dnsOutputsHCL,
		"dns.auto.tfvars.json": string(append(rawVars, '\n')),
	}, nil
}

func WriteDNS(dir string, files map[string]string) error {
	for _, name := range dnsManagedFiles {
		if content, ok := files[name]; ok {
			if err := writePrivate(filepath.Join(dir, name), []byte(content)); err != nil {
				return fmt.Errorf("write %s: %w", name, err)
			}
		}
	}
	return nil
}

func ReadDNS(dir string) ([][2]string, error) {
	var out [][2]string
	for _, name := range dnsManagedFiles {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- name is from fixed dnsManagedFiles allowlist
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		out = append(out, [2]string{name, string(data)})
	}
	return out, nil
}

func DNSResourceAddress(tfKey string) string {
	return fmt.Sprintf(`cloudflare_dns_record.record[%q]`, tfKey)
}

func WriteDNSImport(dir, tfKey, zoneID, cfRecordID string) error {
	if !dnsRecKeyRe.MatchString(tfKey) || !cfZoneIDRe.MatchString(zoneID) || !cfZoneIDRe.MatchString(cfRecordID) {
		return CheckError("Invalid Cloudflare DNS import identifier.")
	}
	content := fmt.Sprintf("# Temporary import block written by infra-node for Adopt.\nimport {\n  to = %s\n  id = %q\n}\n",
		DNSResourceAddress(tfKey), zoneID+"/"+cfRecordID)
	return writePrivate(filepath.Join(dir, "imports.tf"), []byte(content))
}

func ClearDNSImport(dir string) {
	_ = os.Remove(filepath.Join(dir, "imports.tf"))
}

type StateDNSRecord struct {
	Key     string
	ID      string
	ZoneID  string
	Name    string
	Type    string
	Content string
	TTL     int
	Proxied bool
}

func ParseDNSState(data []byte) (map[string]StateDNSRecord, error) {
	out := map[string]StateDNSRecord{}
	if len(strings.TrimSpace(string(data))) == 0 {
		return out, nil
	}
	var doc struct {
		Values *struct {
			Outputs map[string]struct {
				Value map[string]struct {
					ID      string `json:"id"`
					ZoneID  string `json:"zone_id"`
					Name    string `json:"name"`
					Type    string `json:"type"`
					Content string `json:"content"`
					TTL     int    `json:"ttl"`
					Proxied bool   `json:"proxied"`
				} `json:"value"`
			} `json:"outputs"`
		} `json:"values"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("cannot read Cloudflare DNS terraform state JSON: %w", err)
	}
	if doc.Values == nil {
		return out, nil
	}
	for k, v := range doc.Values.Outputs["dns_records"].Value {
		out[k] = StateDNSRecord{
			Key: k, ID: v.ID, ZoneID: v.ZoneID, Name: v.Name,
			Type: v.Type, Content: v.Content, TTL: v.TTL, Proxied: v.Proxied,
		}
	}
	return out, nil
}

// RenderDNSRecordPreview builds a standalone cloudflare_dns_record HCL block
// formatted with hclwrite.Format plus its dns.auto.tfvars.json entry.
func RenderDNSRecordPreview(key string, spec DNSRecordSpec) (hcl string, tfvars string) {
	if key == "" {
		key = "record_1"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "resource \"cloudflare_dns_record\" %q {\n", key)
	fmt.Fprintf(&b, "  zone_id = %s\n", strconv.Quote(spec.ZoneID))
	fmt.Fprintf(&b, "  name    = %s\n", strconv.Quote(spec.Name))
	fmt.Fprintf(&b, "  type    = %s\n", strconv.Quote(spec.Type))
	fmt.Fprintf(&b, "  content = %s\n", strconv.Quote(spec.Content))
	fmt.Fprintf(&b, "  ttl     = %d\n", spec.TTL)
	if spec.Proxied != nil && (spec.Type == "A" || spec.Type == "AAAA" || spec.Type == "CNAME") {
		fmt.Fprintf(&b, "  proxied = %t\n", *spec.Proxied)
	}
	if spec.Type == "MX" && spec.Priority != nil {
		fmt.Fprintf(&b, "  priority = %d\n", *spec.Priority)
	}
	if spec.Comment != "" {
		fmt.Fprintf(&b, "  comment = %s\n", strconv.Quote(spec.Comment))
	}
	b.WriteString("}\n")
	rawVars, _ := json.MarshalIndent(map[string]any{"dns_records": map[string]DNSRecordSpec{key: spec}}, "", "  ")
	return FormatHCL(b.String()), string(rawVars)
}

func ExportCloudflareDNSBundle(targetName string, records map[string]DNSRecordSpec) ([]byte, error) {
	if records == nil {
		records = map[string]DNSRecordSpec{}
	}
	rendered, err := RenderDNS(records)
	if err != nil {
		return nil, err
	}
	readme := fmt.Sprintf("# %s — Cloudflare DNS Terraform Export\n\nStandalone Terraform project exported from `infra-node` using `cloudflare/cloudflare` (`%s`).\n\nNo Cloudflare API token or Terraform state files are included.\n\n## Usage\n\n```sh\nexport CLOUDFLARE_API_TOKEN=\"CHANGE_ME_CLOUDFLARE_API_TOKEN\"\nterraform init\nterraform plan\nterraform apply\n```\n", targetName, cloudflareProviderVersion)

	files := map[string]string{
		"README.md":                readme,
		"versions.tf":              rendered["versions.tf"],
		"provider.tf":              rendered["provider.tf"],
		"variables.tf":             rendered["variables.tf"],
		"main.tf":                  "# Cloudflare DNS records managed via for_each = var.dns_records.\n\n" + dnsResourceHCL,
		"outputs.tf":               rendered["outputs.tf"],
		"terraform.tfvars.example": rendered["dns.auto.tfvars.json"],
	}
	return packZip(files)
}
