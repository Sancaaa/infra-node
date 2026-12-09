package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Provider-agnostic non-Proxmox targets (Cloudflare, AWS) for OD-49 Stages 10-11.
// Write-only credentials live in 0600 files under <data>/secrets/ and are
// injected exclusively via subprocess Env, never returned in API responses.

type providerTargetView struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Config     any    `json:"config"`
	Discovery  any    `json:"discovery,omitempty"`
	Defaults   any    `json:"defaults,omitempty"`
	HasSecret  bool   `json:"has_secret"`
	Configured bool   `json:"configured"`
	IsDefault  bool   `json:"is_default"`
	StackCount int    `json:"stack_count"`
	DNSCount   int    `json:"dns_count,omitempty"`
	EC2Count   int    `json:"ec2_count,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

func decodeProviderTargetConfig(kind, configJSON string) any {
	switch kind {
	case tf.ProviderCloudflare:
		var cfg tf.CloudflareTargetConfig
		if configJSON != "" {
			_ = json.Unmarshal([]byte(configJSON), &cfg)
		}
		return cfg
	case tf.ProviderAWS:
		var cfg tf.AWSTargetConfig
		if configJSON != "" {
			_ = json.Unmarshal([]byte(configJSON), &cfg)
		}
		return cfg
	default:
		return map[string]any{}
	}
}

func (s *Server) providerTargetConfigured(t store.ProviderTarget) (hasSecret, configured bool) {
	if s.remote == nil {
		return false, false
	}
	switch t.Kind {
	case tf.ProviderCloudflare:
		hasSecret = tf.HasCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), t.ID))
		return hasSecret, hasSecret
	case tf.ProviderAWS:
		hasSecret = tf.HasAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), t.ID))
		var cfg tf.AWSTargetConfig
		_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
		return hasSecret, hasSecret && cfg.Region != ""
	default:
		return false, false
	}
}

func decodeProviderTargetDiscovery(kind, discoveryJSON string) any {
	if discoveryJSON == "" {
		return nil
	}
	switch kind {
	case tf.ProviderCloudflare:
		var d tf.CloudflareDiscovery
		if json.Unmarshal([]byte(discoveryJSON), &d) == nil {
			return &d
		}
	case tf.ProviderAWS:
		var d tf.AWSDiscovery
		if json.Unmarshal([]byte(discoveryJSON), &d) == nil {
			return &d
		}
	}
	return nil
}

func decodeProviderTargetDefaults(kind, defaultsJSON string) any {
	switch kind {
	case tf.ProviderCloudflare:
		var d tf.CloudflareDefaults
		if defaultsJSON != "" {
			_ = json.Unmarshal([]byte(defaultsJSON), &d)
		}
		return d
	case tf.ProviderAWS:
		var d tf.AWSDefaults
		if defaultsJSON != "" {
			_ = json.Unmarshal([]byte(defaultsJSON), &d)
		}
		return d
	}
	return nil
}

func (s *Server) providerTargetViewOf(t store.ProviderTarget, stackCounts map[string]int, dnsCounts, ec2Counts map[int64]int) providerTargetView {
	hasSecret, configured := s.providerTargetConfigured(t)
	return providerTargetView{
		ID:         t.ID,
		Kind:       t.Kind,
		Name:       t.Name,
		Config:     decodeProviderTargetConfig(t.Kind, t.ConfigJSON),
		Discovery:  decodeProviderTargetDiscovery(t.Kind, t.DiscoveryJSON),
		Defaults:   decodeProviderTargetDefaults(t.Kind, t.DefaultsJSON),
		HasSecret:  hasSecret,
		Configured: configured,
		IsDefault:  t.IsDefault,
		StackCount: stackCounts[t.Kind+":"+strconv.FormatInt(t.ID, 10)],
		DNSCount:   dnsCounts[t.ID],
		EC2Count:   ec2Counts[t.ID],
		CreatedAt:  t.CreatedAt,
	}
}

func (s *Server) listProviderTargetViews(kind string) ([]providerTargetView, error) {
	targets, err := store.ListProviderTargets(s.db, kind)
	if err != nil {
		return nil, err
	}
	counts, err := store.CountStacksByProviderTarget(s.db)
	if err != nil {
		return nil, err
	}
	dnsCounts, err := store.CountDNSRecordsByTarget(s.db)
	if err != nil {
		return nil, err
	}
	ec2Counts, err := store.CountAWSEC2ByTarget(s.db)
	if err != nil {
		return nil, err
	}
	out := make([]providerTargetView, len(targets))
	for i, t := range targets {
		out[i] = s.providerTargetViewOf(t, counts, dnsCounts, ec2Counts)
	}
	return out, nil
}

func (s *Server) listProviderTargets(w http.ResponseWriter, r *http.Request, _ store.User) {
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if kind != "" {
		var err error
		kind, err = tf.CheckNonProxmoxKind(kind)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	views, err := s.listProviderTargetViews(kind)
	if err != nil {
		serverError(w, "list provider targets", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets":   views,
		"terraform": s.terraformStatusMap(),
	})
}

func (s *Server) loadProviderTargetParam(w http.ResponseWriter, r *http.Request) (store.ProviderTarget, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such provider target.")
		return store.ProviderTarget{}, false
	}
	t, err := store.GetProviderTarget(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such provider target.")
		return store.ProviderTarget{}, false
	}
	if err != nil {
		serverError(w, "read provider target", err)
		return store.ProviderTarget{}, false
	}
	return t, true
}

type providerTargetReq struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	IsDefault       *bool  `json:"is_default"`
	AccountID       string `json:"account_id"`
	APIToken        string `json:"api_token"`
	Region          string `json:"region"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

func (s *Server) createProviderTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	var req providerTargetReq
	if !readJSON(w, r, &req) {
		return
	}
	kind, err := tf.CheckNonProxmoxKind(req.Kind)
	if err != nil {
		s.failHost(w, r, me, "provider.target.create", "provider", http.StatusBadRequest, err.Error())
		return
	}
	name, err := tf.CheckTargetName(req.Name)
	if err != nil {
		s.failHost(w, r, me, "provider.target.create", kind+" "+strings.TrimSpace(req.Name), http.StatusBadRequest, err.Error())
		return
	}
	targetLabel := kind + " " + name

	var configJSON, detail string
	var cfToken string
	var awsCreds tf.AWSCredentials

	switch kind {
	case tf.ProviderCloudflare:
		accountID, cerr := tf.CheckCloudflareAccountID(req.AccountID)
		if cerr != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, cerr.Error())
			return
		}
		if err := tf.CheckCloudflareAPIToken(req.APIToken); err != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
		cfToken = strings.TrimSpace(req.APIToken)
		rawCfg, _ := json.Marshal(tf.CloudflareTargetConfig{AccountID: accountID})
		configJSON = string(rawCfg)
		detail = "cloudflare"
		if accountID != "" {
			detail += " (account " + accountID + ")"
		}
	case tf.ProviderAWS:
		region, rerr := tf.CheckAWSRegion(req.Region)
		if rerr != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, rerr.Error())
			return
		}
		keyID, kerr := tf.CheckAWSAccessKeyID(req.AccessKeyID)
		if kerr != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, kerr.Error())
			return
		}
		secretKey := strings.TrimSpace(req.SecretAccessKey)
		if err := tf.CheckAWSSecretKey(secretKey); err != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
		sessTok := strings.TrimSpace(req.SessionToken)
		if err := tf.CheckAWSSessionToken(sessTok); err != nil {
			s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
		awsCreds = tf.AWSCredentials{AccessKeyID: keyID, SecretAccessKey: secretKey, SessionToken: sessTok}
		rawCfg, _ := json.Marshal(tf.AWSTargetConfig{Region: region})
		configJSON = string(rawCfg)
		detail = "aws (" + region + ")"
	}

	isDefault := req.IsDefault != nil && *req.IsDefault
	created, err := store.CreateProviderTarget(s.db, store.ProviderTarget{
		Kind:       kind,
		Name:       name,
		ConfigJSON: configJSON,
		IsDefault:  isDefault,
	}, s.now())
	if errors.Is(err, store.ErrProviderTargetNameTaken) {
		s.failHost(w, r, me, "provider.target.create", targetLabel, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create provider target", err)
		return
	}

	var saveErr error
	if kind == tf.ProviderCloudflare {
		saveErr = tf.SaveCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), created.ID), cfToken)
	} else {
		saveErr = tf.SaveAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), created.ID), awsCreds)
	}
	if saveErr != nil {
		_, _ = store.DeleteProviderTarget(s.db, created.ID)
		serverError(w, "save provider target credentials", saveErr)
		return
	}

	s.record(r, me, "provider.target.create", targetLabel, store.ResultOK, detail)
	writeJSON(w, http.StatusCreated, map[string]any{"target": s.providerTargetViewOf(created, map[string]int{}, map[int64]int{}, map[int64]int{})})
}

func (s *Server) updateProviderTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	existing, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	var req providerTargetReq
	if !readJSON(w, r, &req) {
		return
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		var err error
		name, err = tf.CheckTargetName(req.Name)
		if err != nil {
			s.failHost(w, r, me, "provider.target.update", existing.Kind+" "+existing.Name, http.StatusBadRequest, err.Error())
			return
		}
	}
	targetLabel := existing.Kind + " " + name

	var configJSON, detail string
	var secretUpdated bool
	switch existing.Kind {
	case tf.ProviderCloudflare:
		accountID, cerr := tf.CheckCloudflareAccountID(req.AccountID)
		if cerr != nil {
			s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, cerr.Error())
			return
		}
		secPath := tf.CloudflareSecretPath(s.remote.DataDir(), existing.ID)
		tok := strings.TrimSpace(req.APIToken)
		if tok != "" {
			if err := tf.CheckCloudflareAPIToken(tok); err != nil {
				s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, err.Error())
				return
			}
			if err := tf.SaveCloudflareSecret(secPath, tok); err != nil {
				serverError(w, "save Cloudflare API token", err)
				return
			}
			secretUpdated = true
		} else if !tf.HasCloudflareSecret(secPath) {
			s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, "Enter the Cloudflare API token.")
			return
		}
		rawCfg, _ := json.Marshal(tf.CloudflareTargetConfig{AccountID: accountID})
		configJSON = string(rawCfg)
		detail = "cloudflare"
		if accountID != "" {
			detail += " (account " + accountID + ")"
		}
	case tf.ProviderAWS:
		region, rerr := tf.CheckAWSRegion(req.Region)
		if rerr != nil {
			s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, rerr.Error())
			return
		}
		secPath := tf.AWSSecretPath(s.remote.DataDir(), existing.ID)
		curCreds, _ := tf.LoadAWSSecrets(secPath)
		keyIn := strings.TrimSpace(req.AccessKeyID)
		secIn := strings.TrimSpace(req.SecretAccessKey)
		sessIn := strings.TrimSpace(req.SessionToken)
		if keyIn != "" || secIn != "" || sessIn != "" {
			if keyIn != "" {
				k, kerr := tf.CheckAWSAccessKeyID(keyIn)
				if kerr != nil {
					s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, kerr.Error())
					return
				}
				curCreds.AccessKeyID = k
			} else if curCreds.AccessKeyID == "" {
				s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, "Enter the AWS Access Key ID.")
				return
			}
			if secIn != "" {
				if err := tf.CheckAWSSecretKey(secIn); err != nil {
					s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, err.Error())
					return
				}
				curCreds.SecretAccessKey = secIn
			} else if curCreds.SecretAccessKey == "" {
				s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, "Enter the AWS Secret Access Key.")
				return
			}
			if sessIn != "" {
				if err := tf.CheckAWSSessionToken(sessIn); err != nil {
					s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, err.Error())
					return
				}
				curCreds.SessionToken = sessIn
			}
			if err := tf.SaveAWSSecrets(secPath, curCreds); err != nil {
				serverError(w, "save AWS credentials", err)
				return
			}
			secretUpdated = true
		} else if !tf.HasAWSSecrets(secPath) {
			s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusBadRequest, "Enter the AWS Access Key ID and Secret Access Key.")
			return
		}
		rawCfg, _ := json.Marshal(tf.AWSTargetConfig{Region: region})
		configJSON = string(rawCfg)
		detail = "aws (" + region + ")"
	}

	if secretUpdated {
		detail += "; credentials updated"
	}
	isDefault := existing.IsDefault
	if req.IsDefault != nil && *req.IsDefault {
		isDefault = true
	}
	existing.Name = name
	existing.ConfigJSON = configJSON
	existing.IsDefault = isDefault

	if err := store.UpdateProviderTarget(s.db, existing); err != nil {
		if errors.Is(err, store.ErrProviderTargetNameTaken) {
			s.failHost(w, r, me, "provider.target.update", targetLabel, http.StatusConflict, err.Error())
			return
		}
		serverError(w, "update provider target", err)
		return
	}

	s.record(r, me, "provider.target.update", targetLabel, store.ResultOK, detail)
	counts, _ := store.CountStacksByProviderTarget(s.db)
	dnsCounts, _ := store.CountDNSRecordsByTarget(s.db)
	ec2Counts, _ := store.CountAWSEC2ByTarget(s.db)
	writeJSON(w, http.StatusOK, map[string]any{"target": s.providerTargetViewOf(existing, counts, dnsCounts, ec2Counts)})
}

func (s *Server) cloudflareClientForTarget(targetID int64) (*tf.CloudflareClient, store.ProviderTarget, bool, error) {
	var t store.ProviderTarget
	var err error
	if targetID > 0 {
		t, err = store.GetProviderTarget(s.db, targetID)
	} else {
		t, err = store.GetDefaultProviderTarget(s.db, tf.ProviderCloudflare)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, store.ProviderTarget{}, false, nil
	}
	if err != nil {
		return nil, store.ProviderTarget{}, false, err
	}
	if t.Kind != tf.ProviderCloudflare || s.remote == nil {
		return nil, t, false, nil
	}
	tok, err := tf.LoadCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), t.ID))
	if err != nil || tok == "" {
		return nil, t, false, err
	}
	return tf.NewCloudflareClient(tf.CloudflareConfig{APIToken: tok, BaseURL: s.cloudflareAPIBase}), t, true, nil
}

func (s *Server) newAWSClientFor(creds tf.AWSCredentials, region string) (*tf.AWSClient, error) {
	if s.awsClientFn != nil {
		return s.awsClientFn(creds, region)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return tf.NewAWSClient(ctx, creds, region)
}

func (s *Server) awsClientForTarget(targetID int64) (*tf.AWSClient, store.ProviderTarget, tf.AWSTargetConfig, bool, error) {
	var t store.ProviderTarget
	var err error
	if targetID > 0 {
		t, err = store.GetProviderTarget(s.db, targetID)
	} else {
		t, err = store.GetDefaultProviderTarget(s.db, tf.ProviderAWS)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, store.ProviderTarget{}, tf.AWSTargetConfig{}, false, nil
	}
	if err != nil {
		return nil, store.ProviderTarget{}, tf.AWSTargetConfig{}, false, err
	}
	if t.Kind != tf.ProviderAWS || s.remote == nil {
		return nil, t, tf.AWSTargetConfig{}, false, nil
	}
	var cfg tf.AWSTargetConfig
	_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
	creds, err := tf.LoadAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), t.ID))
	if err != nil || creds.AccessKeyID == "" || creds.SecretAccessKey == "" || cfg.Region == "" {
		return nil, t, cfg, false, err
	}
	client, cerr := s.newAWSClientFor(creds, cfg.Region)
	if cerr != nil {
		return nil, t, cfg, false, cerr
	}
	return client, t, cfg, true, nil
}

func (s *Server) testProviderTarget(w http.ResponseWriter, r *http.Request, _ store.User) {
	t, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	var req struct {
		APIToken        string `json:"api_token"`
		Region          string `json:"region"`
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}

	if t.Kind == tf.ProviderAWS {
		var cfg tf.AWSTargetConfig
		_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
		region := cfg.Region
		if strings.TrimSpace(req.Region) != "" {
			var rerr error
			region, rerr = tf.CheckAWSRegion(req.Region)
			if rerr != nil {
				writeError(w, http.StatusBadRequest, rerr.Error())
				return
			}
		}
		if region == "" {
			writeError(w, http.StatusBadRequest, "Enter the AWS region first.")
			return
		}
		var saved tf.AWSCredentials
		if s.remote != nil {
			saved, _ = tf.LoadAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), t.ID))
		}
		creds := saved
		if strings.TrimSpace(req.AccessKeyID) != "" {
			creds.AccessKeyID = strings.TrimSpace(req.AccessKeyID)
		}
		if req.SecretAccessKey != "" {
			creds.SecretAccessKey = req.SecretAccessKey
		}
		if req.SessionToken != "" {
			creds.SessionToken = req.SessionToken
		}
		if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
			writeError(w, http.StatusBadRequest, "Save or enter AWS credentials first.")
			return
		}
		client, cerr := s.newAWSClientFor(creds, region)
		if cerr != nil {
			writeError(w, http.StatusBadGateway, scrubSecrets(cerr.Error(), s.streamSecrets()))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		disc, derr := client.Discover(ctx)
		if derr != nil {
			writeError(w, http.StatusBadGateway, scrubSecrets(derr.Error(), s.streamSecrets()))
			return
		}
		if raw, merr := json.Marshal(disc); merr == nil {
			_ = store.SetProviderTargetDiscovery(s.db, t.ID, string(raw))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_id": t.ID, "discovery": disc})
		return
	}

	if t.Kind != tf.ProviderCloudflare {
		writeError(w, http.StatusBadRequest, "Unsupported provider target kind.")
		return
	}
	tok := strings.TrimSpace(req.APIToken)
	if tok == "" && s.remote != nil {
		var err error
		tok, err = tf.LoadCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), t.ID))
		if err != nil {
			serverError(w, "read Cloudflare API token", err)
			return
		}
	}
	if err := tf.CheckCloudflareAPIToken(tok); err != nil {
		writeError(w, http.StatusBadRequest, "Save or enter the Cloudflare API token first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	disc, err := tf.NewCloudflareClient(tf.CloudflareConfig{APIToken: tok, BaseURL: s.cloudflareAPIBase}).Discover(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	if raw, err := json.Marshal(disc); err == nil {
		_ = store.SetProviderTargetDiscovery(s.db, t.ID, string(raw))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_id": t.ID, "discovery": disc})
}

func (s *Server) saveProviderTargetDefaults(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "The request body is too large.")
		return
	}

	var raw []byte
	var summary string
	switch t.Kind {
	case tf.ProviderCloudflare:
		var req tf.CloudflareDefaults
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "The request is not valid JSON.")
			return
		}
		clean, err := tf.CheckCloudflareDefaults(req)
		if err != nil {
			s.failHost(w, r, me, "provider.target.defaults", "cloudflare "+t.Name, http.StatusBadRequest, err.Error())
			return
		}
		raw, _ = json.Marshal(clean)
		if clean.DefaultZoneID == "" && clean.DefaultTTL == 0 && clean.DefaultProxied == nil {
			raw = nil
		}
		var parts []string
		if clean.DefaultZoneID != "" {
			parts = append(parts, "zone="+clean.DefaultZoneID)
		}
		if clean.DefaultTTL != 0 {
			parts = append(parts, fmt.Sprintf("ttl=%d", clean.DefaultTTL))
		}
		if clean.DefaultProxied != nil {
			parts = append(parts, fmt.Sprintf("proxied=%t", *clean.DefaultProxied))
		}
		summary = strings.Join(parts, ", ")
	case tf.ProviderAWS:
		var req tf.AWSDefaults
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "The request is not valid JSON.")
			return
		}
		clean, err := tf.CheckAWSDefaults(req)
		if err != nil {
			s.failHost(w, r, me, "provider.target.defaults", "aws "+t.Name, http.StatusBadRequest, err.Error())
			return
		}
		raw, _ = json.Marshal(clean)
		if clean.DefaultVPCID == "" && clean.DefaultSubnetID == "" && clean.DefaultSGID == "" &&
			clean.DefaultInstanceType == "" && len(clean.AllowedInstanceTypes) == 0 &&
			clean.MaxEBSGB == 0 && clean.CostControlMode == "" && clean.NamingPrefix == "" && len(clean.DefaultTags) == 0 {
			raw = nil
		}
		var parts []string
		if clean.DefaultInstanceType != "" {
			parts = append(parts, "type="+clean.DefaultInstanceType)
		}
		if len(clean.AllowedInstanceTypes) > 0 {
			parts = append(parts, "allow="+strings.Join(clean.AllowedInstanceTypes, ","))
		}
		if clean.MaxEBSGB > 0 {
			parts = append(parts, fmt.Sprintf("max_ebs=%dGB", clean.MaxEBSGB))
		}
		if clean.DefaultSubnetID != "" {
			parts = append(parts, "subnet="+clean.DefaultSubnetID)
		}
		summary = strings.Join(parts, ", ")
	default:
		writeError(w, http.StatusBadRequest, "Unsupported provider target kind.")
		return
	}

	if err := store.SetProviderTargetDefaults(s.db, t.ID, string(raw)); err != nil {
		serverError(w, "save provider target defaults", err)
		return
	}
	t.DefaultsJSON = string(raw)
	if summary == "" {
		summary = "cleared"
	}
	s.record(r, me, "provider.target.defaults", t.Kind+" "+t.Name, store.ResultOK, summary)
	counts, _ := store.CountStacksByProviderTarget(s.db)
	dnsCounts, _ := store.CountDNSRecordsByTarget(s.db)
	ec2Counts, _ := store.CountAWSEC2ByTarget(s.db)
	writeJSON(w, http.StatusOK, map[string]any{"target": s.providerTargetViewOf(t, counts, dnsCounts, ec2Counts)})
}

func (s *Server) setDefaultProviderTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	if err := store.SetProviderTargetDefault(s.db, t.ID); err != nil {
		serverError(w, "set default provider target", err)
		return
	}
	s.record(r, me, "provider.target.default", t.Kind+" "+t.Name, store.ResultOK, "set as default target")
	s.listProviderTargets(w, r, me)
}

func (s *Server) deleteProviderTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	targetLabel := t.Kind + " " + t.Name
	kind, err := store.DeleteProviderTarget(s.db, t.ID)
	if err != nil {
		if errors.Is(err, store.ErrProviderTargetInUse) {
			s.failHost(w, r, me, "provider.target.delete", targetLabel, http.StatusConflict, err.Error())
			return
		}
		serverError(w, "delete provider target", err)
		return
	}
	if s.remote != nil {
		switch kind {
		case tf.ProviderCloudflare:
			_ = os.Remove(tf.CloudflareSecretPath(s.remote.DataDir(), t.ID))
			_ = os.RemoveAll(tf.DNSWorkspaceDir(s.remote.DataDir(), t.ID))
			s.clearPendingDNSPlan(t.ID)
			s.deleteDNSState(t.ID)
		case tf.ProviderAWS:
			_ = os.Remove(tf.AWSSecretPath(s.remote.DataDir(), t.ID))
			_ = os.RemoveAll(tf.AWSWorkspaceDir(s.remote.DataDir(), t.ID))
			s.clearPendingAWSPlan(t.ID)
			s.deleteAWSState(t.ID)
		}
	}
	s.record(r, me, "provider.target.delete", targetLabel, store.ResultOK, "removed "+t.Kind+" target "+t.Name)
	w.WriteHeader(http.StatusNoContent)
}
