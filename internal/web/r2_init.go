package web

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func toTFR2Config(cfg store.StateBackendConfig) tf.R2BackendConfig {
	return tf.R2BackendConfig{
		Enabled:     cfg.Enabled,
		Endpoint:    cfg.Endpoint,
		Bucket:      cfg.Bucket,
		Region:      cfg.Region,
		Prefix:      cfg.Prefix,
		UseLockfile: cfg.UseLockfile,
	}
}

// ensureRunnerInitialized reconciles <runner.Dir>/backend.tf with the active
// Cloudflare R2 setting and runs `terraform init` (with ephemeral -backend-config)
// whenever initialization or reconfiguration is required.
func (s *Server) ensureRunnerInitialized(runner tf.Runner, migrate bool) ([]run.Shown, int, string, string) {
	secrets := s.streamSecrets()
	var cmds []run.Shown

	var r2Cfg store.StateBackendConfig
	if s.db != nil && s.remote != nil && runner.WorkspaceKey != "" {
		var err error
		r2Cfg, err = store.GetStateBackendConfig(s.db)
		if err != nil {
			return cmds, http.StatusInternalServerError, "Could not load remote state configuration.", err.Error()
		}
	}

	if r2Cfg.Enabled && runner.WorkspaceKey != "" {
		if err := tf.SyncWorkspaceBackend(runner.Dir, true); err != nil {
			return cmds, http.StatusInternalServerError, "Could not write backend.tf for Cloudflare R2.", err.Error()
		}
		installed := tf.InstalledBackendType(runner.Dir)
		needInit := migrate || !runner.IsInitialized() || installed != "s3"
		if !needInit {
			return cmds, 0, "", ""
		}

		if !migrate && runner.IsInitialized() && installed != "s3" && tf.HasLocalState(runner.Dir) && tf.CountStateFileResources(runner.Dir) > 0 {
			return cmds, http.StatusConflict, "Cloudflare R2 remote state is enabled, but this workspace still holds local state. Run 'Migrate Local State -> R2' in Settings first.", ""
		}

		sec, err := tf.LoadR2Secrets(tf.R2SecretPath(s.remote.DataDir()))
		if err != nil {
			return cmds, http.StatusBadRequest, "Cloudflare R2 remote state is enabled, but R2 Access Key ID / Secret Access Key are not configured in Settings.", ""
		}
		tfCfg := toTFR2Config(r2Cfg)
		key := tf.JoinBackendKey(tfCfg.Prefix, runner.WorkspaceKey)
		cfgFile, err := tf.WriteBackendConfigTemp(key, tfCfg, sec)
		if err != nil {
			return cmds, http.StatusBadRequest, scrubSecrets(err.Error(), secrets), ""
		}
		defer os.Remove(cfgFile)

		extra := []string{"-backend-config=" + cfgFile}
		if migrate && tf.HasLocalState(runner.Dir) {
			extra = append(extra, "-migrate-state", "-force-copy")
		} else if runner.IsInitialized() && installed != "s3" {
			extra = append(extra, "-reconfigure")
		}
		initCmd := runner.InitWithArgsCmd(extra...)
		cmds = append(cmds, initCmd.Shown())
		res, err := run.Output(initCmd, 10*time.Minute)
		if err != nil {
			return cmds, http.StatusUnprocessableEntity, scrubSecrets(err.Error(), secrets), ""
		}
		if res.Exit != 0 {
			raw := scrubSecrets(strings.TrimSpace(res.Stderr+"\n"+res.Stdout), secrets)
			msg := firstNonEmpty(tf.Explain(raw), firstLine(strings.TrimSpace(scrubSecrets(res.Message(), secrets))), fmt.Sprintf("terraform init failed (exit %d).", res.Exit))
			return cmds, http.StatusUnprocessableEntity, msg, raw
		}
		return cmds, 0, "", ""
	}

	if runner.WorkspaceKey != "" {
		if err := tf.SyncWorkspaceBackend(runner.Dir, false); err != nil {
			return cmds, http.StatusInternalServerError, "Could not update local backend.tf.", err.Error()
		}
	}
	installed := tf.InstalledBackendType(runner.Dir)
	needInit := !runner.IsInitialized() || (runner.WorkspaceKey != "" && installed == "s3")
	if !needInit {
		return cmds, 0, "", ""
	}
	var extra []string
	if installed == "s3" {
		extra = append(extra, "-reconfigure")
	}
	initCmd := runner.InitWithArgsCmd(extra...)
	cmds = append(cmds, initCmd.Shown())
	res, err := run.Output(initCmd, 10*time.Minute)
	if err != nil {
		return cmds, http.StatusUnprocessableEntity, scrubSecrets(err.Error(), secrets), ""
	}
	if res.Exit != 0 {
		raw := scrubSecrets(strings.TrimSpace(res.Stderr+"\n"+res.Stdout), secrets)
		msg := firstNonEmpty(tf.Explain(raw), firstLine(strings.TrimSpace(scrubSecrets(res.Message(), secrets))), fmt.Sprintf("terraform init failed (exit %d).", res.Exit))
		return cmds, http.StatusUnprocessableEntity, msg, raw
	}
	return cmds, 0, "", ""
}
