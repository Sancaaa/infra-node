package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/backup"
	"infra-node/internal/remote"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Server holds what every request needs.
type Server struct {
	// Version and started fill the line under the tool's name in the sidebar
	// (OD-33). main sets Version; started is when this process began. Version
	// is not the same as version below, which caches the Ansible version.
	Version string
	started time.Time

	db         *sql.DB
	remote     *remote.Remote // the dashboard's SSH key, and what it does over SSH
	loginLimit *loginLimiter
	clock      func() time.Time // time source for TOTP and sessions; tests may override
	// checks limits how many passwords are being checked at once. bcrypt is slow
	// on purpose, so a flood of logins would keep every CPU busy; the others wait
	// their turn, and give up if it takes too long.
	checks chan struct{}
	anon   *eventCap

	// Hosts that were told to reboot and are being waited for. The check every
	// minute leaves them alone: a host that is down on purpose is not an alarm.
	mu        sync.Mutex
	rebooting map[int64]bool
	reboot    rebootTiming

	// Ansible (IM4) & TargetLockManager (OD-51 Stage 13). genMu makes the files
	// be written one run at a time; lockMgr locks sorted host_id sets and
	// bounds concurrent Ansible/Terraform subprocesses.
	ansible ansible.Runner
	genMu   sync.Mutex
	lockMgr *TargetLockManager
	version versionCache
	// rebootSeq lets one "Reboot one by one" go at a time.
	rebootSeq sync.Mutex

	// Proxmox, Cloudflare DNS, and Custom Stacks (IM7, OD-46, OD-47, OD-49).
	// Each target and stack has its own isolated workspace, lock, pending plan, and drift report.
	tf                tf.Runner
	tfVersion         versionCache
	targetsMu         sync.Mutex
	targetRuntimes    map[int64]*targetRuntime
	dnsMu             sync.Mutex
	dnsRuntimes       map[int64]*targetRuntime
	awsMu             sync.Mutex
	awsRuntimes       map[int64]*targetRuntime
	stacksMu          sync.Mutex
	stackRuntimes     map[int64]*targetRuntime
	provision         provisionTiming
	hostTarget        func(m store.Machine, ip string) remote.Target
	cloudflareAPIBase string
	awsClientFn       func(creds tf.AWSCredentials, region string) (*tf.AWSClient, error)

	// Compliance checks, scheduler, and Stage 14 Telegram alerting (IM9, OD-52).
	schedMu         sync.Mutex
	schedJobs       map[string]*scheduleJob
	schedWake       chan struct{}
	compMu          sync.Mutex
	lastCompliance  *complianceReport
	telegram        *telegramHub
	alertMu         sync.Mutex
	tfDriftAlerted  map[string]store.Machine
	ansDriftAlerted map[int64]string

	// Stage 15 (OD-53): R2 remote state, age backups, and Hybrid GitOps hooks.
	r2TestFn   func(ctx context.Context, cfg tf.R2BackendConfig, sec tf.R2Secrets) error
	r2ClientFn func(ctx context.Context, cfg tf.R2BackendConfig, sec tf.R2Secrets) (backup.R2ObjectClient, error)
	gitBin     string
	gitSyncMu  sync.Mutex
	gitSyncWG  sync.WaitGroup
}

// provisionTiming controls wait loops after a container is created and how long
// a saved Terraform plan stays valid. Tests shorten these so they run quickly.
type provisionTiming struct {
	sshWait  time.Duration
	sshPoll  time.Duration
	dhcpWait time.Duration
	dhcpPoll time.Duration
	planTTL  time.Duration
}

// rebootTiming is how a reboot is waited for. It is a field so a test can make
// it fast.
type rebootTiming struct {
	settle  time.Duration // before the first look: the host is still shutting down
	poll    time.Duration // between looks
	timeout time.Duration // after this, the host is called offline
}

func NewServer(db *sql.DB, rem *remote.Remote) *Server {
	s := &Server{
		started:        time.Now(),
		db:             db,
		remote:         rem,
		loginLimit:     newLoginLimiter(),
		clock:          time.Now,
		checks:         make(chan struct{}, 4),
		anon:           &eventCap{now: time.Now},
		rebooting:      map[int64]bool{},
		reboot:         rebootTiming{settle: 10 * time.Second, poll: 5 * time.Second, timeout: 10 * time.Minute},
		ansible:        ansible.NewRunner(filepath.Join(rem.DataDir(), "ansible")),
		lockMgr:        NewTargetLockManager(0),
		tf:             tf.NewRunner(filepath.Join(rem.DataDir(), "terraform"), tf.SecretPath(rem.DataDir())),
		targetRuntimes: map[int64]*targetRuntime{},
		dnsRuntimes:    map[int64]*targetRuntime{},
		awsRuntimes:    map[int64]*targetRuntime{},
		stackRuntimes:  map[int64]*targetRuntime{},
		provision: provisionTiming{
			sshWait:  60 * time.Second,
			sshPoll:  3 * time.Second,
			dhcpWait: 30 * time.Second,
			dhcpPoll: 2 * time.Second,
			planTTL:  15 * time.Minute,
		},
		schedJobs:       defaultSchedJobs(),
		schedWake:       make(chan struct{}, 1),
		tfDriftAlerted:  map[string]store.Machine{},
		ansDriftAlerted: map[int64]string{},
	}
	s.telegram = newTelegramHub(s, rem.DataDir())
	s.migrateLegacyProxmoxFiles()
	return s
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// handler is what a route does once the person is known and allowed.
type handler func(w http.ResponseWriter, r *http.Request, me store.User)

// route is one line of the API. The table in routes() is the whole API, so a
// route cannot be added without saying who may use it, and a test can walk it.
type route struct {
	pattern    string
	action     Action
	tokenScope string // non-empty allows Bearer API tokens with this scope; empty forbids token auth
	public     bool   // only login: no session needed
	handle     handler
}

func (s *Server) routes() []route {
	return []route{
		{pattern: "POST /api/login", public: true},

		{pattern: "POST /api/logout", action: ActionSelf, handle: s.logout},
		{pattern: "GET /api/me", action: ActionSelf, handle: s.me},
		{pattern: "POST /api/me/password", action: ActionSelf, handle: s.changePassword},
		{pattern: "POST /api/me/totp/reset", action: ActionSelf, handle: s.resetMyTOTP},
		{pattern: "GET /api/me/sessions", action: ActionSelf, handle: s.mySessions},
		{pattern: "POST /api/me/sessions/revoke-others", action: ActionSelf, handle: s.revokeOtherSessions},
		{pattern: "GET /api/me/telegram", action: ActionSelf, handle: s.getMyTelegram},
		{pattern: "POST /api/me/telegram/link", action: ActionSelf, handle: s.linkMyTelegram},
		{pattern: "DELETE /api/me/telegram", action: ActionSelf, handle: s.unlinkMyTelegram},

		{pattern: "GET /api/audit", action: ActionAudit, handle: s.history},
		{pattern: "GET /api/overview", action: ActionView, handle: s.overview},
		{pattern: "GET /api/runs/active", action: ActionView, handle: s.activeRuns},
		{pattern: "GET /api/runs", action: ActionView, handle: s.listRuns},
		{pattern: "GET /api/runs/{id}", action: ActionView, tokenScope: store.ScopeTriggerPlaybook, handle: s.getRun},
		{pattern: "POST /api/runs/{id}/retry", action: ActionOperate, handle: s.retryRun},

		{pattern: "GET /api/ssh-key", action: ActionSettings, handle: s.sshKey},

		{pattern: "GET /api/inventory", action: ActionView, tokenScope: store.ScopeReadInventory, handle: s.inventoryAPI},
		{pattern: "GET /api/hosts", action: ActionView, tokenScope: store.ScopeReadInventory, handle: s.listHosts},
		{pattern: "POST /api/hosts", action: ActionManageHosts, handle: s.addHost},
		{pattern: "POST /api/hosts/{id}/edit", action: ActionManageHosts, handle: s.editHost},
		{pattern: "POST /api/hosts/{id}/check", action: ActionOperate, handle: s.checkHost},
		{pattern: "POST /api/hosts/{id}/trust-key", action: ActionManageHosts, handle: s.trustHostKey},
		{pattern: "POST /api/hosts/{id}/remove", action: ActionManageHosts, handle: s.removeHost},

		// The quick actions (IM3).
		{pattern: "GET /api/hosts/{id}/details", action: ActionView, handle: s.hostDetails},
		{pattern: "GET /api/hosts/{id}/services", action: ActionOperate, handle: s.hostServices},
		{pattern: "GET /api/hosts/{id}/logs", action: ActionOperate, handle: s.serviceLogs},
		{pattern: "POST /api/hosts/{id}/restart", action: ActionOperate, handle: s.restartService},
		{pattern: "POST /api/hosts/{id}/reboot", action: ActionOperate, handle: s.rebootHost},
		{pattern: "POST /api/hosts/{id}/run", action: ActionRun, handle: s.runCommand},

		// Groups and variables (IM4). Managing and listing groups is for admins;
		// variables on a host remain readable to operators.
		{pattern: "GET /api/groups", action: ActionManageGroups, handle: s.listGroups},
		{pattern: "POST /api/groups", action: ActionManageGroups, handle: s.createGroup},
		{pattern: "POST /api/groups/{id}", action: ActionManageGroups, handle: s.updateGroup},
		{pattern: "POST /api/groups/{id}/rename", action: ActionManageGroups, handle: s.renameGroup},
		{pattern: "POST /api/groups/{id}/delete", action: ActionManageGroups, handle: s.deleteGroup},
		{pattern: "POST /api/groups/{id}/hosts", action: ActionManageGroups, handle: s.changeGroupHosts},
		{pattern: "GET /api/groups/{id}/vars", action: ActionOperate, handle: s.groupVars},
		{pattern: "POST /api/groups/{id}/vars", action: ActionManageGroups, handle: s.setGroupVars},
		{pattern: "GET /api/hosts/{id}/vars", action: ActionOperate, handle: s.hostVars},
		{pattern: "POST /api/hosts/{id}/vars", action: ActionManageGroups, handle: s.setHostVars},

		// Profiles and configuring hosts (IM5). Anybody who may look sees the
		// library; a profile's parameters are an operator's to read, like the
		// variables; changing a profile is an admin's, and so is nothing else:
		// Preview and Apply are an operator's.
		{pattern: "GET /api/library", action: ActionView, handle: s.library},
		{pattern: "GET /api/groups/{id}/profile", action: ActionOperate, handle: s.groupProfile},
		{pattern: "POST /api/groups/{id}/profile", action: ActionManageGroups, handle: s.setGroupProfile},
		{pattern: "GET /api/hosts/{id}/profile", action: ActionOperate, handle: s.hostProfile},
		{pattern: "POST /api/hosts/{id}/profile", action: ActionManageGroups, handle: s.setHostProfile},
		{pattern: "POST /api/configure", action: ActionOperate, handle: s.configure},

		// Operations at scale (IM6). Updating packages and rebooting are an
		// operator's, like Apply. Access, secrets and custom playbooks are an
		// admin's, to look at as well as to change: who may log in where, which
		// secrets exist and free-form Ansible are not for every operator.
		{pattern: "POST /api/patch", action: ActionOperate, handle: s.patch},
		{pattern: "POST /api/patch/reboot", action: ActionOperate, handle: s.rebootSequence},

		{pattern: "GET /api/access", action: ActionAccess, handle: s.listAccess},
		{pattern: "POST /api/access/keys", action: ActionAccess, handle: s.addAccessKey},
		{pattern: "POST /api/access/keys/{id}/grants", action: ActionAccess, handle: s.setAccessGrants},
		{pattern: "POST /api/access/keys/{id}/delete", action: ActionAccess, handle: s.deleteAccessKey},
		{pattern: "POST /api/access/keys/{id}/revoke", action: ActionAccess, handle: s.revokeAccessKey},
		{pattern: "POST /api/access/apply", action: ActionAccess, handle: s.applyAccess},

		{pattern: "GET /api/secrets", action: ActionSecrets, handle: s.listSecrets},
		{pattern: "POST /api/secrets", action: ActionSecrets, handle: s.setSecret},
		{pattern: "POST /api/secrets/{name}/delete", action: ActionSecrets, handle: s.deleteSecret},

		{pattern: "GET /api/vault", action: ActionSecrets, handle: s.listVault},
		{pattern: "POST /api/vault", action: ActionSecrets, handle: s.setVaultEntry},
		{pattern: "POST /api/vault/{key}/delete", action: ActionSecrets, handle: s.deleteVaultEntry},

		{pattern: "GET /api/playbooks", action: ActionPlaybooks, handle: s.listPlaybooks},
		{pattern: "GET /api/playbooks/catalog", action: ActionPlaybooks, handle: s.playbookCatalog},
		{pattern: "POST /api/playbooks/render", action: ActionPlaybooks, handle: s.renderPlaybookBuilder},
		{pattern: "POST /api/playbooks/check", action: ActionPlaybooks, handle: s.checkPlaybookDraft},
		{pattern: "GET /api/playbooks/{name}", action: ActionPlaybooks, handle: s.getPlaybook},
		{pattern: "GET /api/playbooks/{name}/export", action: ActionPlaybooks, handle: s.exportPlaybook},
		{pattern: "POST /api/playbooks", action: ActionPlaybooks, handle: s.savePlaybook},
		{pattern: "POST /api/playbooks/{name}/delete", action: ActionPlaybooks, handle: s.deletePlaybook},
		{pattern: "POST /api/playbooks/{name}/run", action: ActionPlaybooks, tokenScope: store.ScopeTriggerPlaybook, handle: s.runPlaybook},

		{pattern: "GET /api/ansible", action: ActionView, handle: s.ansibleInfo},
		{pattern: "GET /api/ansible/export", action: ActionSettings, handle: s.exportAnsibleBundle},
		{pattern: "POST /api/ansible/ping", action: ActionOperate, handle: s.ansiblePing},
		{pattern: "POST /api/ansible/facts", action: ActionOperate, handle: s.ansibleFacts},
		// Generated Ansible + Terraform files include custom playbooks, secret names/!vault
		// blocks, and im_access SSH keys, so reading them is admin-only (OD-43).
		{pattern: "GET /api/code", action: ActionSettings, handle: s.viewCode},

		// Proxmox settings, targets, and Terraform machines (IM7, OD-46 Stage 6).
		{pattern: "GET /api/proxmox", action: ActionSettings, handle: s.getProxmox},
		{pattern: "POST /api/proxmox", action: ActionSettings, handle: s.saveProxmox},
		{pattern: "POST /api/proxmox/test", action: ActionSettings, handle: s.testProxmox},
		{pattern: "GET /api/proxmox/targets", action: ActionSettings, handle: s.listProxmoxTargets},
		{pattern: "POST /api/proxmox/targets", action: ActionSettings, handle: s.createProxmoxTarget},
		{pattern: "POST /api/proxmox/targets/{id}", action: ActionSettings, handle: s.updateProxmoxTarget},
		{pattern: "POST /api/proxmox/targets/{id}/test", action: ActionSettings, handle: s.testProxmoxTarget},
		{pattern: "POST /api/proxmox/targets/{id}/defaults", action: ActionSettings, handle: s.saveProxmoxTargetDefaults},
		{pattern: "POST /api/proxmox/targets/{id}/default", action: ActionSettings, handle: s.setDefaultProxmoxTarget},
		{pattern: "POST /api/proxmox/targets/{id}/delete", action: ActionSettings, handle: s.deleteProxmoxTarget},

		// Stage 10-11 (OD-49): Non-Proxmox provider targets (Cloudflare, AWS) & Guided Cloudflare DNS.
		{pattern: "GET /api/providers/targets", action: ActionSettings, handle: s.listProviderTargets},
		{pattern: "POST /api/providers/targets", action: ActionSettings, handle: s.createProviderTarget},
		{pattern: "POST /api/providers/targets/{id}", action: ActionSettings, handle: s.updateProviderTarget},
		{pattern: "POST /api/providers/targets/{id}/test", action: ActionSettings, handle: s.testProviderTarget},
		{pattern: "POST /api/providers/targets/{id}/defaults", action: ActionSettings, handle: s.saveProviderTargetDefaults},
		{pattern: "POST /api/providers/targets/{id}/default", action: ActionSettings, handle: s.setDefaultProviderTarget},
		{pattern: "POST /api/providers/targets/{id}/delete", action: ActionSettings, handle: s.deleteProviderTarget},
		{pattern: "GET /api/providers/targets/{id}/zones/{zone_id}/records", action: ActionManageMachines, handle: s.listZoneDNSRecords},

		{pattern: "GET /api/dns", action: ActionView, handle: s.listDNS},
		{pattern: "POST /api/dns/preview", action: ActionOperate, handle: s.previewDNSRecord},
		{pattern: "POST /api/dns", action: ActionManageMachines, handle: s.createDNSRecord},
		{pattern: "POST /api/dns/{id}/edit", action: ActionManageMachines, handle: s.editDNSRecord},
		{pattern: "POST /api/dns/{id}/remove", action: ActionManageMachines, handle: s.removeDNSRecord},
		{pattern: "POST /api/dns/{id}/cancel", action: ActionManageMachines, handle: s.cancelDNSRecord},
		{pattern: "POST /api/dns/plan", action: ActionManageMachines, handle: s.planDNS},
		{pattern: "POST /api/dns/apply", action: ActionManageMachines, handle: s.applyDNS},
		{pattern: "POST /api/dns/drift", action: ActionOperate, handle: s.driftDNS},
		{pattern: "POST /api/dns/adopt/preview", action: ActionManageMachines, handle: s.adoptDNSPreview},
		{pattern: "GET /api/dns/export", action: ActionManageMachines, handle: s.exportDNSBundle},
		{pattern: "GET /api/dns/backups", action: ActionManageMachines, handle: s.listDNSBackups},
		{pattern: "POST /api/dns/backups/{id}/preview", action: ActionManageMachines, handle: s.previewDNSRestore},
		{pattern: "POST /api/dns/backups/{id}/restore", action: ActionManageMachines, handle: s.restoreDNSBackup},

		// Stage 12 (OD-49): Guided AWS EC2 provisioning, runtime lifecycle, and EBS snapshots.
		{pattern: "GET /api/aws/ec2", action: ActionView, handle: s.listAWSEC2},
		{pattern: "POST /api/aws/ec2/preview", action: ActionOperate, handle: s.previewAWSEC2},
		{pattern: "POST /api/aws/ec2", action: ActionManageMachines, handle: s.createAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/edit", action: ActionManageMachines, handle: s.editAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/remove", action: ActionManageMachines, handle: s.removeAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/cancel", action: ActionManageMachines, handle: s.cancelAWSEC2},
		{pattern: "POST /api/aws/ec2/plan", action: ActionManageMachines, handle: s.planAWSEC2},
		{pattern: "POST /api/aws/ec2/apply", action: ActionManageMachines, handle: s.applyAWSEC2},
		{pattern: "POST /api/aws/ec2/drift", action: ActionOperate, handle: s.driftAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/start", action: ActionOperate, handle: s.startAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/stop", action: ActionOperate, handle: s.stopAWSEC2},
		{pattern: "POST /api/aws/ec2/{id}/reboot", action: ActionOperate, handle: s.rebootAWSEC2},
		{pattern: "GET /api/aws/ec2/{id}/snapshots", action: ActionView, handle: s.listAWSEC2Snapshots},
		{pattern: "POST /api/aws/ec2/{id}/snapshots", action: ActionOperate, handle: s.createAWSEC2Snapshot},
		{pattern: "POST /api/aws/ec2/{id}/snapshots/{snap}/delete", action: ActionManageMachines, handle: s.deleteAWSEC2Snapshot},
		{pattern: "GET /api/aws/ec2/export", action: ActionManageMachines, handle: s.exportAWSEC2Bundle},
		{pattern: "GET /api/aws/ec2/backups", action: ActionManageMachines, handle: s.listAWSEC2Backups},
		{pattern: "POST /api/aws/ec2/backups/{id}/preview", action: ActionManageMachines, handle: s.previewAWSEC2Restore},
		{pattern: "POST /api/aws/ec2/backups/{id}/restore", action: ActionManageMachines, handle: s.restoreAWSEC2Backup},

		{pattern: "GET /api/machines", action: ActionView, handle: s.listMachines},
		{pattern: "POST /api/machines", action: ActionManageMachines, handle: s.createMachine},
		{pattern: "POST /api/machines/preview", action: ActionOperate, handle: s.previewMachine},
		{pattern: "POST /api/machines/{id}/edit", action: ActionManageMachines, handle: s.editMachine},
		{pattern: "GET /api/machines/{id}/export", action: ActionManageMachines, handle: s.exportMachine},
		{pattern: "POST /api/machines/{id}/resize", action: ActionManageMachines, handle: s.resizeMachine},
		{pattern: "POST /api/machines/{id}/remove", action: ActionManageMachines, handle: s.removeMachine},
		{pattern: "POST /api/machines/{id}/cancel", action: ActionManageMachines, handle: s.cancelMachine},
		{pattern: "POST /api/machines/{id}/start", action: ActionOperate, handle: s.startMachine},
		{pattern: "POST /api/machines/{id}/stop", action: ActionOperate, handle: s.stopMachine},
		{pattern: "GET /api/machines/{id}/snapshots", action: ActionView, handle: s.listMachineSnapshots},
		{pattern: "POST /api/machines/{id}/snapshots", action: ActionOperate, handle: s.createMachineSnapshot},
		{pattern: "POST /api/machines/{id}/snapshots/{snap}/rollback", action: ActionManageMachines, handle: s.rollbackMachineSnapshot},
		{pattern: "POST /api/machines/{id}/snapshots/{snap}/delete", action: ActionManageMachines, handle: s.deleteMachineSnapshot},

		// Stage 8: Custom Blueprints (Mini Foundry), Draft Machine Requests, and Policy Campaigns.
		{pattern: "GET /api/blueprints", action: ActionOperate, handle: s.listCustomBlueprints},
		{pattern: "POST /api/blueprints", action: ActionManageMachines, handle: s.createCustomBlueprint},
		{pattern: "POST /api/blueprints/{id}", action: ActionManageMachines, handle: s.updateCustomBlueprint},
		{pattern: "POST /api/blueprints/{id}/delete", action: ActionManageMachines, handle: s.deleteCustomBlueprint},
		{pattern: "GET /api/machine-requests", action: ActionOperate, handle: s.listMachineRequests},
		{pattern: "POST /api/machine-requests", action: ActionOperate, handle: s.createMachineRequest},
		{pattern: "POST /api/machine-requests/{id}/approve", action: ActionManageMachines, handle: s.approveMachineRequest},
		{pattern: "POST /api/machine-requests/{id}/reject", action: ActionManageMachines, handle: s.rejectMachineRequest},
		{pattern: "GET /api/machines/policy-scan", action: ActionManageMachines, handle: s.policyScan},
		{pattern: "POST /api/machines/policy-remediate", action: ActionManageMachines, handle: s.policyRemediate},

		// Stage 9 (OD-47): Custom Terraform Stacks (raw HCL workspaces).
		{pattern: "GET /api/stacks", action: ActionView, handle: s.listStacks},
		{pattern: "GET /api/stacks/{id}", action: ActionManageMachines, handle: s.getStack},
		{pattern: "POST /api/stacks", action: ActionManageMachines, handle: s.createStack},
		{pattern: "POST /api/stacks/{id}", action: ActionManageMachines, handle: s.updateStack},
		{pattern: "POST /api/stacks/{id}/plan", action: ActionManageMachines, handle: s.planStack},
		{pattern: "POST /api/stacks/{id}/apply", action: ActionManageMachines, handle: s.applyStack},
		{pattern: "POST /api/stacks/{id}/enroll", action: ActionManageMachines, handle: s.enrollStackHosts},
		{pattern: "POST /api/stacks/{id}/delete", action: ActionManageMachines, handle: s.deleteStack},
		{pattern: "GET /api/stacks/{id}/export", action: ActionManageMachines, handle: s.exportStack},
		{pattern: "GET /api/stacks/{id}/backups", action: ActionManageMachines, handle: s.listStackBackups},
		{pattern: "POST /api/stacks/{id}/backups/{bid}/preview", action: ActionManageMachines, handle: s.previewStackRestore},
		{pattern: "POST /api/stacks/{id}/backups/{bid}/restore", action: ActionManageMachines, handle: s.restoreStackBackup},

		{pattern: "GET /api/terraform/export", action: ActionManageMachines, handle: s.exportTerraformBundle},
		{pattern: "POST /api/terraform/plan", action: ActionManageMachines, handle: s.terraformPlan},
		{pattern: "POST /api/terraform/apply", action: ActionManageMachines, handle: s.terraformApply},

		// Drift, rebuild, adopt and state backups (IM8).
		{pattern: "POST /api/terraform/drift", action: ActionOperate, handle: s.checkDrift},
		{pattern: "POST /api/machines/{id}/accept-drift", action: ActionManageMachines, handle: s.acceptDrift},
		{pattern: "POST /api/machines/adopt/preview", action: ActionManageMachines, handle: s.adoptPreview},
		{pattern: "GET /api/terraform/backups", action: ActionManageMachines, handle: s.listBackups},
		{pattern: "POST /api/terraform/backups/{id}/preview", action: ActionManageMachines, handle: s.previewRestore},
		{pattern: "POST /api/terraform/backups/{id}/restore", action: ActionManageMachines, handle: s.restoreBackup},

		// Compliance and scheduler (IM9).
		{pattern: "POST /api/compliance/check", action: ActionOperate, handle: s.checkCompliance},
		{pattern: "GET /api/schedule", action: ActionView, handle: s.getSchedule},
		{pattern: "POST /api/schedule", action: ActionSettings, handle: s.saveSchedule},

		// Addresses of the other dashboards (OD-34).
		{pattern: "POST /api/settings/links", action: ActionSettings, handle: s.saveLinks},

		// Guardrail policy knobs, structured rules & read-only topology (OD-43 Stage 3, OD-46 Stage 8).
		{pattern: "GET /api/settings/guardrails", action: ActionSettings, handle: s.getGuardrails},
		{pattern: "POST /api/settings/guardrails", action: ActionSettings, handle: s.saveGuardrails},
		{pattern: "GET /api/settings/guardrail-rules", action: ActionSettings, handle: s.listGuardrailRules},
		{pattern: "POST /api/settings/guardrail-rules", action: ActionSettings, handle: s.createGuardrailRule},
		{pattern: "POST /api/settings/guardrail-rules/{id}", action: ActionSettings, handle: s.updateGuardrailRule},
		{pattern: "POST /api/settings/guardrail-rules/{id}/delete", action: ActionSettings, handle: s.deleteGuardrailRule},
		{pattern: "GET /api/settings/snapshots", action: ActionSettings, handle: s.getSnapshotSettings},
		{pattern: "POST /api/settings/snapshots", action: ActionSettings, handle: s.saveSnapshotSettings},
		{pattern: "GET /api/settings/telegram", action: ActionSettings, handle: s.getTelegramSettings},
		{pattern: "PUT /api/settings/telegram", action: ActionSettings, handle: s.saveTelegramSettings},
		{pattern: "DELETE /api/settings/telegram", action: ActionSettings, handle: s.deleteTelegramSettings},
		{pattern: "POST /api/settings/telegram/test", action: ActionSettings, handle: s.testTelegramSettings},
		{pattern: "GET /api/settings/r2", action: ActionSettings, handle: s.getR2Settings},
		{pattern: "PUT /api/settings/r2", action: ActionSettings, handle: s.saveR2Settings},
		{pattern: "DELETE /api/settings/r2", action: ActionSettings, handle: s.deleteR2Settings},
		{pattern: "POST /api/settings/r2/test", action: ActionSettings, handle: s.testR2Settings},
		{pattern: "POST /api/settings/r2/migrate", action: ActionSettings, handle: s.migrateStateToR2},
		{pattern: "GET /api/backup/list", action: ActionSettings, handle: s.listR2Backups},
		{pattern: "POST /api/backup/run", action: ActionSettings, handle: s.runOffsiteBackup},
		{pattern: "GET /api/git/sync", action: ActionSettings, handle: s.getGitSync},
		{pattern: "POST /api/git/sync", action: ActionSettings, tokenScope: store.ScopeTriggerGitSync, handle: s.syncGitNow},
		{pattern: "PUT /api/git/sync", action: ActionSettings, handle: s.saveGitSync},
		{pattern: "DELETE /api/git/sync", action: ActionSettings, handle: s.deleteGitSync},
		{pattern: "POST /api/git/sync/now", action: ActionSettings, tokenScope: store.ScopeTriggerGitSync, handle: s.syncGitNow},
		{pattern: "GET /api/git/sources", action: ActionSettings, handle: s.listGitSources},
		{pattern: "POST /api/git/sources", action: ActionSettings, handle: s.createGitSource},
		{pattern: "POST /api/git/sources/{id}/delete", action: ActionSettings, handle: s.deleteGitSource},
		{pattern: "POST /api/git/sources/{id}/sync", action: ActionSettings, tokenScope: store.ScopeTriggerGitSync, handle: s.syncGitSource},
		{pattern: "POST /api/drift/snooze", action: ActionOperate, handle: s.snoozeDrift},
		{pattern: "DELETE /api/drift/snooze", action: ActionOperate, handle: s.unsnoozeDrift},
		{pattern: "GET /api/topology", action: ActionView, handle: s.topology},

		{pattern: "GET /api/users", action: ActionManageUsers, handle: s.listUsers},
		{pattern: "POST /api/users", action: ActionManageUsers, handle: s.createUser},
		{pattern: "POST /api/users/{id}/role", action: ActionManageUsers, handle: s.setUserRole},
		{pattern: "GET /api/users/{id}/group-roles", action: ActionManageUsers, handle: s.getUserGroupRoles},
		{pattern: "POST /api/users/{id}/group-roles", action: ActionManageUsers, handle: s.setUserGroupRoles},
		{pattern: "POST /api/users/{id}/password", action: ActionManageUsers, handle: s.resetUserPassword},
		{pattern: "POST /api/users/{id}/totp-reset", action: ActionManageUsers, handle: s.resetUserTOTP},
		{pattern: "POST /api/users/{id}/disable", action: ActionManageUsers, handle: s.disableUser},
		{pattern: "POST /api/users/{id}/enable", action: ActionManageUsers, handle: s.enableUser},

		{pattern: "GET /api/tokens", action: ActionManageUsers, handle: s.listTokens},
		{pattern: "POST /api/tokens", action: ActionManageUsers, handle: s.createToken},
		{pattern: "POST /api/tokens/{id}/revoke", action: ActionManageUsers, handle: s.revokeToken},
		{pattern: "DELETE /api/tokens/{id}", action: ActionManageUsers, handle: s.deleteToken},

		// Everything else under /api: a person who is not logged in gets the same
		// 401 as for a real route (nothing about the API is learned without a
		// login), and a logged-in one gets a plain 404.
		{pattern: "/api/", action: ActionSelf, handle: notFound},
	}
}

// Routes registers the API.
func (s *Server) Routes(mux *http.ServeMux) {
	for _, rt := range s.routes() {
		switch {
		case rt.public:
			mux.HandleFunc(rt.pattern, s.login)
		default:
			mux.HandleFunc(rt.pattern, s.api(rt.action, rt.tokenScope, rt.handle))
		}
	}
}

// api wraps every route except login: it finds the person behind the session
// cookie or scoped Bearer API token (401 if neither), verifies route tokenScope
// and user role/group permissions (403 if not), and only then runs the handler.
//
// A refusal is written to History, so it can be seen who tried what.
func (s *Server) api(action Action, tokenScope string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rawTok, ok := bearerTokenFromRequest(r); ok {
			tok, me, err := store.AuthenticateAPIToken(s.db, rawTok, s.now())
			if errors.Is(err, store.ErrNotFound) {
				s.recordCapped(r, store.User{}, "token.refused", store.ResultRefused, "invalid or expired token: "+r.Method+" "+r.URL.Path)
				writeError(w, http.StatusUnauthorized, "Invalid or expired API token.")
				return
			}
			if err != nil {
				serverError(w, "check the API token", err)
				return
			}
			if tokenScope == "" || !tok.HasScope(tokenScope) {
				s.record(r, me, "token.refused", tok.Name, store.ResultRefused, "scope mismatch ("+tokenScope+"): "+r.Method+" "+r.URL.Path)
				writeError(w, http.StatusForbidden, "Your API token is not permitted to access this endpoint.")
				return
			}
			sc, err := s.loadUserScope(me)
			if err != nil {
				serverError(w, "check user scope", err)
				return
			}
			if !sc.canAction(me, action) {
				s.record(r, me, string(action), tok.Name, store.ResultRefused, r.Method+" "+r.URL.Path)
				writeError(w, http.StatusForbidden, "Your role is not allowed to do that.")
				return
			}
			h(w, r, me)
			return
		}

		me, err := s.sessionUser(r)
		if errors.Is(err, store.ErrNotFound) {
			s.recordCapped(r, store.User{}, "unauthenticated", store.ResultRefused, r.Method+" "+r.URL.Path)
			writeError(w, http.StatusUnauthorized, "Log in first.")
			return
		}
		if err != nil {
			serverError(w, "check the session", err)
			return
		}
		sc, err := s.loadUserScope(me)
		if err != nil {
			serverError(w, "check user scope", err)
			return
		}
		if !sc.canAction(me, action) {
			s.record(r, me, string(action), "", store.ResultRefused, r.Method+" "+r.URL.Path)
			writeError(w, http.StatusForbidden, "Your role is not allowed to do that.")
			return
		}
		h(w, r, me)
	}
}

func notFound(w http.ResponseWriter, r *http.Request, me store.User) {
	writeError(w, http.StatusNotFound, "There is nothing at that address.")
}

// record writes one line of History. A failure to write is logged and
// otherwise ignored: the action it describes has already happened (or been
// refused), and failing the request now would not undo it.
func (s *Server) record(r *http.Request, who store.User, action, target, result, detail string) {
	s.recordFrom(clientIP(r), who, action, target, result, detail)
}

// maxDetail is as long as a line of History may be. A command that an admin
// ran is written in full, so it is generous; it is still a limit, because the
// text comes from a request.
const maxDetail = 2000

// recordFrom is record for something that happens after the request is over
// (a reboot that finished): there is no request any more, only who asked and
// from where.
func (s *Server) recordFrom(ip string, who store.User, action, target, result, detail string) {
	if len(detail) > maxDetail {
		detail = detail[:maxDetail]
	}
	err := store.AddEvent(s.db, store.Event{
		UserID: who.ID, Username: who.Username,
		Action: action, Target: target, Result: result, Detail: detail,
		IP: ip,
	})
	if err != nil {
		slog.Error("write history", "err", err)
	}
	if result == store.ResultOK && gitOpsAutoPushActions[action] {
		s.maybeQueueGitOpsMirror(action + " " + target)
	}
}

// recordCapped is record for requests nobody is logged in for (who is the zero
// User, or the account a login was refused for), within the cap of eventCap.
func (s *Server) recordCapped(r *http.Request, who store.User, action, result, detail string) {
	if !s.anon.allow() {
		return
	}
	s.record(r, who, action, "", result, detail)
}

// ------------------------------------------------------------- requests

// readJSON reads a small JSON body. The cap stops anyone from making the
// server read a huge one.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	return readJSONLimit(w, r, into, 4096)
}

// readJSONLimit is readJSON for a body that may be bigger: a playbook is text of
// some pages.
func readJSONLimit(w http.ResponseWriter, r *http.Request, into any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := json.NewDecoder(r.Body).Decode(into); err != nil {
		writeError(w, http.StatusBadRequest, "The request is not valid JSON.")
		return false
	}
	return true
}

func serverError(w http.ResponseWriter, what string, err error) {
	slog.Error(what, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server.")
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// fromLocalProxy: Caddy runs on this machine, so a request that came from
// loopback may carry X-Forwarded-For. From anywhere else the header is a
// client's own claim and is ignored.
func fromLocalProxy(r *http.Request) bool {
	ip := net.ParseIP(remoteIP(r))
	return ip != nil && ip.IsLoopback()
}

// clientIP is the address of the person, for the login limiter and History.
// Caddy puts the real address last in X-Forwarded-For.
func clientIP(r *http.Request) string {
	if fromLocalProxy(r) {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			parts := strings.Split(forwarded, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return remoteIP(r)
}
