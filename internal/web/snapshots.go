package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Proxmox snapshots and automatic pre-change snapshot gate (Stage 4).

const (
	settingSnapshotAuto    = "snapshot.auto_before_risky"
	settingSnapshotMaxAuto = "snapshot.max_auto"
)

type SnapshotPolicy struct {
	AutoBeforeRisky string `json:"auto_before_risky"` // "off" | "opt_in" | "required"
	MaxAuto         int    `json:"max_auto"`          // 1..20
}

func defaultSnapshotPolicy() SnapshotPolicy {
	return SnapshotPolicy{AutoBeforeRisky: "opt_in", MaxAuto: 5}
}

func (s *Server) loadSnapshotPolicy() (SnapshotPolicy, error) {
	p := defaultSnapshotPolicy()
	raw, err := store.GetSettings(s.db, "snapshot.")
	if err != nil {
		return p, err
	}
	switch raw[settingSnapshotAuto] {
	case "off", "opt_in", "required":
		p.AutoBeforeRisky = raw[settingSnapshotAuto]
	}
	if n, err := strconv.Atoi(raw[settingSnapshotMaxAuto]); err == nil && n >= 1 && n <= 20 {
		p.MaxAuto = n
	}
	return p, nil
}

func (s *Server) getSnapshotSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	p, err := s.loadSnapshotPolicy()
	if err != nil {
		serverError(w, "read snapshot settings", err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) saveSnapshotSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	var req SnapshotPolicy
	if !readJSON(w, r, &req) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.AutoBeforeRisky))
	if mode != "off" && mode != "opt_in" && mode != "required" {
		s.failHost(w, r, me, "snapshots.settings", "snapshots", http.StatusBadRequest, "Auto-snapshot mode must be off, opt_in, or required.")
		return
	}
	if req.MaxAuto < 1 || req.MaxAuto > 20 {
		s.failHost(w, r, me, "snapshots.settings", "snapshots", http.StatusBadRequest, "Auto-snapshot retention must be between 1 and 20.")
		return
	}
	req.AutoBeforeRisky = mode
	for k, v := range map[string]string{
		settingSnapshotAuto:    req.AutoBeforeRisky,
		settingSnapshotMaxAuto: strconv.Itoa(req.MaxAuto),
	} {
		if err := store.SetSetting(s.db, k, v); err != nil {
			serverError(w, "save snapshot settings", err)
			return
		}
	}
	s.record(r, me, "snapshots.settings", "snapshots", store.ResultOK,
		fmt.Sprintf("auto=%s, max_auto=%d", req.AutoBeforeRisky, req.MaxAuto))
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) loadAppliedMachineForSnap(w http.ResponseWriter, r *http.Request) (store.Machine, *tf.ProxmoxClient, bool) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return store.Machine{}, nil, false
	}
	if m.AppliedAt == 0 || m.VMID == 0 {
		writeError(w, http.StatusConflict, "This machine has not been created on Proxmox yet.")
		return store.Machine{}, nil, false
	}
	client, _, configured, err := s.proxmoxClientForTarget(m.TargetID)
	if err != nil {
		serverError(w, "read Proxmox settings", err)
		return store.Machine{}, nil, false
	}
	if !configured || client == nil {
		writeError(w, http.StatusBadRequest, "Configure Proxmox in Settings first.")
		return store.Machine{}, nil, false
	}
	return m, client, true
}

type snapshotView struct {
	tf.ProxmoxSnapshot
	Auto bool `json:"auto"`
}

func (s *Server) listMachineSnapshots(w http.ResponseWriter, r *http.Request, me store.User) {
	m, client, ok := s.loadAppliedMachineForSnap(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionView) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	snaps, err := client.ListSnapshots(ctx, m.Node, m.EffectiveKind(), m.VMID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	views := make([]snapshotView, len(snaps))
	for i, sn := range snaps {
		views[i] = snapshotView{
			ProxmoxSnapshot: sn,
			Auto:            strings.HasPrefix(sn.Name, "im-pre-"),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"machine":   m.Name,
		"kind":      m.EffectiveKind(),
		"snapshots": views,
	})
}

func (s *Server) createMachineSnapshot(w http.ResponseWriter, r *http.Request, me store.User) {
	m, client, ok := s.loadAppliedMachineForSnap(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		VMState     bool   `json:"vmstate"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	target := "machine " + m.Name
	if err := tf.CheckSnapshotName(name); err != nil {
		s.failHost(w, r, me, "snapshot.create", target, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := client.CreateSnapshot(ctx, m.Node, m.EffectiveKind(), m.VMID, name, req.Description, req.VMState); err != nil {
		s.failHost(w, r, me, "snapshot.create", target, http.StatusBadGateway, err.Error())
		return
	}
	s.record(r, me, "snapshot.create", target, store.ResultOK, name)
	writeJSON(w, http.StatusCreated, map[string]any{"name": name})
}

func (s *Server) rollbackMachineSnapshot(w http.ResponseWriter, r *http.Request, me store.User) {
	m, client, ok := s.loadAppliedMachineForSnap(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	snap := strings.TrimSpace(r.PathValue("snap"))
	target := "machine " + m.Name
	if err := tf.CheckSnapshotName(snap); err != nil {
		s.failHost(w, r, me, "snapshot.rollback", target, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := client.RollbackSnapshot(ctx, m.Node, m.EffectiveKind(), m.VMID, snap); err != nil {
		s.failHost(w, r, me, "snapshot.rollback", target, http.StatusBadGateway, err.Error())
		return
	}
	s.record(r, me, "snapshot.rollback", target, store.ResultOK, snap)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteMachineSnapshot(w http.ResponseWriter, r *http.Request, me store.User) {
	m, client, ok := s.loadAppliedMachineForSnap(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	snap := strings.TrimSpace(r.PathValue("snap"))
	target := "machine " + m.Name
	if err := tf.CheckSnapshotName(snap); err != nil {
		s.failHost(w, r, me, "snapshot.delete", target, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := client.DeleteSnapshot(ctx, m.Node, m.EffectiveKind(), m.VMID, snap); err != nil {
		s.failHost(w, r, me, "snapshot.delete", target, http.StatusBadGateway, err.Error())
		return
	}
	s.record(r, me, "snapshot.delete", target, store.ResultOK, snap)
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------ pre-change snapshot gate

func wantAutoSnapshot(policy SnapshotPolicy, requested *bool) bool {
	switch policy.AutoBeforeRisky {
	case "required":
		return true
	case "opt_in":
		return requested != nil && *requested
	default:
		return false
	}
}

func (s *Server) proxmoxMachinesForHosts(hosts []store.Host) ([]store.Machine, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	machines, err := store.ListMachines(s.db)
	if err != nil {
		return nil, err
	}
	hostSet := make(map[int64]bool, len(hosts))
	for _, h := range hosts {
		hostSet[h.ID] = true
	}
	var out []store.Machine
	for _, m := range machines {
		if m.HostID > 0 && hostSet[m.HostID] && m.AppliedAt > 0 && m.VMID > 0 {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Server) takePreChangeSnapshots(ctx context.Context, r *http.Request, me store.User, policy SnapshotPolicy, machines []store.Machine, actionTag string) (string, error) {
	if len(machines) == 0 {
		return "", nil
	}
	clients := map[int64]*tf.ProxmoxClient{}
	for _, m := range machines {
		if _, seen := clients[m.TargetID]; seen {
			continue
		}
		client, _, configured, err := s.proxmoxClientForTarget(m.TargetID)
		if err != nil {
			return "", err
		}
		if !configured || client == nil {
			msg := "Cannot take pre-change snapshot: configure Proxmox in Settings first."
			s.record(r, me, "snapshot.auto", "machine "+m.Name, store.ResultFailed, msg)
			return "", errors.New(msg)
		}
		clients[m.TargetID] = client
	}
	snapName := fmt.Sprintf("im-pre-%s-%s", actionTag, s.now().UTC().Format("20060102-150405"))
	for _, m := range machines {
		client := clients[m.TargetID]
		if err := client.CreateSnapshot(ctx, m.Node, m.EffectiveKind(), m.VMID, snapName, "infra-node pre-"+actionTag, false); err != nil {
			s.record(r, me, "snapshot.auto", "machine "+m.Name, store.ResultFailed, err.Error())
			return "", fmt.Errorf("%s: pre-change snapshot failed: %w", m.Name, err)
		}
		s.record(r, me, "snapshot.auto", "machine "+m.Name, store.ResultOK, snapName)
		s.pruneAutoSnapshots(ctx, client, m, policy.MaxAuto)
	}
	return snapName, nil
}

func (s *Server) pruneAutoSnapshots(ctx context.Context, client *tf.ProxmoxClient, m store.Machine, maxKeep int) {
	if maxKeep < 1 {
		maxKeep = 5
	}
	snaps, err := client.ListSnapshots(ctx, m.Node, m.EffectiveKind(), m.VMID)
	if err != nil {
		slog.Warn("list snapshots for pruning", "machine", m.Name, "err", err)
		return
	}
	var autos []tf.ProxmoxSnapshot
	for _, sn := range snaps {
		if strings.HasPrefix(sn.Name, "im-pre-") {
			autos = append(autos, sn)
		}
	}
	sort.Slice(autos, func(i, j int) bool {
		if autos[i].SnapTime != autos[j].SnapTime {
			return autos[i].SnapTime > autos[j].SnapTime
		}
		return autos[i].Name > autos[j].Name
	})
	for i := maxKeep; i < len(autos); i++ {
		if err := client.DeleteSnapshot(ctx, m.Node, m.EffectiveKind(), m.VMID, autos[i].Name); err != nil {
			slog.Warn("prune old auto-snapshot", "machine", m.Name, "snap", autos[i].Name, "err", err)
		}
	}
}
