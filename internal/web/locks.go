package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"infra-node/internal/store"
)

const defaultMaxConcurrentRuns = 3

// MaxConcurrentRunsFromEnv reads INFRA_NODE_MAX_CONCURRENT_RUNS (default 3).
func MaxConcurrentRunsFromEnv() int {
	raw := os.Getenv("INFRA_NODE_MAX_CONCURRENT_RUNS")
	if raw == "" {
		return defaultMaxConcurrentRuns
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultMaxConcurrentRuns
	}
	if n > 64 {
		return 64
	}
	return n
}

type RunStatus string

const (
	RunWaiting RunStatus = "waiting"
	RunRunning RunStatus = "running"
)

type ActiveRun struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	HostIDs   []int64   `json:"host_ids,omitempty"`
	Status    RunStatus `json:"status"`
	Username  string    `json:"username"`
	StartedAt int64     `json:"started_at"`
	RunningAt int64     `json:"running_at,omitempty"`
}

// TargetLockManager coordinates per-host target-set locking (in sorted host_id
// order to prevent deadlocks), enforces a bounded global worker semaphore, and
// tracks active/waiting runs in memory.
type TargetLockManager struct {
	mu            sync.Mutex
	hostLocks     map[int64]chan struct{}
	runs          map[string]*ActiveRun
	sem           chan struct{}
	maxConcurrent int
}

func NewTargetLockManager(maxConcurrent int) *TargetLockManager {
	if maxConcurrent <= 0 {
		maxConcurrent = MaxConcurrentRunsFromEnv()
	}
	return &TargetLockManager{
		hostLocks:     make(map[int64]chan struct{}),
		runs:          make(map[string]*ActiveRun),
		sem:           make(chan struct{}, maxConcurrent),
		maxConcurrent: maxConcurrent,
	}
}

func (m *TargetLockManager) MaxConcurrent() int {
	return m.maxConcurrent
}

func uniqueSortedIDs(hostIDs []int64) []int64 {
	if len(hostIDs) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(hostIDs))
	out := make([]int64, 0, len(hostIDs))
	for _, id := range hostIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (m *TargetLockManager) hostLock(hostID int64) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.hostLocks[hostID]
	if ch == nil {
		ch = make(chan struct{}, 1)
		m.hostLocks[hostID] = ch
	}
	return ch
}

func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (m *TargetLockManager) addRun(id, kind, target, username string, hostIDs []int64, status RunStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	cp := make([]int64, len(hostIDs))
	copy(cp, hostIDs)
	r := &ActiveRun{
		ID:        id,
		Kind:      kind,
		Target:    target,
		HostIDs:   cp,
		Status:    status,
		Username:  username,
		StartedAt: now,
	}
	if status == RunRunning {
		r.RunningAt = now
	}
	m.runs[id] = r
}

func (m *TargetLockManager) markRunning(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.runs[id]; ok {
		r.Status = RunRunning
		r.RunningAt = time.Now().Unix()
	}
}

func (m *TargetLockManager) removeRun(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.runs, id)
}

// Acquire acquires per-host locks on the sorted unique hostIDs and then a slot
// on the global worker semaphore. If ctx is cancelled while waiting, any
// already-acquired locks are released cleanly and ctx.Err() is returned.
func (m *TargetLockManager) Acquire(ctx context.Context, kind, target, username string, hostIDs []int64) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ids := uniqueSortedIDs(hostIDs)
	id := newRunID()
	m.addRun(id, kind, target, username, ids, RunWaiting)

	acquired := make([]chan struct{}, 0, len(ids))
	releaseHosts := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			<-acquired[i]
		}
	}

	for _, hid := range ids {
		ch := m.hostLock(hid)
		select {
		case ch <- struct{}{}:
			acquired = append(acquired, ch)
		case <-ctx.Done():
			releaseHosts()
			m.removeRun(id)
			return nil, ctx.Err()
		}
	}

	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		releaseHosts()
		m.removeRun(id)
		return nil, ctx.Err()
	}

	m.markRunning(id)
	var once sync.Once
	return func() {
		once.Do(func() {
			<-m.sem
			releaseHosts()
			m.removeRun(id)
		})
	}, nil
}

// TryAcquire attempts to acquire all host locks and a worker slot without
// blocking. Returns (nil, false) if any target host or worker slot is busy.
func (m *TargetLockManager) TryAcquire(kind, target, username string, hostIDs []int64) (func(), bool) {
	ids := uniqueSortedIDs(hostIDs)
	acquired := make([]chan struct{}, 0, len(ids))
	releaseHosts := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			<-acquired[i]
		}
	}

	for _, hid := range ids {
		ch := m.hostLock(hid)
		select {
		case ch <- struct{}{}:
			acquired = append(acquired, ch)
		default:
			releaseHosts()
			return nil, false
		}
	}

	select {
	case m.sem <- struct{}{}:
	default:
		releaseHosts()
		return nil, false
	}

	id := newRunID()
	m.addRun(id, kind, target, username, ids, RunRunning)
	var once sync.Once
	return func() {
		once.Do(func() {
			<-m.sem
			releaseHosts()
			m.removeRun(id)
		})
	}, true
}

// Snapshot returns the max concurrency cap and a sorted slice of waiting/running runs.
func (m *TargetLockManager) Snapshot() (int, []ActiveRun) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ActiveRun, 0, len(m.runs))
	for _, r := range m.runs {
		cp := *r
		if len(r.HostIDs) > 0 {
			cp.HostIDs = make([]int64, len(r.HostIDs))
			copy(cp.HostIDs, r.HostIDs)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status == RunRunning
		}
		if out[i].StartedAt != out[j].StartedAt {
			return out[i].StartedAt < out[j].StartedAt
		}
		return out[i].ID < out[j].ID
	})
	return m.maxConcurrent, out
}

func (s *Server) activeRuns(w http.ResponseWriter, r *http.Request, me store.User) {
	maxConc, all := s.lockMgr.Snapshot()
	scope, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load user scope", err)
		return
	}
	visible := all
	if scope.scoped {
		visible = make([]ActiveRun, 0, len(all))
		for _, runItem := range all {
			if len(runItem.HostIDs) == 0 {
				continue
			}
			allowed := false
			for _, hid := range runItem.HostIDs {
				if scope.viewHosts[hid] {
					allowed = true
					break
				}
			}
			if allowed {
				visible = append(visible, runItem)
			}
		}
	}
	running, waiting := 0, 0
	for _, runItem := range visible {
		if runItem.Status == RunRunning {
			running++
		} else {
			waiting++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"max_concurrent": maxConc,
		"running":        running,
		"waiting":        waiting,
		"runs":           visible,
	})
}
