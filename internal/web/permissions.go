package web

import (
	"fmt"
	"net/http"

	"infra-node/internal/store"
)

// Action is something a person can try to do. Every route names the action it
// needs, and can() is the ONE place that says who may do it: the rules of the
// roadmap's "Roles" table can be audited by reading this file. The browser
// only hides buttons; it decides nothing.
type Action string

const (
	// Any logged-in person, whatever their role: their own profile and password.
	ActionSelf Action = "self"
	// Look at things: hosts and machines.
	ActionView Action = "view"
	// Audit log and recent activity on Overview: admin only, matching headnode.
	ActionAudit Action = "audit.view"
	// The everyday actions on hosts (operator): check a host now. IM3 adds the
	// quick actions to it.
	ActionOperate Action = "operate"
	// Users page: create, change a role, reset a password, disable.
	ActionManageUsers Action = "users.manage"
	// Add, edit and remove hosts, and trust a host's new key.
	ActionManageHosts Action = "hosts.manage"
	// Run any command on a host. Free text, as root if asked: only an admin.
	ActionRun Action = "hosts.run"
	// Create, rename and delete groups, change who is in them, and edit the
	// variables of groups and hosts.
	ActionManageGroups Action = "groups.manage"
	// Settings: the dashboard's SSH key (and, later, Proxmox).
	ActionSettings Action = "settings.manage"
	// SSH keys of people on the hosts (IM6): who may log in where. Giving access
	// is the most sensitive thing the dashboard does, so it is an admin's.
	ActionAccess Action = "access.manage"
	// Secrets (IM6): setting and deleting them. Nobody can read one back.
	ActionSecrets Action = "secrets.manage"
	// Custom playbooks (IM6): free-form Ansible, run as root on the hosts. It is
	// as powerful as "run a command", so it is an admin's, to save and to run.
	ActionPlaybooks Action = "playbooks.manage"
	// Proxmox machines (IM7): create, resize, remove containers and run Terraform
	// plan/apply. Viewing machines is ActionView; Start/Stop is ActionOperate.
	ActionManageMachines Action = "machines.manage"
)

// roleRank orders the roles: a higher role can do everything a lower one can.
var roleRank = map[string]int{
	store.RoleViewer:   1,
	store.RoleOperator: 2,
	store.RoleAdmin:    3,
}

// minRole is the lowest role that may do each action. Later milestones add
// their actions here (quick actions are operator, adding a host is admin).
var minRole = map[Action]string{
	ActionSelf:           store.RoleViewer,
	ActionView:           store.RoleViewer,
	ActionAudit:          store.RoleAdmin,
	ActionOperate:        store.RoleOperator,
	ActionManageUsers:    store.RoleAdmin,
	ActionManageHosts:    store.RoleAdmin,
	ActionRun:            store.RoleAdmin,
	ActionManageGroups:   store.RoleAdmin,
	ActionSettings:       store.RoleAdmin,
	ActionAccess:         store.RoleAdmin,
	ActionSecrets:        store.RoleAdmin,
	ActionPlaybooks:      store.RoleAdmin,
	ActionManageMachines: store.RoleAdmin,
}

// can reports whether a user may do an action. Anything not listed is refused,
// and so is a disabled user or a role nobody has heard of: a missing key in a
// Go map gives 0, which never reaches the lowest rank.
func can(u store.User, a Action) bool {
	need, ok := minRole[a]
	if !ok || u.Disabled {
		return false
	}
	have := roleRank[u.Role]
	return have > 0 && have >= roleRank[need]
}

// userScope describes whether a user's access is global or restricted to
// assigned groups via user_group_roles (Stage 13 / OD-51).
type userScope struct {
	admin         bool
	scoped        bool
	groupRoles    map[int64]string // group_id -> "viewer" | "operator"
	viewHosts     map[int64]bool
	operateHosts  map[int64]bool
	canAnyOperate bool
	rawRoles      []store.UserGroupRole
}

func (s *Server) loadUserScope(u store.User) (userScope, error) {
	if u.Disabled {
		return userScope{scoped: true}, nil
	}
	if u.Role == store.RoleAdmin {
		return userScope{admin: true, canAnyOperate: true}, nil
	}
	roles, err := store.ListUserGroupRoles(s.db, u.ID)
	if err != nil {
		return userScope{}, err
	}
	if len(roles) == 0 {
		// Backward compatibility: non-admin with zero group-role rows keeps global role behavior.
		return userScope{
			scoped:        false,
			canAnyOperate: roleRank[u.Role] >= roleRank[store.RoleOperator],
		}, nil
	}

	sc := userScope{
		scoped:       true,
		groupRoles:   make(map[int64]string, len(roles)),
		viewHosts:    make(map[int64]bool),
		operateHosts: make(map[int64]bool),
		rawRoles:     roles,
	}
	for _, r := range roles {
		sc.groupRoles[r.GroupID] = r.Role
		if r.Role == store.RoleOperator {
			sc.canAnyOperate = true
		}
	}
	groups, err := store.ListGroups(s.db)
	if err != nil {
		return userScope{}, err
	}
	for _, g := range groups {
		role, ok := sc.groupRoles[g.ID]
		if !ok {
			continue
		}
		for _, hid := range g.HostIDs {
			sc.viewHosts[hid] = true
			if role == store.RoleOperator {
				sc.operateHosts[hid] = true
			}
		}
	}
	return sc, nil
}

func (sc userScope) canAction(u store.User, a Action) bool {
	if !sc.scoped {
		return can(u, a)
	}
	if u.Disabled {
		return false
	}
	switch a {
	case ActionSelf, ActionView:
		return true
	case ActionOperate:
		return sc.canAnyOperate
	default:
		return false
	}
}

func (sc userScope) canHost(hostID int64, need Action) bool {
	if sc.admin || !sc.scoped {
		return true
	}
	switch need {
	case ActionView:
		return sc.viewHosts[hostID]
	case ActionOperate:
		return sc.operateHosts[hostID]
	default:
		return false
	}
}

func (sc userScope) canGroup(groupID int64, need Action) bool {
	if sc.admin || !sc.scoped {
		return true
	}
	role, ok := sc.groupRoles[groupID]
	if !ok {
		return false
	}
	switch need {
	case ActionView:
		return true
	case ActionOperate:
		return role == store.RoleOperator
	default:
		return false
	}
}

func (sc userScope) canMachine(m store.Machine, need Action) bool {
	if sc.admin || !sc.scoped {
		return true
	}
	if m.HostID > 0 {
		return sc.canHost(m.HostID, need)
	}
	if len(m.GroupIDs) == 0 {
		return false
	}
	for _, gid := range m.GroupIDs {
		if sc.canGroup(gid, need) {
			return true
		}
	}
	return false
}

func (s *Server) requireHostScope(w http.ResponseWriter, r *http.Request, me store.User, hostID int64, need Action) bool {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "check user scope", err)
		return false
	}
	if !sc.canHost(hostID, need) {
		s.record(r, me, string(need), fmt.Sprintf("host #%d", hostID), store.ResultRefused, "outside group scope")
		writeError(w, http.StatusForbidden, "You do not have permission for this host.")
		return false
	}
	return true
}

func (s *Server) requireGroupScope(w http.ResponseWriter, r *http.Request, me store.User, groupID int64, need Action) bool {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "check user scope", err)
		return false
	}
	if !sc.canGroup(groupID, need) {
		s.record(r, me, string(need), fmt.Sprintf("group #%d", groupID), store.ResultRefused, "outside group scope")
		writeError(w, http.StatusForbidden, "You do not have permission for this group.")
		return false
	}
	return true
}

func (s *Server) requireTargetScope(w http.ResponseWriter, r *http.Request, me store.User, groupID, hostID int64, need Action) bool {
	if hostID > 0 {
		return s.requireHostScope(w, r, me, hostID, need)
	}
	if groupID > 0 {
		return s.requireGroupScope(w, r, me, groupID, need)
	}
	return true
}
