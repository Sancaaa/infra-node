package web

// What differs per tool in the web files that come from otherDashboard/kit
// (OD-39). The rest of auth.go, links.go and the other kit files is the kit's.

// sessionCookie is this tool's own name, so two tools on one host never read
// each other's session.
const sessionCookie = "infra_session"

// otherDashboards are the settings keys of the dashboards this tool links to,
// in the order the sidebar shows them.
var otherDashboards = []string{"headnode_url", "orchestra_url", "factory_url"}
