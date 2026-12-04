package store

// What differs per tool in the store files that come from otherDashboard/kit
// (OD-39). The rest of users.go, sessions.go, totp.go and history.go is the kit's.

// TOTPIssuer labels this tool's accounts inside authenticator apps.
const TOTPIssuer = "infra-node"
