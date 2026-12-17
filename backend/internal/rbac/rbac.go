// Package rbac is the single source of truth for who may do what.
//
// Model: Permission = "<tool>:<action>". A Role is a fixed set of
// permissions. A user has exactly one role. Routes declare the permission
// they need; the middleware (see internal/api) checks it on the server.
// Deny by default: a role that is unknown, or a permission that is not
// listed for a role, is refused.
package rbac

import "sort"

type Permission string

const (
	PhishingCheck Permission = "phishing:check" // phishing checker: analyse an email
	DeployAnalyze Permission = "deploy:analyze" // deployment checker: analyse a diff/config
	PatchGenerate Permission = "patch:generate" // auto-patcher: ask the AI for fixes (spends AI quota)
	PatchVerify   Permission = "patch:verify"   // auto-patcher: re-verify a hunk selection (no AI)
	AuditRead     Permission = "audit:read"     // read the platform audit log
	UsersManage   Permission = "users:manage"   // list users and change their roles
)

type Role string

const (
	Employee         Role = "employee"          // reports suspicious email
	Developer        Role = "developer"         // checks deployments, fixes Go code
	SecurityEngineer Role = "security_engineer" // all tools + audit visibility
	Admin            Role = "admin"             // everything, including user management
)

var rolePermissions = map[Role][]Permission{
	Employee:         {PhishingCheck},
	Developer:        {DeployAnalyze, PatchGenerate, PatchVerify},
	SecurityEngineer: {PhishingCheck, DeployAnalyze, PatchGenerate, PatchVerify, AuditRead},
	Admin:            {PhishingCheck, DeployAnalyze, PatchGenerate, PatchVerify, AuditRead, UsersManage},
}

// ValidRole reports whether r is a role the platform defines.
func ValidRole(r Role) bool { _, ok := rolePermissions[r]; return ok }

// Roles lists every defined role (stable order).
func Roles() []Role {
	out := make([]Role, 0, len(rolePermissions))
	for r := range rolePermissions {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Can reports whether the role holds the permission. Unknown role => false.
func (r Role) Can(p Permission) bool {
	for _, have := range rolePermissions[r] {
		if have == p {
			return true
		}
	}
	return false
}

// Permissions returns the role's permissions (copy, safe to modify).
func (r Role) Permissions() []Permission {
	return append([]Permission(nil), rolePermissions[r]...)
}
