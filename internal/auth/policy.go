package auth

import "github.com/hostrix/hostrix/internal/store"

// Permissions checked by handlers. Every handler authorises through Can; no ad-hoc role checks.
type Action string

const (
	AccountList     Action = "account.list"
	AccountCreate   Action = "account.create"
	AccountView     Action = "account.view"
	AccountManage   Action = "account.manage" // suspend, unsuspend, delete, change package
	PackageManage   Action = "package.manage"
	ServerView      Action = "server.view"
	ServerManage    Action = "server.manage"
	TokenManageSelf Action = "token.manage"
)

// Can reports whether actor may perform act. target is the affected user (nil if not applicable).
// Rules: admin everything; reseller only its own customers (parent_id == reseller) within its role;
// user only itself (view) and nothing administrative.
func Can(actor *store.User, act Action, target *store.User) bool {
	if actor == nil || actor.Status != "active" {
		return false
	}
	switch act {
	case TokenManageSelf:
		return true
	case ServerView, ServerManage:
		return actor.Role == "admin"
	case PackageManage, AccountList, AccountCreate:
		return actor.Role == "admin" || actor.Role == "reseller"
	case AccountView:
		if target == nil {
			return false
		}
		return actor.Role == "admin" || actor.ID == target.ID ||
			(actor.Role == "reseller" && target.ParentID != nil && *target.ParentID == actor.ID)
	case AccountManage:
		if target == nil || actor.ID == target.ID { // nobody suspends/deletes themselves
			return false
		}
		if actor.Role == "admin" {
			return true
		}
		return actor.Role == "reseller" && target.Role == "user" && target.ParentID != nil && *target.ParentID == actor.ID
	}
	return false
}

// CanCreateRole reports whether actor may create an account with role r.
func CanCreateRole(actor *store.User, r string) bool {
	switch actor.Role {
	case "admin":
		return true // admins can create admin, reseller and user
	case "reseller":
		return r == "user"
	}
	return false
}
