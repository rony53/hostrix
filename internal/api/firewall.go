package api

import (
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/proto"
)

// The server's protections are for administrators in the browser: reading them shows where the
// server is open, and changing them can cut everybody off.

// firewallCall runs one firewall action and answers with the resulting state.
func (rt *router) firewallCall(w http.ResponseWriter, r *http.Request, p *principal, action, audit, target string, args any) {
	var st proto.FirewallStatus
	if err := rt.s.Agent.Call(r.Context(), action, p.actor(), args, &st); err != nil {
		if audit != "" {
			rt.s.auditLog(r, p, audit, "server", target, "error", map[string]any{"error": err.Error()})
		}
		rt.s.fail(w, r, err, true)
		return
	}
	if audit != "" {
		rt.s.auditLog(r, p, audit, "server", target, "success", nil)
	}
	writeJSON(w, 200, st)
}

func (rt *router) firewallGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if rt.can(w, r, p, auth.ServerManage, nil) {
		rt.firewallCall(w, r, p, proto.ActFirewallStatus, "", "", struct{}{})
	}
}

func (rt *router) firewallPut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var c proto.FirewallConfig
	err := readJSON(r, &c)
	if err == nil {
		err = fwspec.Validate(c)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	state := "off"
	if c.Enabled {
		state = "on"
	}
	rt.firewallCall(w, r, p, proto.ActFirewallSet, "firewall.set", state, proto.FirewallSetArgs{Config: c})
}

func (rt *router) firewallConfirm(w http.ResponseWriter, r *http.Request, p *principal) {
	if rt.can(w, r, p, auth.ServerManage, nil) {
		rt.firewallCall(w, r, p, proto.ActFirewallConfirm, "firewall.confirm", "", struct{}{})
	}
}

func (rt *router) firewallRevert(w http.ResponseWriter, r *http.Request, p *principal) {
	if rt.can(w, r, p, auth.ServerManage, nil) {
		rt.firewallCall(w, r, p, proto.ActFirewallRevert, "firewall.revert", "", struct{}{})
	}
}

func (rt *router) ipBlock(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		CIDR    string `json:"cidr"`
		Reason  string `json:"reason"`
		Minutes int    `json:"minutes"`
	}
	err := readJSON(r, &req)
	var cidr string
	if err == nil {
		cidr, err = fwspec.BlockCIDR(req.CIDR, clientIP(r))
	}
	if err == nil {
		err = fwspec.Text(req.Reason)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.firewallCall(w, r, p, proto.ActFirewallBlock, "firewall.block", cidr,
		proto.FirewallBlockArgs{CIDR: cidr, Reason: req.Reason, Minutes: req.Minutes, Protect: clientIP(r)})
}

func (rt *router) ipUnblock(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		CIDR string `json:"cidr"`
	}
	err := readJSON(r, &req)
	var cidr string
	if err == nil {
		cidr, err = fwspec.BlockCIDR(req.CIDR, "")
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.firewallCall(w, r, p, proto.ActFirewallUnblock, "firewall.unblock", cidr, proto.FirewallUnblockArgs{CIDR: cidr})
}
