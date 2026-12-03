package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// nameRecordTag marks the address records the panel keeps for the server's own names.
const nameRecordTag = "server.name"

// maxHostname is the longest host name the Linux kernel stores.
const maxHostname = 64

type serverNamesBody struct {
	Hostname string `json:"hostname"`
	NS1      string `json:"ns1"`
	NS2      string `json:"ns2"`
}

// serverNamesAllowed admits an administrator who is signed in as themselves.
func (rt *router) serverNamesAllowed(w http.ResponseWriter, r *http.Request, p *principal) bool {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return false
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return false
	}
	return true
}

func (rt *router) systemHostname(ctx context.Context, p *principal) (string, error) {
	var res proto.Hostname
	err := rt.s.Agent.Call(ctx, proto.ActHostnameGet, p.actor(), struct{}{}, &res)
	return res.Name, err
}

func (rt *router) writeServerNames(w http.ResponseWriter, r *http.Request, host string, warnings []string) {
	ctx, st := r.Context(), rt.s.Store
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, 200, map[string]any{"hostname": host,
		"ns1": st.GetSetting(ctx, "dns.ns1", ""), "ns2": st.GetSetting(ctx, "dns.ns2", ""),
		"ip": st.GetSetting(ctx, "dns.ip", ""), "ip6": st.GetSetting(ctx, "dns.ip6", ""),
		"dns_enabled": rt.s.dnsEnabled(ctx), "warnings": warnings})
}

func (rt *router) serverNamesGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.serverNamesAllowed(w, r, p) {
		return
	}
	host, err := rt.systemHostname(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	rt.writeServerNames(w, r, host, nil)
}

// nameserver normalises an optional nameserver name.
func nameserver(v string) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", nil
	}
	return dnsspec.ServerName(v)
}

func (rt *router) serverNamesPut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.serverNamesAllowed(w, r, p) {
		return
	}
	s, ctx := rt.s, r.Context()
	var req serverNamesBody
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	ns1, err := nameserver(req.NS1)
	if err == nil && ns1 == "" {
		err = fmt.Errorf("%w: the first nameserver is required", validate.ErrInvalid)
	}
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	ns2, err := nameserver(req.NS2)
	if err == nil && ns2 == ns1 {
		err = fmt.Errorf("%w: the two nameservers must have different names", validate.ErrInvalid)
	}
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	current, err := rt.systemHostname(ctx, p)
	if err != nil {
		s.fail(w, r, err, true)
		return
	}
	// an unchanged name is accepted as it is, even a short one such as "ubuntu"
	host := strings.TrimSpace(req.Hostname)
	changed := host == "" || !strings.EqualFold(host, current)
	full, err := dnsspec.ServerName(host)
	if err == nil && len(full) > maxHostname {
		err = fmt.Errorf("%w: the host name may have at most %d characters", validate.ErrInvalid, maxHostname)
	}
	if changed && err != nil {
		s.fail(w, r, err, false)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(150 * time.Second))
	if changed && full != current {
		// first the system: when it refuses, nothing is saved
		if err := s.Agent.Call(ctx, proto.ActHostnameSet, p.actor(), proto.Hostname{Name: full}, nil); err != nil {
			s.auditLog(r, p, "server.names", "server", full, "error", map[string]any{"error": err.Error()})
			s.fail(w, r, err, true)
			return
		}
		current = full
	}
	save := [][2]string{{"dns.ns1", ns1}, {"dns.ns2", ns2}}
	if err == nil && len(full) <= maxHostname {
		save = append(save, [2]string{"panel.hostname", full})
	}
	for _, kv := range save {
		if err := s.Store.SetSetting(ctx, kv[0], kv[1]); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	warnings := s.publishServerNames(ctx, p)
	s.auditLog(r, p, "server.names", "server", current, "success", map[string]any{"ns1": ns1, "ns2": ns2, "warnings": len(warnings)})
	rt.writeServerNames(w, r, current, warnings)
}

// serverNameList is the host name and nameservers that should resolve to this server.
func (s *Server) serverNameList(ctx context.Context, c dnsCfg) []string {
	var out []string
	for _, v := range []string{s.Store.GetSetting(ctx, "panel.hostname", ""), c.NS1, c.NS2} {
		n, err := dnsspec.Host(v)
		if n = strings.TrimSuffix(n, "."); err == nil && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// closestZone is the hosted zone that answers for name, or nil.
func closestZone(zones []*store.DNSZone, name string) *store.DNSZone {
	var best *store.DNSZone
	for _, z := range zones {
		if (name == z.Name || strings.HasSuffix(name, "."+z.Name)) && (best == nil || len(z.Name) > len(best.Name)) {
			best = z
		}
	}
	return best
}

// addNameRecords points name at this server in zone z. Records somebody else made on that name are
// left alone and reported.
func (s *Server) addNameRecords(ctx context.Context, z *store.DNSZone, name string, c dnsCfg) []string {
	label := "@"
	if name != z.Name {
		label = strings.TrimSuffix(name, "."+z.Name)
	}
	recs, err := s.Store.ListRecords(ctx, z.ID)
	if err != nil {
		return []string{name + ": " + err.Error()}
	}
	existing := map[string][]string{}
	for _, r := range recs {
		if fq, err := dnsspec.FQDN(z.Name, r.Name); err == nil && fq == name+"." {
			existing[r.Type] = append(existing[r.Type], r.Content)
		}
	}
	if cn := existing["CNAME"]; len(cn) > 0 {
		return []string{fmt.Sprintf("%s: left alone, because it is a CNAME record pointing to %s", name, cn[0])}
	}
	var warnings []string
	for _, a := range [][2]string{{"A", c.IP}, {"AAAA", c.IP6}} {
		typ, ip := a[0], a[1]
		if ip == "" {
			continue
		}
		if have := existing[typ]; len(have) > 0 {
			if !slices.Contains(have, ip) {
				warnings = append(warnings, fmt.Sprintf("%s: the existing %s record (%s) is left alone; it does not point to this server (%s)", name, typ, strings.Join(have, ", "), ip))
			}
			continue
		}
		tag := nameRecordTag
		if _, err := s.Store.AddRecord(ctx, store.DNSRecord{ZoneID: z.ID, Name: label, Type: typ, Content: ip, TTL: 3600, ManagedBy: "system", SystemTag: &tag}); err != nil {
			warnings = append(warnings, name+": "+err.Error())
		}
	}
	return warnings
}

// publishServerNames rewrites the address records of the server's names and publishes every zone,
// so that new nameservers take effect at once. Problems are returned, not fatal.
func (s *Server) publishServerNames(ctx context.Context, p *principal) []string {
	if !s.dnsEnabled(ctx) {
		return []string{"DNS hosting is off, so no zones were changed. Turn it on from the DNS page."}
	}
	c, err := s.dnsConfig(ctx)
	if err != nil {
		return []string{"No zones were changed: " + err.Error()}
	}
	zones, err := s.Store.ListAllZones(ctx)
	if err != nil {
		return []string{"No zones were changed: " + err.Error()}
	}
	for _, z := range zones {
		if err := s.Store.DeleteRecordsByTag(ctx, z.ID, nameRecordTag); err != nil {
			return []string{"No zones were published: " + err.Error()}
		}
	}
	var warnings []string
	for _, n := range s.serverNameList(ctx, c) {
		if z := closestZone(zones, n); z != nil {
			warnings = append(warnings, s.addNameRecords(ctx, z, n, c)...)
		} else {
			warnings = append(warnings, fmt.Sprintf("%s: its domain is not hosted here; point it to %s where that domain's DNS is managed", n, c.IP))
		}
	}
	return append(warnings, s.resyncZones(ctx, p)...)
}

// addNewZoneNames gives a zone that is being created the records for server names that belong in it.
func (s *Server) addNewZoneNames(ctx context.Context, z *store.DNSZone, c dnsCfg) {
	zones, err := s.Store.ListAllZones(ctx)
	if err != nil {
		s.Log.Warn("server name records not added", "zone", z.Name, "err", err)
		return
	}
	for _, n := range s.serverNameList(ctx, c) {
		if best := closestZone(zones, n); best != nil && best.ID == z.ID {
			for _, warning := range s.addNameRecords(ctx, z, n, c) {
				s.Log.Warn("server name record", "zone", z.Name, "detail", warning)
			}
		}
	}
}

// resyncZones publishes every zone again and reports the ones that failed.
func (s *Server) resyncZones(ctx context.Context, p *principal) []string {
	zones, err := s.Store.ListAllZones(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	var warnings []string
	for _, z := range zones {
		o, err := s.Store.GetUser(ctx, z.UserID)
		if err != nil || o.UID == nil {
			continue
		}
		if err := s.syncZone(ctx, p, z, o); err != nil {
			warnings = append(warnings, z.Name+": "+err.Error())
		}
	}
	return warnings
}
