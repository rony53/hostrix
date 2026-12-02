package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

type dnsCfg struct{ IP, IP6, NS1, NS2, Hostmaster string }

func (s *Server) dnsEnabled(ctx context.Context) bool {
	return s.Store.GetSetting(ctx, "dns.enabled", "0") == "1"
}

// dnsConfig reads the server-wide DNS settings, falling back to names derived from the panel hostname.
func (s *Server) dnsConfig(ctx context.Context) (dnsCfg, error) {
	c := dnsCfg{
		IP: s.Store.GetSetting(ctx, "dns.ip", ""), IP6: s.Store.GetSetting(ctx, "dns.ip6", ""),
		NS1: s.Store.GetSetting(ctx, "dns.ns1", ""), NS2: s.Store.GetSetting(ctx, "dns.ns2", ""),
		Hostmaster: s.Store.GetSetting(ctx, "dns.hostmaster", ""),
	}
	host := s.Store.GetSetting(ctx, "panel.hostname", "")
	if c.NS1 == "" && host != "" {
		c.NS1 = "ns1." + host
	}
	if c.Hostmaster == "" && host != "" {
		c.Hostmaster = "hostmaster@" + host
	}
	if c.IP == "" || c.NS1 == "" || c.Hostmaster == "" {
		return c, fmt.Errorf("DNS is not configured: an administrator must set dns.ip, dns.ns1 and dns.hostmaster in the server settings")
	}
	return c, nil
}

// renderTemplate substitutes {domain}, {ip}, {ip6}; records whose value is unavailable are skipped.
func renderTemplate(recs []store.DNSRecord, domain string, c dnsCfg) []store.DNSRecord {
	var out []store.DNSRecord
	for _, r := range recs {
		if (strings.Contains(r.Content, "{ip6}") && c.IP6 == "") || (strings.Contains(r.Content, "{ip}") && c.IP == "") {
			continue
		}
		r.Content = strings.NewReplacer("{domain}", domain, "{ip}", c.IP, "{ip6}", c.IP6).Replace(r.Content)
		out = append(out, r)
	}
	return out
}

func toProtoRecords(recs []*store.DNSRecord) []proto.DNSRecord {
	out := make([]proto.DNSRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, proto.DNSRecord{Name: r.Name, Type: r.Type, TTL: r.TTL, Content: r.Content})
	}
	return out
}

func (s *Server) zoneSpec(ctx context.Context, z *store.DNSZone, o *store.User) (*proto.DNSZoneSpec, error) {
	c, err := s.dnsConfig(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := s.Store.ListClusterNodes(ctx)
	if err != nil {
		return nil, err
	}
	ns := []string{c.NS1}
	if c.NS2 != "" {
		ns = append(ns, c.NS2)
	}
	kind := "Native"
	for _, n := range nodes {
		if n.Enabled {
			ns = append(ns, n.Hostname)
			kind = "Master"
		}
	}
	hm, err := dnsspec.Hostmaster(c.Hostmaster)
	if err != nil {
		return nil, err
	}
	recs, err := s.Store.ListRecords(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	return &proto.DNSZoneSpec{Owner: owner(o), Name: z.Name, Kind: kind, Nameservers: ns, DNSSEC: z.DNSSEC, Records: toProtoRecords(recs),
		SOA: proto.DNSSOA{Primary: c.NS1, Hostmaster: strings.TrimSuffix(hm, "."), Refresh: 10800, Retry: 3600, Expire: 604800, Minimum: 3600}}, nil
}

// syncZone publishes a zone and records the outcome (status, DNSSEC state and DS records).
func (s *Server) syncZone(ctx context.Context, p *principal, z *store.DNSZone, o *store.User) error {
	spec, err := s.zoneSpec(ctx, z, o)
	if err != nil {
		msg := err.Error()
		s.Store.SetZoneState(ctx, z.ID, "error", &msg, nil, nil)
		return err
	}
	var res proto.DNSZoneResult
	if err := s.Agent.Call(ctx, proto.ActDNSZoneApply, p.actor(), spec, &res); err != nil {
		msg := err.Error()
		s.Store.SetZoneState(ctx, z.ID, "error", &msg, nil, nil)
		return err
	}
	var ds *string
	if len(res.DS) > 0 {
		b, _ := json.Marshal(res.DS)
		v := string(b)
		ds = &v
	}
	s.Store.SetZoneState(ctx, z.ID, "active", nil, &z.DNSSEC, ds)
	return nil
}

// createZoneFor creates the zone of a primary/addon/alias domain from the default template.
func (s *Server) createZoneFor(ctx context.Context, p *principal, d *store.Domain, o *store.User) error {
	if !s.dnsEnabled(ctx) {
		return nil
	}
	c, err := s.dnsConfig(ctx)
	if err != nil {
		return err
	}
	z, err := s.Store.CreateZone(ctx, d.ID, d.Name)
	if err != nil {
		return err
	}
	_, tpl, err := s.Store.DefaultTemplate(ctx)
	if err != nil {
		return err
	}
	for _, r := range renderTemplate(tpl, d.Name, c) {
		content, err := dnsspec.Content(strings.ToUpper(r.Type), r.Content)
		if err != nil {
			continue // a template entry that does not suit this domain is skipped, never fatal
		}
		if _, err := s.Store.AddRecord(ctx, store.DNSRecord{ZoneID: z.ID, Name: r.Name, Type: strings.ToUpper(r.Type), Content: content, TTL: r.TTL, ManagedBy: "user"}); err != nil {
			return err
		}
	}
	return s.syncZone(ctx, p, z, o)
}

// parentZone finds the zone a subdomain's record belongs in.
func (s *Server) parentZone(ctx context.Context, d *store.Domain) (*store.DNSZone, error) {
	if d.ParentID == nil {
		return nil, store.ErrNotFound
	}
	return s.Store.GetZoneByDomain(ctx, *d.ParentID)
}

func (s *Server) addSubdomainRecords(ctx context.Context, p *principal, d *store.Domain, o *store.User) error {
	if !s.dnsEnabled(ctx) {
		return nil
	}
	z, err := s.parentZone(ctx, d)
	if err != nil {
		return nil // the parent has no zone here (DNS hosted elsewhere): nothing to publish
	}
	c, err := s.dnsConfig(ctx)
	if err != nil {
		return err
	}
	label := strings.TrimSuffix(d.Name, "."+z.Name)
	tag := "domain.sub:" + d.Name
	_ = s.Store.DeleteRecordsByTag(ctx, z.ID, tag)
	for _, t := range [][2]string{{"A", c.IP}, {"AAAA", c.IP6}} {
		if t[1] == "" {
			continue
		}
		v := tag
		if _, err := s.Store.AddRecord(ctx, store.DNSRecord{ZoneID: z.ID, Name: label, Type: t[0], Content: t[1], TTL: 3600, ManagedBy: "system", SystemTag: &v}); err != nil {
			return err
		}
	}
	return s.syncZone(ctx, p, z, o)
}

func (s *Server) removeSubdomainRecords(ctx context.Context, p *principal, d *store.Domain, o *store.User) {
	z, err := s.parentZone(ctx, d)
	if err != nil {
		return
	}
	_ = s.Store.DeleteRecordsByTag(ctx, z.ID, "domain.sub:"+d.Name)
	if err := s.syncZone(ctx, p, z, o); err != nil {
		s.Log.Warn("zone resync after subdomain removal failed", "zone", z.Name, "err", err)
	}
}

// zonesUnder lists the zones that disappear with d: its own, its aliases', its subdomains' aliases'.
func (s *Server) zonesUnder(ctx context.Context, d *store.Domain) []*store.DNSZone {
	var out []*store.DNSZone
	var walk func(x *store.Domain)
	walk = func(x *store.Domain) {
		if z, err := s.Store.GetZoneByDomain(ctx, x.ID); err == nil {
			out = append(out, z)
		}
		kids, _ := s.Store.ListChildren(ctx, x.ID)
		for _, k := range kids {
			walk(k)
		}
	}
	walk(d)
	return out
}

// ---- handlers ----

func (rt *router) loadZone(w http.ResponseWriter, r *http.Request, p *principal) (*store.DNSZone, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	z, err := rt.s.Store.GetZone(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), z.UserID)
	if err != nil || !rt.can(w, r, p, auth.AccountView, o) {
		if err != nil {
			rt.s.fail(w, r, err, false)
		}
		return nil, nil
	}
	return z, o
}

func (rt *router) zoneList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	zs, err := rt.s.Store.ListZones(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if zs == nil {
		zs = []*store.DNSZone{}
	}
	c, _ := rt.s.dnsConfig(r.Context())
	writeJSON(w, 200, map[string]any{"zones": zs, "enabled": rt.s.dnsEnabled(r.Context()), "nameservers": []string{c.NS1, c.NS2}, "types": dnsspec.Types})
}

func (rt *router) recordList(w http.ResponseWriter, r *http.Request, p *principal) {
	z, _ := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	recs, err := rt.s.Store.ListRecords(r.Context(), z.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if recs == nil {
		recs = []*store.DNSRecord{}
	}
	writeJSON(w, 200, map[string]any{"zone": z, "records": recs})
}

type recordReq struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// normalise validates a single record and returns it in stored (canonical) form.
func normalise(rq recordReq) (store.DNSRecord, error) {
	if rq.TTL == 0 {
		rq.TTL = 3600
	}
	typ := strings.ToUpper(strings.TrimSpace(rq.Type))
	name := strings.ToLower(strings.TrimSpace(rq.Name))
	if name == "" {
		name = "@"
	}
	content, err := dnsspec.Content(typ, rq.Content)
	if err != nil {
		return store.DNSRecord{}, err
	}
	return store.DNSRecord{Name: name, Type: typ, Content: content, TTL: rq.TTL, ManagedBy: "user"}, nil
}

// checkZone validates a prospective record set as a whole (CNAME exclusivity, TTL consistency, limits).
func checkZone(zone string, recs []*store.DNSRecord) error {
	_, err := dnsspec.BuildRRSets(zone, toProtoRecords(recs))
	return err
}

func (rt *router) recordAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	z, o := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	var rq recordReq
	if err := readJSON(r, &rq); err != nil {
		s.fail(w, r, err, false)
		return
	}
	nr, err := normalise(rq)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	cur, _ := s.Store.ListRecords(ctx, z.ID)
	nr.ZoneID = z.ID
	if err := checkZone(z.Name, append(cur, &nr)); err != nil {
		s.fail(w, r, err, false)
		return
	}
	id, err := s.Store.AddRecord(ctx, nr)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncZone(ctx, p, z, o); err != nil {
		_ = s.Store.DeleteRecord(ctx, z.ID, id)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dns.record.add", "zone", z.Name, "success", map[string]any{"type": nr.Type, "name": nr.Name})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (rt *router) recordUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	z, o := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil {
		s.fail(w, r, store.ErrNotFound, false)
		return
	}
	old, err := s.Store.GetRecord(ctx, z.ID, rid)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if old.ManagedBy != "user" {
		writeProblem(w, 403, "system_record", "Forbidden", "this record is managed by the panel", nil)
		return
	}
	var rq recordReq
	if err := readJSON(r, &rq); err != nil {
		s.fail(w, r, err, false)
		return
	}
	nr, err := normalise(rq)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	nr.ID, nr.ZoneID = rid, z.ID
	cur, _ := s.Store.ListRecords(ctx, z.ID)
	cand := make([]*store.DNSRecord, 0, len(cur))
	for _, c := range cur {
		if c.ID == rid {
			cand = append(cand, &nr)
		} else {
			cand = append(cand, c)
		}
	}
	if err := checkZone(z.Name, cand); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.UpdateRecord(ctx, nr); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncZone(ctx, p, z, o); err != nil {
		_ = s.Store.UpdateRecord(ctx, *old)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dns.record.update", "zone", z.Name, "success", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (rt *router) recordDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	z, o := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil {
		s.fail(w, r, store.ErrNotFound, false)
		return
	}
	old, err := s.Store.GetRecord(ctx, z.ID, rid)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if old.ManagedBy != "user" {
		writeProblem(w, 403, "system_record", "Forbidden", "this record is managed by the panel", nil)
		return
	}
	if err := s.Store.DeleteRecord(ctx, z.ID, rid); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncZone(ctx, p, z, o); err != nil {
		_, _ = s.Store.AddRecord(ctx, *old)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dns.record.delete", "zone", z.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) zoneDNSSEC(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	z, o := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	prev := z.DNSSEC
	if err := s.Store.SetZoneDNSSEC(ctx, z.ID, req.Enabled); err != nil {
		s.fail(w, r, err, false)
		return
	}
	z.DNSSEC = req.Enabled
	if err := s.syncZone(ctx, p, z, o); err != nil {
		_ = s.Store.SetZoneDNSSEC(ctx, z.ID, prev)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dns.dnssec", "zone", z.Name, "success", map[string]any{"enabled": req.Enabled})
	nz, _ := s.Store.GetZone(ctx, z.ID)
	var ds []string
	if nz.DS != nil {
		_ = json.Unmarshal([]byte(*nz.DS), &ds)
	}
	writeJSON(w, 200, map[string]any{"zone": nz, "ds": ds})
}

func (rt *router) zoneSync(w http.ResponseWriter, r *http.Request, p *principal) {
	z, o := rt.loadZone(w, r, p)
	if z == nil {
		return
	}
	if err := rt.s.syncZone(r.Context(), p, z, o); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "active"})
}

// ---- admin: template and cluster ----

func (rt *router) templateGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerView, nil) {
		return
	}
	_, recs, err := rt.s.Store.DefaultTemplate(r.Context())
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, map[string]any{"records": recs, "placeholders": []string{"{domain}", "{ip}", "{ip6}"}})
}

func (rt *router) templatePut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Records []recordReq `json:"records"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if len(req.Records) > 50 {
		rt.s.fail(w, r, fmt.Errorf("%w: at most 50 template records", validate.ErrInvalid), true)
		return
	}
	// validate with representative values so every placeholder is exercised
	var recs []store.DNSRecord
	var probe []proto.DNSRecord
	for _, q := range req.Records {
		if q.TTL == 0 {
			q.TTL = 3600
		}
		typ := strings.ToUpper(q.Type)
		sample := strings.NewReplacer("{domain}", "example.com", "{ip}", "192.0.2.1", "{ip6}", "2001:db8::1").Replace(q.Content)
		if _, err := dnsspec.Content(typ, sample); err != nil {
			rt.s.fail(w, r, err, true)
			return
		}
		probe = append(probe, proto.DNSRecord{Name: strings.ToLower(q.Name), Type: typ, TTL: q.TTL, Content: sample})
		recs = append(recs, store.DNSRecord{Name: strings.ToLower(q.Name), Type: typ, Content: q.Content, TTL: q.TTL})
	}
	if _, err := dnsspec.BuildRRSets("example.com", probe); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	id, _, err := rt.s.Store.DefaultTemplate(r.Context())
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if err := rt.s.Store.SetTemplateRecords(r.Context(), id, recs); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "dns.template", "template", "default", "success", nil)
	rt.templateGet(w, r, p)
}

func (rt *router) clusterList(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerView, nil) {
		return
	}
	nodes, err := rt.s.Store.ListClusterNodes(r.Context())
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes})
}

// applyCluster pushes the secondary list to PowerDNS and re-applies every zone (kind and NS set change).
func (s *Server) applyCluster(ctx context.Context, p *principal) []string {
	nodes, _ := s.Store.ListClusterNodes(ctx)
	var ips []string
	for _, n := range nodes {
		if n.Enabled {
			ips = append(ips, n.Address)
		}
	}
	if err := s.Agent.Call(ctx, proto.ActDNSCluster, p.actor(), proto.DNSClusterArgs{Secondaries: ips}, nil); err != nil {
		return []string{"cluster configuration failed: " + err.Error()}
	}
	var warnings []string
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT z.id FROM dns_zones z`)
	if err != nil {
		return []string{err.Error()}
	}
	var ids []int64
	for rows.Next() {
		var id int64
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		z, err := s.Store.GetZone(ctx, id)
		if err != nil {
			continue
		}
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

func (rt *router) clusterAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
		Address  string `json:"address"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	host, err := dnsspec.Host(req.Hostname)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.Address))
	if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
		rt.s.fail(w, r, fmt.Errorf("%w: address must be the secondary's public IP", validate.ErrInvalid), true)
		return
	}
	id, err := rt.s.Store.AddClusterNode(r.Context(), strings.TrimSuffix(host, "."), ip.String())
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	warnings := rt.s.applyCluster(r.Context(), p)
	rt.s.auditLog(r, p, "dns.cluster.add", "server", host, "success", nil)
	writeJSON(w, 201, map[string]any{"id": id, "warnings": warnings})
}

func (rt *router) clusterDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	id, err := pathID(r, "id")
	if err == nil {
		err = rt.s.Store.DeleteClusterNode(r.Context(), id)
	}
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	warnings := rt.s.applyCluster(r.Context(), p)
	writeJSON(w, 200, map[string]any{"warnings": warnings})
}
