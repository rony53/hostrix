package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// HTTPDoer is the PowerDNS API transport (a fake server in tests).
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type pdnsRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type pdnsRRSet struct {
	Name       string       `json:"name"`
	Type       string       `json:"type"`
	TTL        int          `json:"ttl,omitempty"`
	ChangeType string       `json:"changetype,omitempty"`
	Records    []pdnsRecord `json:"records,omitempty"`
}

type pdnsZone struct {
	Name    string      `json:"name,omitempty"`
	Kind    string      `json:"kind,omitempty"`
	Account string      `json:"account,omitempty"`
	DNSSEC  bool        `json:"dnssec"`
	RRSets  []pdnsRRSet `json:"rrsets,omitempty"`
	SOAEdit string      `json:"soa_edit_api,omitempty"`
	APIRect *bool       `json:"api_rectify,omitempty"`
	NameSrv []string    `json:"nameservers"`
}

type pdnsKey struct {
	KeyType string   `json:"keytype"`
	Active  bool     `json:"active"`
	DS      []string `json:"ds"`
}

func (e *Env) pdns(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	key, err := os.ReadFile(e.Paths.PDNSKeyFile)
	if err != nil {
		return nil, 0, fmt.Errorf("PowerDNS API key unavailable: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.Paths.PDNSAPI+"/api/v1/servers/localhost"+path, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-API-Key", strings.TrimSpace(string(key)))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("PowerDNS is not reachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return out, resp.StatusCode, nil
}

func zoneID(name string) string { return url.PathEscape(name + ".") }

func pdnsErr(what string, body []byte, status int) error {
	var m struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &m)
	if m.Error == "" {
		m.Error = strings.TrimSpace(string(body))
	}
	return fmt.Errorf("PowerDNS %s failed (HTTP %d): %s", what, status, m.Error)
}

// getZone returns nil if the zone does not exist.
func (e *Env) getZone(ctx context.Context, name string) (*pdnsZone, error) {
	b, st, err := e.pdns(ctx, "GET", "/zones/"+zoneID(name), nil)
	if err != nil {
		return nil, err
	}
	if st == http.StatusNotFound {
		return nil, nil
	}
	if st != http.StatusOK {
		return nil, pdnsErr("zone lookup", b, st)
	}
	var z pdnsZone
	if err := json.Unmarshal(b, &z); err != nil {
		return nil, err
	}
	return &z, nil
}

func (e *Env) zoneDS(ctx context.Context, name string) []string {
	b, st, err := e.pdns(ctx, "GET", "/zones/"+zoneID(name)+"/cryptokeys", nil)
	if err != nil || st != http.StatusOK {
		return nil
	}
	var keys []pdnsKey
	if json.Unmarshal(b, &keys) != nil {
		return nil
	}
	var ds []string
	for _, k := range keys {
		if !k.Active || k.KeyType == "zsk" {
			continue
		}
		for _, d := range k.DS {
			if strings.Contains(d, " 2 ") { // SHA-256 digest
				ds = append(ds, d)
			}
		}
	}
	return ds
}

func soaContent(s proto.DNSSOA, serial int) string {
	return fmt.Sprintf("%s %s %d %d %d %d %d", mustHost(s.Primary), mustHost(s.Hostmaster), serial, s.Refresh, s.Retry, s.Expire, s.Minimum)
}

func mustHost(h string) string { v, _ := dnsspec.Host(h); return v }

func soaMatches(existing string, want proto.DNSSOA) bool {
	f := strings.Fields(existing)
	if len(f) != 7 {
		return false
	}
	w := strings.Fields(soaContent(want, 0))
	return f[0] == w[0] && f[1] == w[1] && f[3] == w[3] && f[4] == w[4] && f[5] == w[5] && f[6] == w[6]
}

var reACMEHost = regexp.MustCompile(`^_acme-challenge(\.[a-z0-9_*-]+)*$`)

func isACMERRSet(zone string, s pdnsRRSet) bool {
	return s.Type == "TXT" && strings.HasPrefix(s.Name, "_acme-challenge.")
}

func dnsZoneApply(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DNSZoneSpec
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	zone, err := validate.Domain(a.Name)
	if err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if a.Kind != "Native" && a.Kind != "Master" {
		return nil, fmt.Errorf("%w: kind must be Native or Master", validate.ErrInvalid)
	}
	if len(a.Nameservers) == 0 || len(a.Nameservers) > 8 {
		return nil, fmt.Errorf("%w: 1-8 nameservers required", validate.ErrInvalid)
	}
	var ns []string
	for _, n := range a.Nameservers {
		h, err := dnsspec.Host(n)
		if err != nil {
			return nil, err
		}
		ns = append(ns, h)
	}
	sort.Strings(ns)
	if err := dnsspec.ValidateSOA(a.SOA); err != nil {
		return nil, err
	}
	rrsets, err := dnsspec.BuildRRSets(zone, a.Records)
	if err != nil {
		return nil, err
	}

	defer e.Locks.Lock("dns")()
	existing, err := e.getZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	apex := zone + "."
	want := map[string]pdnsRRSet{}
	key := func(n, t string) string { return n + "|" + t }
	for _, s := range rrsets {
		set := pdnsRRSet{Name: s.Name, Type: s.Type, TTL: s.TTL, ChangeType: "REPLACE"}
		for _, c := range s.Contents {
			set.Records = append(set.Records, pdnsRecord{Content: c})
		}
		want[key(s.Name, s.Type)] = set
	}
	nsSet := pdnsRRSet{Name: apex, Type: "NS", TTL: 3600, ChangeType: "REPLACE"}
	for _, n := range ns {
		nsSet.Records = append(nsSet.Records, pdnsRecord{Content: n})
	}
	want[key(apex, "NS")] = nsSet

	if existing == nil {
		create := pdnsZone{Name: apex, Kind: a.Kind, Account: a.Owner.Username, SOAEdit: "INCEPTION-INCREMENT", NameSrv: []string{}}
		soa := pdnsRRSet{Name: apex, Type: "SOA", TTL: 3600, Records: []pdnsRecord{{Content: soaContent(a.SOA, 1)}}}
		create.RRSets = append(create.RRSets, soa)
		keys := make([]string, 0, len(want))
		for k := range want {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := want[k]
			s.ChangeType = ""
			create.RRSets = append(create.RRSets, s)
		}
		b, st, err := e.pdns(ctx, "POST", "/zones", create)
		if err != nil {
			return nil, err
		}
		if st != http.StatusCreated {
			return nil, pdnsErr("zone creation", b, st)
		}
	} else {
		if existing.Account != a.Owner.Username {
			return nil, perr(proto.CodeConflict, "zone %s belongs to another account", zone)
		}
		if existing.Kind != a.Kind {
			b, st, err := e.pdns(ctx, "PUT", "/zones/"+zoneID(zone), map[string]string{"kind": a.Kind})
			if err != nil {
				return nil, err
			}
			if st != http.StatusNoContent {
				return nil, pdnsErr("zone kind update", b, st)
			}
		}
		var changes []pdnsRRSet
		soaChanged := false
		for _, s := range existing.RRSets {
			k := key(s.Name, s.Type)
			if s.Type == "SOA" {
				if len(s.Records) == 1 && !soaMatches(s.Records[0].Content, a.SOA) {
					soaChanged = true
					changes = append(changes, pdnsRRSet{Name: apex, Type: "SOA", TTL: 3600, ChangeType: "REPLACE",
						Records: []pdnsRecord{{Content: soaContent(a.SOA, 1)}}})
				}
				continue
			}
			if isACMERRSet(zone, s) {
				continue // challenges are owned by dns.acme
			}
			if _, keep := want[k]; !keep {
				changes = append(changes, pdnsRRSet{Name: s.Name, Type: s.Type, ChangeType: "DELETE"})
			}
		}
		keys := make([]string, 0, len(want))
		for k := range want {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			changes = append(changes, want[k]) // REPLACE is idempotent: PowerDNS skips no-op serial bumps only per change set
		}
		if soaChanged || !sameRRSets(existing.RRSets, want) {
			b, st, err := e.pdns(ctx, "PATCH", "/zones/"+zoneID(zone), map[string]any{"rrsets": changes})
			if err != nil {
				return nil, err
			}
			if st != http.StatusNoContent {
				return nil, pdnsErr("record update", b, st)
			}
		}
	}

	// DNSSEC on/off
	cur, err := e.getZone(ctx, zone)
	if err != nil || cur == nil {
		return nil, fmt.Errorf("zone %s vanished after update", zone)
	}
	if a.DNSSEC && !cur.DNSSEC {
		if err := e.pdnsutil(ctx, "secure-zone", zone); err != nil {
			return nil, err
		}
	} else if !a.DNSSEC && cur.DNSSEC {
		if err := e.pdnsutil(ctx, "disable-dnssec", zone); err != nil {
			return nil, err
		}
	}
	if a.DNSSEC != cur.DNSSEC {
		// PowerDNS caches answers (DNSKEY/RRSIG included) for up to cache-ttl; flush so the change is visible at once.
		_, _, _ = e.pdns(ctx, "PUT", "/cache/flush?domain="+url.QueryEscape(strings.TrimSuffix(zone, ".")+"."), nil)
	}
	res := proto.DNSZoneResult{}
	if a.DNSSEC {
		res.DS = e.zoneDS(ctx, zone)
	}
	return res, nil
}

// sameRRSets reports whether every wanted rrset already exists unchanged and nothing else (besides
// SOA and ACME challenges) exists, so a no-op apply does not bump the serial.
func sameRRSets(existing []pdnsRRSet, want map[string]pdnsRRSet) bool {
	seen := 0
	for _, s := range existing {
		if s.Type == "SOA" || isACMERRSet("", s) {
			continue
		}
		w, ok := want[s.Name+"|"+s.Type]
		if !ok || w.TTL != s.TTL || len(w.Records) != len(s.Records) {
			return false
		}
		have := map[string]bool{}
		for _, r := range s.Records {
			have[r.Content] = true
		}
		for _, r := range w.Records {
			if !have[r.Content] {
				return false
			}
		}
		seen++
	}
	return seen == len(want)
}

func (e *Env) pdnsutil(ctx context.Context, args ...string) error {
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "pdnsutil", Args: args, Timeout: 60e9})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("pdnsutil %s failed: %s", args[0], strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

func dnsZoneRemove(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DNSZoneRemoveArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	zone, err := validate.Domain(a.Name)
	if err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("dns")()
	z, err := e.getZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	if z == nil {
		return proto.ActionResult{}, nil // already gone
	}
	if z.Account != a.Owner.Username {
		return nil, perr(proto.CodeForbidden, "zone %s belongs to another account", zone)
	}
	b, st, err := e.pdns(ctx, "DELETE", "/zones/"+zoneID(zone), nil)
	if err != nil {
		return nil, err
	}
	if st != http.StatusNoContent && st != http.StatusNotFound {
		return nil, pdnsErr("zone removal", b, st)
	}
	return proto.ActionResult{}, nil
}

var reACMEValue = regexp.MustCompile(`^[A-Za-z0-9_-]{20,100}$`)

// dnsACME adds or removes one DNS-01 challenge value; two values may coexist (apex + wildcard).
func dnsACME(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DNSACMEArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	zone, err := validate.Domain(a.Zone)
	if err != nil {
		return nil, err
	}
	if !reACMEHost.MatchString(a.Host) || !reACMEValue.MatchString(a.Value) || (a.Op != "present" && a.Op != "cleanup") {
		return nil, fmt.Errorf("%w: invalid challenge", validate.ErrInvalid)
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("dns")()
	z, err := e.getZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	if z == nil {
		return nil, perr(proto.CodeNotFound, "zone %s is not hosted on this server", zone)
	}
	if z.Account != a.Owner.Username {
		return nil, perr(proto.CodeForbidden, "zone %s belongs to another account", zone)
	}
	fq := a.Host + "." + zone + "."
	content := `"` + a.Value + `"`
	vals := map[string]bool{}
	for _, s := range z.RRSets {
		if s.Name == fq && s.Type == "TXT" {
			for _, r := range s.Records {
				vals[r.Content] = true
			}
		}
	}
	if a.Op == "present" {
		vals[content] = true
	} else {
		delete(vals, content)
	}
	set := pdnsRRSet{Name: fq, Type: "TXT", TTL: 60}
	if len(vals) == 0 {
		set.ChangeType = "DELETE"
	} else {
		set.ChangeType = "REPLACE"
		var cs []string
		for c := range vals {
			cs = append(cs, c)
		}
		sort.Strings(cs)
		for _, c := range cs {
			set.Records = append(set.Records, pdnsRecord{Content: c})
		}
	}
	b, st, err := e.pdns(ctx, "PATCH", "/zones/"+zoneID(zone), map[string]any{"rrsets": []pdnsRRSet{set}})
	if err != nil {
		return nil, err
	}
	if st != http.StatusNoContent {
		return nil, pdnsErr("challenge update", b, st)
	}
	return proto.ActionResult{}, nil
}

// dnsCluster configures AXFR/NOTIFY towards secondary name servers.
func dnsCluster(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DNSClusterArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Secondaries) > 20 {
		return nil, fmt.Errorf("%w: too many secondaries", validate.ErrInvalid)
	}
	var ips []string
	for _, s := range a.Secondaries {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
			return nil, fmt.Errorf("%w: %q is not a usable secondary address", validate.ErrInvalid, s)
		}
		ips = append(ips, ip.String())
	}
	sort.Strings(ips)
	path := e.Paths.PDNSConfDir + "/hostrix-cluster.conf"
	defer e.Locks.Lock("dns")()
	tx := &txn.Tx{}
	if len(ips) == 0 {
		if err := txn.RemoveFileTx(tx, path); err != nil {
			return nil, err
		}
	} else {
		body := "# Managed by Hostrix\nprimary=yes\nallow-axfr-ips=127.0.0.1," + strings.Join(ips, ",") + "\nalso-notify=" + strings.Join(ips, ",") + "\n"
		if err := os.MkdirAll(e.Paths.PDNSConfDir, 0o755); err != nil {
			return nil, err
		}
		if err := txn.WriteFileTx(tx, path, []byte(body), 0o644); err != nil {
			return nil, err
		}
	}
	unit, _ := e.Plat.Unit("pdns")
	if _, err := e.run(ctx, "systemctl", "restart", unit); err != nil {
		_ = tx.Rollback()
		_, _ = e.run(ctx, "systemctl", "restart", unit)
		return nil, err
	}
	return proto.ActionResult{}, nil
}
