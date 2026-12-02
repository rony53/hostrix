package api

// Server-wide PHP ini policy: defaults every PHP site starts with, and upper limits no site may
// exceed. Per-domain settings are layered on top of the defaults when the vhost is rendered.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

const (
	phpDefaultsKey = "php.defaults"
	phpLimitsKey   = "php.limits"
)

// builtinPHPLimits apply until an administrator saves other ones.
var builtinPHPLimits = map[string]string{
	"memory_limit": "512M", "upload_max_filesize": "256M", "post_max_size": "256M",
	"max_execution_time": "120", "max_input_time": "120",
}

// phpCaps are what the server itself can honour: nginx accepts request bodies up to 256 MB and
// PHP-FPM ends a request after 120 seconds, so higher values would silently do nothing.
var phpCaps = map[string]string{"upload_max_filesize": "256M", "post_max_size": "256M", "max_execution_time": "120", "max_input_time": "120"}

func phpAmount(v string) int64 {
	mult := int64(1)
	switch {
	case strings.HasSuffix(v, "K"):
		mult = 1 << 10
	case strings.HasSuffix(v, "M"):
		mult = 1 << 20
	case strings.HasSuffix(v, "G"):
		mult = 1 << 30
	}
	n, err := strconv.ParseInt(strings.TrimRight(v, "KMG"), 10, 64)
	if err != nil {
		return 0
	}
	return n * mult
}

// overLimit reports whether value breaks limit. For the time settings 0 means "no limit" in PHP,
// which is always more than any limit.
func overLimit(key, value, limit string) bool {
	if strings.HasPrefix(key, "max_") && phpAmount(value) == 0 {
		return true
	}
	return phpAmount(value) > phpAmount(limit)
}

func checkAgainst(settings, limits map[string]string) error {
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if limit, ok := limits[k]; ok && overLimit(k, settings[k], limit) {
			return fmt.Errorf("%w: %s may be at most %s", validate.ErrInvalid, k, limit)
		}
	}
	return nil
}

func (s *Server) phpPolicy(ctx context.Context) (defaults, limits map[string]string) {
	defaults, limits = map[string]string{}, map[string]string{}
	for k, v := range builtinPHPLimits {
		limits[k] = v
	}
	read := func(key string, into map[string]string) {
		var m map[string]string
		if json.Unmarshal([]byte(s.Store.GetSetting(ctx, key, "")), &m) == nil {
			for k, v := range m {
				into[k] = v
			}
		}
	}
	read(phpDefaultsKey, defaults)
	read(phpLimitsKey, limits)
	return defaults, limits
}

// effectivePHP layers a domain's own settings over the server defaults and clamps to the limits
// (which may have been lowered after the domain was configured).
func (s *Server) effectivePHP(ctx context.Context, own map[string]string) map[string]string {
	defaults, limits := s.phpPolicy(ctx)
	out := map[string]string{}
	for k, v := range defaults {
		out[k] = v
	}
	for k, v := range own {
		out[k] = v
	}
	for k, limit := range limits {
		if v, ok := out[k]; ok && overLimit(k, v, limit) {
			out[k] = limit
		}
	}
	return out
}

func (rt *router) phpPolicyGet(w http.ResponseWriter, r *http.Request, p *principal) {
	defaults, limits := rt.s.phpPolicy(r.Context())
	writeJSON(w, 200, map[string]any{"defaults": defaults, "limits": limits, "caps": phpCaps, "editable": webspec.PHPSettingKeys()})
}

func (rt *router) phpPolicyPut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Defaults map[string]string `json:"defaults"`
		Limits   map[string]string `json:"limits"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	limits := map[string]string{}
	for k, v := range builtinPHPLimits {
		limits[k] = v
	}
	for k, v := range req.Limits {
		if _, ok := builtinPHPLimits[k]; !ok {
			s.fail(w, r, fmt.Errorf("%w: %s cannot have a limit", validate.ErrInvalid, k), false)
			return
		}
		limits[k] = v
	}
	if req.Defaults == nil {
		req.Defaults = map[string]string{}
	}
	for _, err := range []error{webspec.ValidatePHPSettings(req.Defaults), webspec.ValidatePHPSettings(limits),
		checkAgainst(limits, phpCaps), checkAgainst(req.Defaults, limits)} {
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	ctx := r.Context()
	for key, m := range map[string]map[string]string{phpDefaultsKey: req.Defaults, phpLimitsKey: limits} {
		b, err := json.Marshal(m)
		if err == nil {
			err = s.Store.SetSetting(ctx, key, string(b))
		}
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	// re-publish every PHP site so the new policy is in force now
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(150 * time.Second))
	applied, failed := 0, []string{}
	var users []*store.User
	for offset := 0; ; offset += 500 { // ListUsers returns at most 500 per page
		page, err := s.Store.ListUsers(ctx, p.User, 500, offset)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		users = append(users, page...)
		if len(page) < 500 {
			break
		}
	}
	for _, u := range users {
		if u.Role != "user" {
			continue
		}
		domains, err := s.Store.ListDomains(ctx, u.ID)
		if err != nil {
			failed = append(failed, u.Username)
			continue
		}
		for _, d := range domains {
			if d.Type == "alias" || d.PHPVersion == nil || *d.PHPVersion == "" {
				continue
			}
			if err := s.syncDomain(ctx, p, d, u, specOpts{}); err != nil {
				failed = append(failed, d.Name)
				continue
			}
			applied++
		}
	}
	s.auditLog(r, p, "server.php.update", "server", "", "success", map[string]any{"applied": applied, "failed": len(failed)})
	writeJSON(w, 200, map[string]any{"applied": applied, "failed": failed})
}
