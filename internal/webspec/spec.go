// Package webspec validates domain specs (shared by the API and the agent).
// Everything that reaches a config file passes a narrow grammar here first; templates only
// ever receive pre-validated values (security-model R5).
package webspec

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

func Bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	rePathChars    = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	reURLPath      = regexp.MustCompile(`^/[A-Za-z0-9._~%/-]{0,199}$`)
	reTargetURL    = regexp.MustCompile(`^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~%/:@+,=?&#-]{0,500})?$`)
	reRealm        = regexp.MustCompile(`^[A-Za-z0-9 _.-]{1,50}$`)
	reHtName       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	reBcrypt       = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
	reExt          = regexp.MustCompile(`^[a-z0-9]{1,6}$`)
	rePHPVersion   = regexp.MustCompile(`^([0-9]\.[0-9]{1,2}|system)$`)
	reSize         = regexp.MustCompile(`^[1-9][0-9]{0,4}[KMG]$`)
	reInt          = regexp.MustCompile(`^[0-9]{1,6}$`)
	reOnOff        = regexp.MustCompile(`^(On|Off|1|0)$`)
	reTimezone     = regexp.MustCompile(`^[A-Za-z]+(/[A-Za-z_+-]+){0,2}$`)
	reCharset      = regexp.MustCompile(`^[A-Za-z0-9-]{1,20}$`)
	reErrReporting = regexp.MustCompile(`^(E_ALL|E_ALL & ~E_NOTICE|E_ALL & ~E_DEPRECATED & ~E_STRICT|[0-9]{1,5})$`)
)

// PHPSettingNames is the allowlist of per-domain ini keys (and the grammar for each value).
var phpSettings = map[string]*regexp.Regexp{
	"memory_limit": reSize, "upload_max_filesize": reSize, "post_max_size": reSize, "realpath_cache_size": reSize,
	"max_execution_time": reInt, "max_input_time": reInt, "max_input_vars": reInt, "max_file_uploads": reInt,
	"session.gc_maxlifetime": reInt, "display_errors": reOnOff, "short_open_tag": reOnOff, "allow_url_fopen": reOnOff,
	"file_uploads": reOnOff, "error_reporting": reErrReporting, "date.timezone": reTimezone, "default_charset": reCharset,
}

// PHPSettingKeys lists the editable keys (for the UI), sorted.
func PHPSettingKeys() []string {
	k := make([]string, 0, len(phpSettings))
	for n := range phpSettings {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// ValidatePHPSettings checks keys and values against the allowlist.
func ValidatePHPSettings(m map[string]string) error {
	if len(m) > 40 {
		return Bad("too many php settings")
	}
	for k, v := range m {
		re, ok := phpSettings[k]
		if !ok {
			return Bad("php setting %q is not editable", k)
		}
		if !re.MatchString(v) {
			return Bad("invalid value for %s", k)
		}
	}
	return nil
}

// PHPValue renders settings as the PHP_VALUE fastcgi parameter (newline separated, sorted).
func PHPValue(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, `\n`) // literal backslash-n: nginx converts it inside quotes
}

// ValidateRelDir checks a docroot / error-page / protected-dir path.
func ValidateRelDir(field, p string) (string, error) {
	c, err := validate.RelPath(p)
	if err != nil {
		return "", Bad("%s: %v", field, err)
	}
	if !rePathChars.MatchString(c) || strings.HasPrefix(c, "-") {
		return "", Bad("%s may only contain letters, digits and . _ - /", field)
	}
	return c, nil
}

var redirectCodes = map[int]bool{301: true, 302: true, 307: true, 308: true}
var errorCodes = map[int]bool{400: true, 401: true, 403: true, 404: true, 500: true, 502: true, 503: true}

// ValidateRedirect validates one redirect rule.
func ValidateRedirect(r proto.Redirect) error {
	if !reURLPath.MatchString(r.Path) || strings.Contains(r.Path, "//") {
		return Bad("redirect path must start with / and use only letters, digits and . _ ~ %% / -")
	}
	if !reTargetURL.MatchString(r.Target) {
		return Bad("redirect target must be an http(s) URL without spaces, quotes, $ or ;")
	}
	if !redirectCodes[r.Code] {
		return Bad("redirect code must be 301, 302, 307 or 308")
	}
	return nil
}

// ValidateSpec checks every field of a DomainSpec. Order of errors is deterministic.
func ValidateSpec(s *proto.DomainSpec) error {
	if _, err := validate.Domain(s.Name); err != nil {
		return err
	}
	if len(s.Aliases) > 50 {
		return Bad("too many aliases")
	}
	seen := map[string]bool{s.Name: true}
	for _, a := range s.Aliases {
		if _, err := validate.Domain(a); err != nil {
			return err
		}
		if seen[a] {
			return Bad("duplicate alias %q", a)
		}
		seen[a] = true
	}
	if _, err := ValidateRelDir("docroot", s.DocRoot); err != nil {
		return err
	}
	if s.PHPVersion != "" {
		if !rePHPVersion.MatchString(s.PHPVersion) {
			return Bad("invalid php_version")
		}
		if err := validate.IntRange("pool_max_children", int64(s.PoolMaxChildren), 1, 1000); err != nil {
			return err
		}
	}
	if s.ProxyPort != 0 && (s.ProxyPort < 20000 || s.ProxyPort > 29999) {
		return Bad("proxy port out of range")
	}
	if err := ValidatePHPSettings(s.PHPSettings); err != nil {
		return err
	}
	switch s.WWWMode {
	case "none", "add_www", "strip_www":
	default:
		return Bad("www_mode must be none, add_www or strip_www")
	}
	if s.ForceHTTPS && !s.SSL {
		return Bad("force_https requires an installed certificate")
	}
	if len(s.Redirects) > 100 {
		return Bad("too many redirects")
	}
	paths := map[string]bool{}
	for _, r := range s.Redirects {
		if err := ValidateRedirect(r); err != nil {
			return err
		}
		if paths[r.Path] {
			return Bad("duplicate redirect for %s", r.Path)
		}
		paths[r.Path] = true
	}
	codes := map[int]bool{}
	for _, e := range s.ErrorPages {
		if !errorCodes[e.Code] {
			return Bad("unsupported error page code %d", e.Code)
		}
		if codes[e.Code] {
			return Bad("duplicate error page %d", e.Code)
		}
		codes[e.Code] = true
		if _, err := ValidateRelDir("error page path", e.Path); err != nil {
			return err
		}
	}
	if h := s.Hotlink; h != nil {
		if len(h.Extensions) == 0 || len(h.Extensions) > 20 || len(h.Allowed) > 50 {
			return Bad("hotlink needs 1-20 extensions and at most 50 allowed hosts")
		}
		for _, e := range h.Extensions {
			if !reExt.MatchString(e) || e == "php" || e == "phtml" {
				return Bad("invalid hotlink extension %q", e)
			}
		}
		for _, a := range h.Allowed {
			if _, err := validate.Domain(a); err != nil {
				return err
			}
		}
	}
	if len(s.ProtectedDirs) > 50 {
		return Bad("too many protected directories")
	}
	dirs := map[string]bool{}
	for _, d := range s.ProtectedDirs {
		p, err := ValidateRelDir("protected path", d.Path)
		if err != nil {
			return err
		}
		if dirs[p] {
			return Bad("duplicate protected path %s", p)
		}
		dirs[p] = true
		if !reRealm.MatchString(d.Realm) {
			return Bad("invalid realm")
		}
		if len(d.Users) > 100 {
			return Bad("too many users")
		}
		for _, u := range d.Users {
			if !reHtName.MatchString(u.Name) || !reBcrypt.MatchString(u.Hash) {
				return Bad("invalid protected-directory user or hash")
			}
		}
	}
	return nil
}

// ValidPHPVersion reports whether v is an acceptable PHP version label ("8.3" or "system").
func ValidPHPVersion(v string) bool { return rePHPVersion.MatchString(v) }

// ValidBcrypt reports whether h looks like a bcrypt hash ($2a/$2b/$2y).
func ValidBcrypt(h string) bool { return reBcrypt.MatchString(h) }
