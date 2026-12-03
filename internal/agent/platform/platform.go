// Package platform abstracts distro differences (package manager, unit names, web user).
package platform

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Info struct {
	ID        string // ubuntu, debian, almalinux, rocky
	VersionID string
	Family    string // debian | rhel
	WebUser   string
}

// Parse reads /etc/os-release content.
func Parse(content string) (Info, error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	i := Info{ID: kv["ID"], VersionID: kv["VERSION_ID"]}
	if i.ID == "" {
		return i, fmt.Errorf("os-release: ID missing")
	}
	switch i.ID {
	case "ubuntu", "debian":
		i.Family, i.WebUser = "debian", "www-data"
	case "almalinux", "rocky":
		i.Family, i.WebUser = "rhel", "nginx"
	default:
		return i, fmt.Errorf("unsupported distribution %q", i.ID)
	}
	return i, nil
}

// Detect reads the running system.
func Detect() (Info, error) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return Info{}, err
	}
	return Parse(string(b))
}

// Supported enforces the documented minimum versions (Ubuntu 24.04, Debian 13, Alma/Rocky 9).
func (i Info) Supported() error {
	major, minor := splitVersion(i.VersionID)
	ok := false
	switch i.ID {
	case "ubuntu":
		ok = major > 24 || (major == 24 && minor >= 4)
	case "debian":
		ok = major >= 13
	case "almalinux", "rocky":
		ok = major >= 9
	}
	if !ok {
		return fmt.Errorf("%s %s is not supported (need Ubuntu >= 24.04, Debian >= 13, AlmaLinux/Rocky >= 9)", i.ID, i.VersionID)
	}
	return nil
}

func splitVersion(v string) (int, int) {
	a, b, _ := strings.Cut(v, ".")
	maj, _ := strconv.Atoi(a)
	min, _ := strconv.Atoi(b)
	return maj, min
}

// units maps logical service names (used in the API) to systemd units per family.
var units = map[string]map[string]string{
	"nginx":         {"debian": "nginx.service", "rhel": "nginx.service"},
	"mariadb":       {"debian": "mariadb.service", "rhel": "mariadb.service"},
	"postfix":       {"debian": "postfix.service", "rhel": "postfix.service"},
	"dovecot":       {"debian": "dovecot.service", "rhel": "dovecot.service"},
	"rspamd":        {"debian": "rspamd.service", "rhel": "rspamd.service"},
	"pdns":          {"debian": "pdns.service", "rhel": "pdns.service"},
	"fail2ban":      {"debian": "fail2ban.service", "rhel": "fail2ban.service"},
	"ssh":           {"debian": "ssh.service", "rhel": "sshd.service"},
	"nftables":      {"debian": "nftables.service", "rhel": "nftables.service"},
	"hostrix-api":   {"debian": "hostrix-api.service", "rhel": "hostrix-api.service"},
	"hostrix-agent": {"debian": "hostrix-agent.service", "rhel": "hostrix-agent.service"},
	"pure-ftpd":     {"debian": "pure-ftpd.service", "rhel": "pure-ftpd.service"},
}

// Unit resolves a logical service name; ok is false for names outside the allowlist.
func (i Info) Unit(logical string) (string, bool) {
	m, ok := units[logical]
	if !ok {
		return "", false
	}
	u, ok := m[i.Family]
	return u, ok
}

// ---- PHP-FPM layout (Debian family: one master per version; RHEL: single "system" PHP) ----

func (i Info) PHPPoolDir(v string) string {
	if i.Family == "rhel" {
		return "/etc/php-fpm.d"
	}
	return "/etc/php/" + v + "/fpm/pool.d"
}

func (i Info) PHPSock(v string, uid int64) string {
	if i.Family == "rhel" {
		return fmt.Sprintf("/run/php-fpm/hx-u%d.sock", uid)
	}
	return fmt.Sprintf("/run/php/hx-u%d-%s.sock", uid, v)
}

func (i Info) PHPService(v string) string {
	if i.Family == "rhel" {
		return "php-fpm.service"
	}
	return "php" + v + "-fpm.service"
}

func (i Info) PHPBin(v string) string {
	if i.Family == "rhel" {
		return "php-fpm"
	}
	return "php-fpm" + v
}

// PHPVersions lists installed PHP-FPM versions, newest first.
func (i Info) PHPVersions(root string) []string {
	if i.Family == "rhel" {
		if _, err := os.Stat(root + "/etc/php-fpm.conf"); err == nil {
			return []string{"system"}
		}
		return nil
	}
	matches, _ := filepath.Glob(root + "/etc/php/*/fpm/php-fpm.conf")
	var vs []string
	for _, m := range matches {
		vs = append(vs, filepath.Base(filepath.Dir(filepath.Dir(m))))
	}
	sort.Slice(vs, func(a, b int) bool {
		am, an := splitVersion(vs[a])
		bm, bn := splitVersion(vs[b])
		return am > bm || (am == bm && an > bn)
	})
	return vs
}

// ServiceNames lists all logical names, sorted.
func ServiceNames() []string {
	out := make([]string, 0, len(units))
	for k := range units {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
