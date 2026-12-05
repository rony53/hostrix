package web

import (
	"bytes"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/webspec"
	"github.com/hostrix/hostrix/templates"
)

// Env carries filesystem layout and platform facts the renderers need.
type Env struct {
	HomeBase    string
	VhostDir    string
	CertDir     string
	HtpasswdDir string
	LogDir      string
	AcmeWebroot string
	WebUser     string
	PHPSock     func(version string, uid int64) string
	ModSecurity bool // the module is installed, so nginx knows the modsecurity directive
}

func (e Env) CertPath(name string) string { return filepath.Join(e.CertDir, name, "fullchain.pem") }
func (e Env) KeyPath(name string) string  { return filepath.Join(e.CertDir, name, "privkey.pem") }
func (e Env) HtpasswdPath(name string, i int) string {
	return filepath.Join(e.HtpasswdDir, name, fmt.Sprintf("%d.htpasswd", i))
}

type hotlinkData struct {
	Exts    string
	Allowed []string
}

type pdirData struct{ Path, Realm, File string }

type bodyData struct {
	ProxyPort                              int
	Root, AccessLog, ErrorLog, AcmeWebroot string
	WholeRedirect                          *proto.Redirect
	PathRedirects                          []proto.Redirect
	ErrorPages                             []proto.ErrorPage
	Hotlink                                *hotlinkData
	ProtectedDirs                          []pdirData
	PHP                                    bool
	PHPSocket, PHPValue                    string
}

type serverData struct {
	Kind        string // content | suspended | https-redirect | www-add | www-strip
	Port        int
	Names       []string
	CertFile    string
	KeyFile     string
	AcmeWebroot string
	Body        *bodyData
}

type vhostData struct {
	UID     int64
	Name    string
	WAFOff  bool // switch the web firewall off for this site
	Servers []serverData
}

var vhostTmpl = template.Must(template.New("vhost").Option("missingkey=error").
	ParseFS(templates.FS, "nginx/vhost.conf.tmpl")).Lookup("vhost.conf.tmpl")

// serverNames computes the main (content) names and the names that redirect to them.
func serverNames(s *proto.DomainSpec) (main, redirect []string) {
	all := append([]string{s.Name}, s.Aliases...)
	mode := s.WWWMode
	if !s.IncludeWWW {
		mode = "none"
	}
	switch mode {
	case "add_www":
		for _, n := range all {
			main = append(main, "www."+n)
			redirect = append(redirect, n)
		}
	case "strip_www":
		for _, n := range all {
			main = append(main, n)
			redirect = append(redirect, "www."+n)
		}
	default:
		for _, n := range all {
			main = append(main, n)
			if s.IncludeWWW {
				main = append(main, "www."+n)
			}
		}
	}
	return
}

// RenderVhost renders the nginx server blocks for one domain.
func RenderVhost(env Env, s *proto.DomainSpec) (string, error) {
	if err := ValidateSpec(s); err != nil {
		return "", err
	}
	root := path.Join(env.HomeBase, s.Owner.Username, s.DocRoot)
	mainNames, redirNames := serverNames(s)
	all := append(append([]string{}, mainNames...), redirNames...)

	body := &bodyData{
		Root:        root,
		AccessLog:   filepath.Join(env.LogDir, s.Name+".access.log"),
		ErrorLog:    filepath.Join(env.LogDir, s.Name+".error.log"),
		AcmeWebroot: env.AcmeWebroot,
		PHP:         s.PHPVersion != "",
	}
	if s.ProxyPort != 0 { // the application answers everything: no PHP handler, no file rules
		body.ProxyPort, body.PHP = s.ProxyPort, false
	}
	if body.PHP {
		body.PHPSocket = env.PHPSock(s.PHPVersion, s.Owner.UID)
		body.PHPValue = PHPValue(s.PHPSettings)
	}
	for _, r := range s.Redirects {
		r := r
		if r.Path == "/" {
			body.WholeRedirect = &r
		} else {
			body.PathRedirects = append(body.PathRedirects, r)
		}
	}
	sort.Slice(body.PathRedirects, func(i, j int) bool { return len(body.PathRedirects[i].Path) > len(body.PathRedirects[j].Path) })
	body.ErrorPages = append(body.ErrorPages, s.ErrorPages...)
	sort.Slice(body.ErrorPages, func(i, j int) bool { return body.ErrorPages[i].Code < body.ErrorPages[j].Code })
	if h := s.Hotlink; h != nil && s.ProxyPort == 0 {
		exts := append([]string{}, h.Extensions...)
		sort.Strings(exts)
		allowed := append([]string{}, h.Allowed...)
		sort.Strings(allowed)
		body.Hotlink = &hotlinkData{Exts: strings.Join(exts, "|"), Allowed: allowed}
	}
	dirs := append([]proto.ProtectedDir{}, s.ProtectedDirs...)
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Path < dirs[j].Path })
	for i, d := range dirs {
		p, _ := ValidateRelDir("protected path", d.Path)
		body.ProtectedDirs = append(body.ProtectedDirs, pdirData{Path: p, Realm: d.Realm, File: env.HtpasswdPath(s.Name, i)})
	}

	var servers []serverData
	ports := []int{80}
	if s.SSL {
		ports = append(ports, 443)
	}
	for _, port := range ports {
		base := serverData{Port: port, CertFile: env.CertPath(s.Name), KeyFile: env.KeyPath(s.Name), AcmeWebroot: env.AcmeWebroot}
		switch {
		case s.Suspended:
			sd := base
			sd.Kind, sd.Names = "suspended", all
			servers = append(servers, sd)
			continue
		case port == 80 && s.SSL && s.ForceHTTPS:
			sd := base
			sd.Kind, sd.Names = "https-redirect", all
			servers = append(servers, sd)
			continue
		}
		c := base
		c.Kind, c.Names, c.Body = "content", mainNames, body
		servers = append(servers, c)
		if len(redirNames) > 0 {
			r := base
			r.Names = redirNames
			r.Kind = "www-add"
			if s.WWWMode == "strip_www" {
				r.Kind = "www-strip"
			}
			servers = append(servers, r)
		}
	}
	var buf bytes.Buffer
	if err := vhostTmpl.Execute(&buf, vhostData{WAFOff: s.WAFOff && env.ModSecurity, UID: s.Owner.UID, Name: s.Name, Servers: servers}); err != nil {
		return "", err
	}
	return tidy(buf.String()), nil
}

// tidy collapses runs of blank lines produced by template whitespace control.
func tidy(s string) string {
	var out []string
	blank := 0
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, " \t")
		if l == "" {
			blank++
			if blank > 1 {
				continue
			}
		} else {
			blank = 0
		}
		out = append(out, l)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

type poolData struct {
	UID                       int64
	Username, Socket, WebUser string
	Home                      string
	MaxChildren               int
}

var poolTmpl = template.Must(template.New("pool").Option("missingkey=error").
	ParseFS(templates.FS, "php-fpm/pool.conf.tmpl")).Lookup("pool.conf.tmpl")

// RenderPool renders the PHP-FPM pool of one account for one PHP version.
func RenderPool(env Env, o proto.Owner, version string, maxChildren int) (string, error) {
	if !webspec.ValidPHPVersion(version) {
		return "", bad("invalid php version")
	}
	var buf bytes.Buffer
	err := poolTmpl.Execute(&buf, poolData{UID: o.UID, Username: o.Username, Socket: env.PHPSock(version, o.UID), WebUser: env.WebUser,
		Home: path.Join(env.HomeBase, o.Username), MaxChildren: maxChildren})
	return buf.String(), err
}

// RenderBaseConf renders the global http-context include installed by the installer.
func RenderBaseConf(vhostDir, acmeWebroot string) (string, error) {
	t, err := template.ParseFS(templates.FS, "nginx/base.conf")
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	err = t.Execute(&buf, map[string]string{"VhostDir": vhostDir, "AcmeWebroot": acmeWebroot})
	return buf.String(), err
}

// Htpasswd renders an auth_basic_user_file body.
func Htpasswd(users []proto.HtUser) string {
	us := append([]proto.HtUser{}, users...)
	sort.Slice(us, func(i, j int) bool { return us[i].Name < us[j].Name })
	var b strings.Builder
	for _, u := range us {
		b.WriteString(u.Name + ":" + u.Hash + "\n")
	}
	return b.String()
}
