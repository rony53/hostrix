// Package guardfiles writes the configuration of the intrusion guards. The installer uses it when
// a guard is added, the agent when an administrator changes its settings.
package guardfiles

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/proto"
)

// at places a path below root ("" = the real system).
func at(root, path string) string { return filepath.Join(root+"/", path) }

// jails lists the logins worth watching on this server.
func jails(root string) []string {
	out := []string{"sshd", "hostrix-panel"}
	for _, j := range []struct{ program, jail string }{
		{"usr/sbin/pure-ftpd", "pure-ftpd"}, {"usr/sbin/postfix", "postfix-sasl"}, {"usr/sbin/dovecot", "dovecot"},
	} {
		if _, err := os.Stat(at(root, j.program)); err == nil {
			out = append(out, j.jail)
		}
	}
	return out
}

// Fail2ban writes the panel's filter and the jail file.
func Fail2ban(t *txn.Tx, root string, s proto.Fail2banSettings, adminPort, userPort int) error {
	for _, d := range []string{"etc/fail2ban/filter.d", "etc/fail2ban/jail.d"} {
		if err := os.MkdirAll(at(root, d), 0o755); err != nil {
			return err
		}
	}
	if err := txn.WriteFileTx(t, at(root, "etc/fail2ban/filter.d/hostrix-panel.conf"), []byte(fwspec.Fail2banPanelFilter), 0o644); err != nil {
		return err
	}
	jail := fwspec.Fail2banJail(s, jails(root), fmt.Sprintf("%d,%d", adminPort, userPort))
	return txn.WriteFileTx(t, at(root, "etc/fail2ban/jail.d/zz-hostrix.local"), []byte(jail), 0o644)
}

// WAF writes the ModSecurity configuration and switches it on or off in nginx.
func WAF(t *txn.Tx, root string, s proto.WAFSettings) error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(fwspec.WAFConfigFile), 0o755}, {filepath.Dir(fwspec.WAFEnableFile), 0o755}, {filepath.Dir(fwspec.WAFAuditLog), 0o700}} {
		if err := os.MkdirAll(at(root, d.path), d.mode); err != nil {
			return err
		}
	}
	enable := at(root, fwspec.WAFEnableFile)
	if s.Mode == "off" {
		return txn.RemoveFileTx(t, enable)
	}
	if err := txn.WriteFileTx(t, at(root, fwspec.WAFConfigFile), []byte(fwspec.WAFConfig(s)), 0o644); err != nil {
		return err
	}
	return txn.WriteFileTx(t, enable, []byte(fwspec.WAFEnable), 0o644)
}
