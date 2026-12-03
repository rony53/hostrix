package actions

import (
	"os"
	"path/filepath"
	"strings"
)

// foreignMailSetup names software the mail installer would take over but Hostrix did not set up:
// it rewrites the Postfix, Dovecot and Redis configuration and replaces any other mail program.
func foreignMailSetup(root string) (string, error) {
	for _, c := range []struct{ file, name string }{
		{"etc/postfix/main.cf", "Postfix"},
		{"etc/dovecot/dovecot.conf", "Dovecot"},
		{"etc/redis/redis.conf", "Redis"},
	} {
		b, err := os.ReadFile(filepath.Join(root, c.file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !strings.Contains(string(b), "# Managed by Hostrix") {
			return c.name, nil
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "usr/sbin/sendmail")); err == nil {
		if _, err := os.Stat(filepath.Join(root, "etc/postfix/main.cf")); os.IsNotExist(err) {
			return "another mail program (sendmail)", nil
		}
	}
	return "", nil
}
