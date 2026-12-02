package install

import (
	"strings"
	"testing"
)

// phpMyAdmin must accept real database dumps: PHP and nginx limits have to allow them together.
func TestPhpMyAdminImportLimits(t *testing.T) {
	for _, want := range []string{"upload_max_filesize] = 256M", "post_max_size] = 260M", "max_execution_time] = 600"} {
		if !strings.Contains(pmaPool, want) {
			t.Errorf("pool lacks %s", want)
		}
	}
	for _, want := range []string{"client_max_body_size 260m;", "fastcgi_read_timeout 600s;"} {
		if !strings.Contains(pmaVhost, want) {
			t.Errorf("vhost lacks %s", want)
		}
	}
}
