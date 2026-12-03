// Package phprepo knows the third-party repository extra PHP versions come from.
package phprepo

import "path/filepath"

// Added reports whether ppa:ondrej/php is configured below root ("" = the real system).
func Added(root string) bool {
	m, _ := filepath.Glob(root + "/etc/apt/sources.list.d/ondrej-ubuntu-php-*")
	return len(m) > 0
}
