// Package db embeds the SQL migrations so the binaries are self-contained.
package db

import "embed"

//go:embed migrations/*.sql
var Panel embed.FS

//go:embed audit_migrations/*.sql
var Audit embed.FS
