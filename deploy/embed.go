// Package deploy embeds the systemd unit files installed by `ronbd-agent install`.
package deploy

import "embed"

//go:embed systemd/*.service
var Systemd embed.FS
