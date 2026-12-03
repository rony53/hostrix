// Package templates embeds the config templates rendered by the agent.
package templates

import "embed"

//go:embed nginx/*.tmpl nginx/*.conf php-fpm/*.tmpl web/*.tmpl
var FS embed.FS
