package web

import (
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/webspec"
)

// Thin wrappers: the grammars live in internal/webspec so the API can validate input before
// persisting it, while the agent re-validates everything it receives.

func ValidateSpec(s *proto.DomainSpec) error         { return webspec.ValidateSpec(s) }
func ValidatePHPSettings(m map[string]string) error  { return webspec.ValidatePHPSettings(m) }
func ValidateRedirect(r proto.Redirect) error        { return webspec.ValidateRedirect(r) }
func ValidateRelDir(field, p string) (string, error) { return webspec.ValidateRelDir(field, p) }
func PHPValue(m map[string]string) string            { return webspec.PHPValue(m) }
func PHPSettingKeys() []string                       { return webspec.PHPSettingKeys() }

// bad is kept for the renderer's own errors.
var bad = webspec.Bad
