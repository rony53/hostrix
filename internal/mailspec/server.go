package mailspec

import (
	"fmt"
	"strings"

	"github.com/hostrix/hostrix/internal/validate"
)

// ServerName checks the mail server's own host name. It must be a sub-name such as
// mail.example.com: Postfix cannot deliver mailboxes for the name it calls itself.
func ServerName(s string) error {
	n, err := validate.Domain(s)
	if err != nil {
		return err
	}
	if n != s || strings.Count(s, ".") < 2 {
		return fmt.Errorf("%w: use a lowercase host name below your domain, such as mail.example.com", validate.ErrInvalid)
	}
	return nil
}

// PanelInstallSupported reports whether the panel can install the mail server on this system.
func PanelInstallSupported(id, versionID string) bool { return id == "ubuntu" && versionID == "24.04" }
