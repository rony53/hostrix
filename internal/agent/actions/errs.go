package actions

import "github.com/ronbd/ronbd/internal/validate"

// errInvalid lets handlers wrap validation failures: fmt.Errorf("...: %w", errInvalid).
var errInvalid = validate.ErrInvalid
