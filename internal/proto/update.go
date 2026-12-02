package proto

// Panel self-update (administrators only). The agent never accepts a URL or a file from the
// caller: only the version the administrator saw, which must still be the signed latest one.
const (
	ActUpdateCheck = "system.update.check"
	ActUpdateApply = "system.update.apply"
)

type UpdateCheckArgs struct{}

type UpdateApplyArgs struct {
	Version string `json:"version"`
}

type UpdateState struct {
	State   string `json:"state"`
	From    string `json:"from"`
	To      string `json:"to"`
	Message string `json:"message"`
	Time    string `json:"time"`
}

type UpdateCheckResult struct {
	Current    string       `json:"current"`
	Latest     string       `json:"latest"`
	Notes      string       `json:"notes"`
	Available  bool         `json:"available"`
	Configured bool         `json:"configured"` // a release key is built in
	Problem    string       `json:"problem"`    // why the latest release could not be checked
	Last       *UpdateState `json:"last"`
}
