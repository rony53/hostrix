package proto

// Git deployments. git.deploy checks a branch out into a folder of the account, running as the
// account; git.remove forgets the deployment's key (the checked out files stay).
const (
	ActGitDeploy = "git.deploy"
	ActGitRemove = "git.remove"
)

type GitDeployArgs struct {
	Owner  Owner  `json:"owner"`
	ID     int64  `json:"id"`
	Repo   string `json:"repo"`
	Branch string `json:"branch"`
	Dir    string `json:"dir"` // relative to the home
	Key    string `json:"key"` // SSH private key (PEM)
}

type GitRemoveArgs struct {
	Owner Owner `json:"owner"`
	ID    int64 `json:"id"`
}

type GitResult struct {
	Commit string `json:"commit"` // "abc1234 subject"
	Output string `json:"output"`
}
