package proto

// PHP versions an administrator can add from the panel (Ubuntu, ppa:ondrej/php).
const (
	ActPHPCatalog = "php.catalog"
	ActPHPInstall = "php.install"
)

// InstallablePHP is the closed set of versions, newest first.
var InstallablePHP = []string{"8.5", "8.4", "8.3", "8.2", "8.1", "8.0", "7.4", "7.3", "7.2", "7.1"}

type PHPInstallArgs struct {
	Version string `json:"version"`
}

type PHPItem struct {
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
	State     string `json:"state"` // "" | queued | installing | failed
	Message   string `json:"message,omitempty"`
}

type PHPCatalogResult struct {
	Supported bool      `json:"supported"`  // this system can install versions from the panel
	RepoAdded bool      `json:"repo_added"` // the third-party repository is already configured
	Items     []PHPItem `json:"items"`
}
