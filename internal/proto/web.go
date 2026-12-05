package proto

// Phase 3 actions.
const (
	ActDomainApply  = "domain.apply"
	ActDomainRemove = "domain.remove"
	ActCertInstall  = "cert.install"
	ActCertRemove   = "cert.remove"
	ActPHPVersions  = "php.versions"
	ActFS           = "fs.exec"
	ActFixPerms     = "web.fix_permissions"
)

// FixPermsArgs re-applies web-server read access to a docroot (after files were moved in).
type FixPermsArgs struct {
	Owner   Owner  `json:"owner"`
	DocRoot string `json:"docroot"`
}

// Owner identifies the tenant a web resource belongs to.
type Owner struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
	GID      int64  `json:"gid"`
}

type Redirect struct {
	Path     string `json:"path"` // "/" = whole domain
	Target   string `json:"target"`
	Code     int    `json:"code"`
	KeepPath bool   `json:"keep_path"` // append the original request URI to target
}

type ErrorPage struct {
	Code int    `json:"code"`
	Path string `json:"path"` // relative to the docroot
}

type Hotlink struct {
	Allowed    []string `json:"allowed"`    // extra permitted referrer hosts
	Extensions []string `json:"extensions"` // protected file extensions
}

type HtUser struct {
	Name string `json:"name"`
	Hash string `json:"hash"` // bcrypt
}

type ProtectedDir struct {
	Path  string   `json:"path"` // relative to docroot, no leading slash
	Realm string   `json:"realm"`
	Users []HtUser `json:"users"`
}

// DomainSpec is the complete desired state of one vhost. Applying it is idempotent.
type DomainSpec struct {
	Owner           Owner             `json:"owner"`
	Name            string            `json:"name"`
	Aliases         []string          `json:"aliases"`     // parked domains served by this vhost
	IncludeWWW      bool              `json:"include_www"` // also serve www.<name> (and www.<alias>)
	DocRoot         string            `json:"docroot"`     // relative to the home
	PHPVersion      string            `json:"php_version"` // "" = static site
	PoolMaxChildren int               `json:"pool_max_children"`
	PHPSettings     map[string]string `json:"php_settings"`
	ForceHTTPS      bool              `json:"force_https"`
	WWWMode         string            `json:"www_mode"` // none | add_www | strip_www
	SSL             bool              `json:"ssl"`      // certificate files exist under /etc/hostrix/certs/<name>
	Redirects       []Redirect        `json:"redirects"`
	ErrorPages      []ErrorPage       `json:"error_pages"`
	Hotlink         *Hotlink          `json:"hotlink"`
	ProtectedDirs   []ProtectedDir    `json:"protected_dirs"`
	Suspended       bool              `json:"suspended"`
	WAFOff          bool              `json:"waf_off"`      // the owner switched the web firewall off for this site
	DropPools       []string          `json:"drop_pools"`   // PHP versions whose pool for this owner is no longer needed
	ProxyPort       int               `json:"proxy_port"`   // forward requests to a Node.js app on 127.0.0.1 (0 = serve files)
	PreviewPage     bool              `json:"preview_page"` // new domain: put a placeholder index.html into a docroot this apply creates
}

// PreviewMarker identifies the placeholder page of a new domain: extracting an archive may replace it.
const PreviewMarker = `<meta name="generator" content="hostrix-preview">`

type DomainRemoveArgs struct {
	Owner          Owner    `json:"owner"`
	Name           string   `json:"name"`
	RemoveCert     bool     `json:"remove_cert"`
	RemovePoolsFor []string `json:"remove_pools_for"` // PHP versions whose pool is no longer needed
}

type CertInstallArgs struct {
	Owner   Owner  `json:"owner"`
	Name    string `json:"name"`
	CertPEM string `json:"cert_pem"` // full chain
	KeyPEM  string `json:"key_pem"`
}

type CertRemoveArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
}

type PHPVersionsResult struct {
	Versions []string `json:"versions"`
	Default  string   `json:"default"`
}

// ---- file operations (executed by the tenant-uid helper) ----

// MaxChunk is the largest raw payload moved per call so frames stay under MaxFrame after base64.
const MaxChunk = 512 << 10

type FSRequest struct {
	Op        string   `json:"op"`
	Path      string   `json:"path,omitempty"`
	Dest      string   `json:"dest,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	Offset    int64    `json:"offset,omitempty"`
	Length    int64    `json:"length,omitempty"`
	Data      []byte   `json:"data,omitempty"`
	UploadID  string   `json:"upload_id,omitempty"`
	Mode      uint32   `json:"mode,omitempty"`
	Overwrite bool     `json:"overwrite,omitempty"`
	Permanent bool     `json:"permanent,omitempty"`
	Query     string   `json:"query,omitempty"`
	Format    string   `json:"format,omitempty"` // zip | tar.gz
	TrashID   string   `json:"trash_id,omitempty"`
}

type FSEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"` // file | dir | link | other
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	MTime  int64  `json:"mtime"`
	Target string `json:"target,omitempty"`
}

type TrashItem struct {
	ID       string `json:"id"`
	Original string `json:"original"`
	Deleted  int64  `json:"deleted"`
	Size     int64  `json:"size"`
	Type     string `json:"type"`
}

type FSResponse struct {
	Entries []FSEntry   `json:"entries,omitempty"`
	Stat    *FSEntry    `json:"stat,omitempty"`
	Data    []byte      `json:"data,omitempty"`
	EOF     bool        `json:"eof,omitempty"`
	Size    int64       `json:"size,omitempty"`
	Count   int64       `json:"count,omitempty"`
	Paths   []string    `json:"paths,omitempty"`
	Trash   []TrashItem `json:"trash,omitempty"`
	Usage   []FSEntry   `json:"usage,omitempty"` // per-child sizes for "usage"
	Message string      `json:"message,omitempty"`
}

type FSArgs struct {
	Username string    `json:"username"`
	UID      int64     `json:"uid"`
	Req      FSRequest `json:"req"`
}

// Helper wire format (agent <-> tenant-uid helper process).
type HelperIn struct {
	Home string    `json:"home"`
	Req  FSRequest `json:"req"`
}

type HelperOut struct {
	OK      bool        `json:"ok"`
	Code    string      `json:"code,omitempty"` // not_found | conflict | invalid | forbidden | internal
	Message string      `json:"message,omitempty"`
	Resp    *FSResponse `json:"resp,omitempty"`
}
