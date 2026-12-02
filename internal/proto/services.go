package proto

// Phase 4 actions: databases, DNS, FTP/SSH.
const (
	ActDBCreate    = "db.create"
	ActDBDrop      = "db.drop"
	ActDBUserApply = "dbuser.apply"
	ActDBUserDrop  = "dbuser.drop"
	ActDBGrants    = "db.grants"
	ActDBStats     = "db.stats"
	ActDBMaintain  = "db.maintain"
	ActDBDump      = "db.dump"
	ActDBImport    = "db.import"
	ActDBDetails   = "db.details"
	ActDBSSO       = "db.sso"
	ActDBRemote    = "db.remote"

	ActDNSZoneApply  = "dns.zone.apply"
	ActDNSZoneRemove = "dns.zone.remove"
	ActDNSACME       = "dns.acme"
	ActDNSCluster    = "dns.cluster"

	ActFTPSync = "ftp.sync"
	ActSSHSync = "ssh.sync"
)

// ---- MariaDB ----

type DBNameArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
}

// DBUserApplyArgs creates/updates a database user for every host in Hosts and drops other hosts.
// The password is sent as a mysql_native_password hash, never in clear.
type DBUserApplyArgs struct {
	Owner    Owner    `json:"owner"`
	Name     string   `json:"name"`
	Hash     string   `json:"hash"`
	Hosts    []string `json:"hosts"` // "localhost", IPv4, IPv4/netmask or IPv6
	MaxConns int      `json:"max_conns"`
}

type DBGrant struct {
	Database   string   `json:"database"`
	Privileges []string `json:"privileges"`
}

// DBGrantsArgs sets the user's complete privilege set (everything else is revoked).
type DBGrantsArgs struct {
	Owner  Owner     `json:"owner"`
	User   string    `json:"user"`
	Hosts  []string  `json:"hosts"`
	Grants []DBGrant `json:"grants"`
}

type DBStatsArgs struct {
	Owner Owner    `json:"owner"`
	Names []string `json:"names"`
}

type DBStatsResult struct {
	Sizes  map[string]int64 `json:"sizes"`
	Tables map[string]int64 `json:"tables"`
}

// DBDetailsArgs asks about one database of the account; an empty Name returns only the server facts.
type DBDetailsArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
}

type DBDetailsResult struct {
	Charset   string `json:"charset"`
	Collation string `json:"collation"`
	Size      int64  `json:"size"`
	Tables    int64  `json:"tables"`
	Views     int64  `json:"views"`
	Events    int64  `json:"events"`
	Triggers  int64  `json:"triggers"`
	Routines  int64  `json:"routines"`
	Version   string `json:"version"`
	SQLMode   string `json:"sql_mode"`
	Socket    string `json:"socket"`
}

// DBDumpArgs exports a database into the home, gzip-compressed unless Plain.
type DBDumpArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
	Plain bool   `json:"plain"`
}

type DBMaintainArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
	Op    string `json:"op"` // optimize | repair | analyze | check
}

type DBMaintainResult struct {
	Output string `json:"output"`
}

type DBImportArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
	Path  string `json:"path"` // relative to the home; .sql or .sql.gz
}

type DBFileResult struct {
	Path string `json:"path"` // relative to the home
	Size int64  `json:"size"`
}

type DBSSOArgs struct {
	Owner     Owner    `json:"owner"`
	Databases []string `json:"databases"`
}

type DBSSOResult struct {
	Token     string `json:"token"`
	ExpiresIn int    `json:"expires_in"`
}

type DBRemoteArgs struct {
	Enable bool `json:"enable"`
}

// ---- DNS ----

type DNSRecord struct {
	Name    string `json:"name"` // relative to the zone; "@" = apex
	Type    string `json:"type"`
	TTL     int    `json:"ttl"`
	Content string `json:"content"` // presentation format, e.g. "10 mail.example.com." (MX)
}

type DNSSOA struct {
	Primary    string `json:"primary"`
	Hostmaster string `json:"hostmaster"`
	Refresh    int    `json:"refresh"`
	Retry      int    `json:"retry"`
	Expire     int    `json:"expire"`
	Minimum    int    `json:"minimum"`
}

type DNSZoneSpec struct {
	Owner       Owner       `json:"owner"`
	Name        string      `json:"name"`
	Kind        string      `json:"kind"` // Native | Master
	Nameservers []string    `json:"nameservers"`
	SOA         DNSSOA      `json:"soa"`
	Records     []DNSRecord `json:"records"`
	DNSSEC      bool        `json:"dnssec"`
}

type DNSZoneResult struct {
	DS []string `json:"ds,omitempty"`
}

type DNSZoneRemoveArgs struct {
	Owner Owner  `json:"owner"`
	Name  string `json:"name"`
}

// DNSACMEArgs publishes or removes an _acme-challenge TXT record (DNS-01).
type DNSACMEArgs struct {
	Owner Owner  `json:"owner"`
	Zone  string `json:"zone"`
	Host  string `json:"host"` // challenge host relative to the zone, e.g. "_acme-challenge" or "_acme-challenge.www"
	Value string `json:"value"`
	Op    string `json:"op"` // present | cleanup
}

type DNSClusterArgs struct {
	Secondaries []string `json:"secondaries"` // IP addresses that may AXFR and are notified
}

// ---- FTP / SSH ----

type FTPAccount struct {
	Username   string `json:"username"`
	Hash       string `json:"hash"` // bcrypt
	HomeSubdir string `json:"home_subdir"`
	QuotaMB    int    `json:"quota_mb"`
}

// FTPSyncArgs replaces all FTP accounts of the owner.
type FTPSyncArgs struct {
	Owner    Owner        `json:"owner"`
	Accounts []FTPAccount `json:"accounts"`
}

// SSHSyncArgs sets the account's authorized keys and shell policy.
type SSHSyncArgs struct {
	Owner Owner    `json:"owner"`
	Keys  []string `json:"keys"`  // "ssh-ed25519 AAAA... comment"
	Shell string   `json:"shell"` // none | jailed
}
