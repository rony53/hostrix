package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// ---------------------------------------------------------------- databases

type Database struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	CreatedAt string `json:"created_at"`
}

func (s *Store) CreateDatabase(ctx context.Context, userID int64, name string) (*Database, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO db_databases(user_id,name) VALUES (?,?)`, userID, name)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetDatabase(ctx, id)
}

func (s *Store) GetDatabase(ctx context.Context, id int64) (*Database, error) {
	var d Database
	err := s.DB.QueryRowContext(ctx, `SELECT id,user_id,name,size_bytes,created_at FROM db_databases WHERE id=?`, id).Scan(&d.ID, &d.UserID, &d.Name, &d.SizeBytes, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (s *Store) ListDatabases(ctx context.Context, userID int64) ([]*Database, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,name,size_bytes,created_at FROM db_databases WHERE user_id=? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, &d.SizeBytes, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDatabase(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM db_databases WHERE id=?`, id)
}

func (s *Store) SetDatabaseSizes(ctx context.Context, sizes map[string]int64) {
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		for n, v := range sizes {
			if _, err := tx.ExecContext(ctx, `UPDATE db_databases SET size_bytes=? WHERE name=?`, v, n); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) deleteRow(ctx context.Context, q string, args ...any) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

type DBGrantRow struct {
	DatabaseID int64    `json:"database_id"`
	Database   string   `json:"database"`
	Privileges []string `json:"privileges"`
}

type DBUser struct {
	ID           int64        `json:"id"`
	UserID       int64        `json:"user_id"`
	Name         string       `json:"name"`
	PasswordHash string       `json:"-"`
	MaxConns     int          `json:"max_conns"`
	CreatedAt    string       `json:"created_at"`
	Grants       []DBGrantRow `json:"grants"`
}

func (s *Store) CreateDBUser(ctx context.Context, userID int64, name, hash string, maxConns int) (*DBUser, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO db_users(user_id,name,password_hash,max_conns) VALUES (?,?,?,?)`, userID, name, hash, maxConns)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetDBUser(ctx, id)
}

func (s *Store) loadGrants(ctx context.Context, u *DBUser) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT g.database_id, d.name, g.privileges FROM db_grants g JOIN db_databases d ON d.id=g.database_id WHERE g.db_user_id=? ORDER BY d.name`, u.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	u.Grants = []DBGrantRow{}
	for rows.Next() {
		var g DBGrantRow
		var raw string
		if err := rows.Scan(&g.DatabaseID, &g.Database, &raw); err != nil {
			return err
		}
		if raw == "ALL" {
			g.Privileges = []string{"ALL"}
		} else if err := json.Unmarshal([]byte(raw), &g.Privileges); err != nil {
			return err
		}
		u.Grants = append(u.Grants, g)
	}
	return rows.Err()
}

func (s *Store) GetDBUser(ctx context.Context, id int64) (*DBUser, error) {
	var u DBUser
	err := s.DB.QueryRowContext(ctx, `SELECT id,user_id,name,password_hash,max_conns,created_at FROM db_users WHERE id=?`, id).
		Scan(&u.ID, &u.UserID, &u.Name, &u.PasswordHash, &u.MaxConns, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, s.loadGrants(ctx, &u)
}

func (s *Store) ListDBUsers(ctx context.Context, userID int64) ([]*DBUser, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,name,password_hash,max_conns,created_at FROM db_users WHERE user_id=? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	var out []*DBUser
	for rows.Next() {
		var u DBUser
		if err := rows.Scan(&u.ID, &u.UserID, &u.Name, &u.PasswordHash, &u.MaxConns, &u.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, &u)
	}
	_ = rows.Close()
	for _, u := range out {
		if err := s.loadGrants(ctx, u); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) SetDBUserHash(ctx context.Context, id int64, hash string) error {
	return s.deleteRow(ctx, `UPDATE db_users SET password_hash=? WHERE id=?`, hash, id)
}

func (s *Store) DeleteDBUser(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM db_users WHERE id=?`, id)
}

// SetGrants replaces all grants of a database user.
func (s *Store) SetGrants(ctx context.Context, userID int64, grants map[int64][]string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM db_grants WHERE db_user_id=?`, userID); err != nil {
			return err
		}
		for dbID, privs := range grants {
			b, _ := json.Marshal(privs)
			if _, err := tx.ExecContext(ctx, `INSERT INTO db_grants(db_user_id,database_id,privileges) VALUES (?,?,?)`, userID, dbID, string(b)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListRemoteHosts(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT cidr FROM db_remote_hosts WHERE user_id=? ORDER BY cidr`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) AddRemoteHost(ctx context.Context, userID int64, cidr string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO db_remote_hosts(user_id,cidr) VALUES (?,?)`, userID, cidr)
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
}

func (s *Store) DeleteRemoteHost(ctx context.Context, userID int64, cidr string) error {
	return s.deleteRow(ctx, `DELETE FROM db_remote_hosts WHERE user_id=? AND cidr=?`, userID, cidr)
}

// ---------------------------------------------------------------- DNS

type DNSZone struct {
	ID           int64   `json:"id"`
	DomainID     int64   `json:"domain_id"`
	Name         string  `json:"name"`
	DNSSEC       bool    `json:"dnssec_enabled"`
	DS           *string `json:"ds_records"`
	Status       string  `json:"status"`
	StatusDetail *string `json:"status_detail"`
	UserID       int64   `json:"user_id"`
}

const zoneCols = `z.id,z.domain_id,z.name,z.dnssec_enabled,z.ds_records,z.status,z.status_detail,d.user_id`

func scanZone(r scanner) (*DNSZone, error) {
	var z DNSZone
	var dn int
	err := r.Scan(&z.ID, &z.DomainID, &z.Name, &dn, &z.DS, &z.Status, &z.StatusDetail, &z.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	z.DNSSEC = dn == 1
	return &z, err
}

func (s *Store) CreateZone(ctx context.Context, domainID int64, name string) (*DNSZone, error) {
	err := s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO dns_zones(domain_id,name) VALUES (?,?)`, domainID, name)
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetZoneByDomain(ctx, domainID)
}

func (s *Store) GetZone(ctx context.Context, id int64) (*DNSZone, error) {
	return scanZone(s.DB.QueryRowContext(ctx, `SELECT `+zoneCols+` FROM dns_zones z JOIN domains d ON d.id=z.domain_id WHERE z.id=?`, id))
}

func (s *Store) GetZoneByDomain(ctx context.Context, domainID int64) (*DNSZone, error) {
	return scanZone(s.DB.QueryRowContext(ctx, `SELECT `+zoneCols+` FROM dns_zones z JOIN domains d ON d.id=z.domain_id WHERE z.domain_id=?`, domainID))
}

func (s *Store) ListZones(ctx context.Context, userID int64) ([]*DNSZone, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+zoneCols+` FROM dns_zones z JOIN domains d ON d.id=z.domain_id WHERE d.user_id=? ORDER BY z.name`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*DNSZone
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// ListAllZones returns the zones of every account.
func (s *Store) ListAllZones(ctx context.Context) ([]*DNSZone, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+zoneCols+` FROM dns_zones z JOIN domains d ON d.id=z.domain_id ORDER BY z.name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*DNSZone
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

func (s *Store) DeleteZone(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM dns_zones WHERE id=?`, id)
}

func (s *Store) SetZoneState(ctx context.Context, id int64, status string, detail *string, dnssec *bool, ds *string) {
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE dns_zones SET status=?, status_detail=? WHERE id=?`, status, detail, id); err != nil {
			return err
		}
		if dnssec != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE dns_zones SET dnssec_enabled=?, ds_records=? WHERE id=?`, b2i(*dnssec), ds, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) SetZoneDNSSEC(ctx context.Context, id int64, on bool) error {
	return s.deleteRow(ctx, `UPDATE dns_zones SET dnssec_enabled=?, ds_records=CASE WHEN ?=1 THEN ds_records ELSE NULL END WHERE id=?`, b2i(on), b2i(on), id)
}

type DNSRecord struct {
	ID        int64   `json:"id"`
	ZoneID    int64   `json:"zone_id"`
	Name      string  `json:"name"` // relative: "@", "www"
	Type      string  `json:"type"`
	Content   string  `json:"content"`
	TTL       int     `json:"ttl"`
	ManagedBy string  `json:"managed_by"` // user | system
	SystemTag *string `json:"system_tag"`
}

func (s *Store) ListRecords(ctx context.Context, zoneID int64) ([]*DNSRecord, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,zone_id,name,type,content,ttl,managed_by,system_tag FROM dns_records WHERE zone_id=? ORDER BY name,type,id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*DNSRecord
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.ID, &r.ZoneID, &r.Name, &r.Type, &r.Content, &r.TTL, &r.ManagedBy, &r.SystemTag); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

func (s *Store) GetRecord(ctx context.Context, zoneID, id int64) (*DNSRecord, error) {
	var r DNSRecord
	err := s.DB.QueryRowContext(ctx, `SELECT id,zone_id,name,type,content,ttl,managed_by,system_tag FROM dns_records WHERE id=? AND zone_id=?`, id, zoneID).
		Scan(&r.ID, &r.ZoneID, &r.Name, &r.Type, &r.Content, &r.TTL, &r.ManagedBy, &r.SystemTag)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &r, err
}

func (s *Store) AddRecord(ctx context.Context, r DNSRecord) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO dns_records(zone_id,name,type,content,ttl,managed_by,system_tag) VALUES (?,?,?,?,?,?,?)`,
			r.ZoneID, r.Name, r.Type, r.Content, r.TTL, r.ManagedBy, r.SystemTag)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *Store) UpdateRecord(ctx context.Context, r DNSRecord) error {
	return s.deleteRow(ctx, `UPDATE dns_records SET name=?,type=?,content=?,ttl=? WHERE id=? AND zone_id=? AND managed_by='user'`, r.Name, r.Type, r.Content, r.TTL, r.ID, r.ZoneID)
}

func (s *Store) DeleteRecord(ctx context.Context, zoneID, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM dns_records WHERE id=? AND zone_id=?`, id, zoneID)
}

func (s *Store) DeleteRecordsByTag(ctx context.Context, zoneID int64, tag string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM dns_records WHERE zone_id=? AND system_tag=?`, zoneID, tag)
		return err
	})
}

// DefaultTemplate returns the records of the default zone template, creating it (owned by the first
// administrator) on first use.
func (s *Store) DefaultTemplate(ctx context.Context) (int64, []DNSRecord, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT id FROM dns_templates WHERE is_default=1 ORDER BY id LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.Write(ctx, func(tx *sql.Tx) error {
			var owner int64
			if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1`).Scan(&owner); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO dns_templates(owner_id,name,is_default) VALUES (?,?,1)`, owner, "Default")
			if err != nil {
				return err
			}
			id, _ = res.LastInsertId()
			for _, r := range [][4]string{{"@", "A", "{ip}", "3600"}, {"@", "AAAA", "{ip6}", "3600"}, {"www", "CNAME", "{domain}", "3600"},
				{"mail", "A", "{ip}", "3600"}, {"@", "MX", "10 mail.{domain}", "3600"}, {"@", "TXT", "v=spf1 a mx ~all", "3600"}} {
				if _, err := tx.ExecContext(ctx, `INSERT INTO dns_template_records(template_id,name,type,content,ttl) VALUES (?,?,?,?,?)`, id, r[0], r[1], r[2], r[3]); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT name,type,content,ttl FROM dns_template_records WHERE template_id=? ORDER BY id`, id)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []DNSRecord
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.Name, &r.Type, &r.Content, &r.TTL); err != nil {
			return 0, nil, err
		}
		out = append(out, r)
	}
	return id, out, rows.Err()
}

func (s *Store) SetTemplateRecords(ctx context.Context, templateID int64, recs []DNSRecord) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM dns_template_records WHERE template_id=?`, templateID); err != nil {
			return err
		}
		for _, r := range recs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO dns_template_records(template_id,name,type,content,ttl) VALUES (?,?,?,?,?)`, templateID, r.Name, r.Type, r.Content, r.TTL); err != nil {
				return err
			}
		}
		return nil
	})
}

type ClusterNode struct {
	ID       int64  `json:"id"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Enabled  bool   `json:"enabled"`
}

func (s *Store) ListClusterNodes(ctx context.Context) ([]*ClusterNode, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,hostname,address,enabled FROM dns_cluster_nodes ORDER BY hostname`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []*ClusterNode{}
	for rows.Next() {
		var n ClusterNode
		var en int
		if err := rows.Scan(&n.ID, &n.Hostname, &n.Address, &en); err != nil {
			return nil, err
		}
		n.Enabled = en == 1
		out = append(out, &n)
	}
	return out, rows.Err()
}

func (s *Store) AddClusterNode(ctx context.Context, host, addr string) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO dns_cluster_nodes(hostname,address,role) VALUES (?,?,'secondary')`, host, addr)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *Store) DeleteClusterNode(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM dns_cluster_nodes WHERE id=?`, id)
}

// ---------------------------------------------------------------- FTP / SSH

type FTPAccount struct {
	ID           int64  `json:"id"`
	UserID       int64  `json:"user_id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	HomeSubdir   string `json:"home_subdir"`
	QuotaMB      int    `json:"quota_mb"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
}

const ftpCols = `id,user_id,username,password_hash,home_subdir,quota_mb,status,created_at`

func scanFTP(r scanner) (*FTPAccount, error) {
	var a FTPAccount
	err := r.Scan(&a.ID, &a.UserID, &a.Username, &a.PasswordHash, &a.HomeSubdir, &a.QuotaMB, &a.Status, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

func (s *Store) CreateFTP(ctx context.Context, a FTPAccount) (*FTPAccount, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO ftp_accounts(user_id,username,password_hash,home_subdir,quota_mb) VALUES (?,?,?,?,?)`,
			a.UserID, a.Username, a.PasswordHash, a.HomeSubdir, a.QuotaMB)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetFTP(ctx, id)
}

func (s *Store) GetFTP(ctx context.Context, id int64) (*FTPAccount, error) {
	return scanFTP(s.DB.QueryRowContext(ctx, `SELECT `+ftpCols+` FROM ftp_accounts WHERE id=?`, id))
}

func (s *Store) ListFTP(ctx context.Context, userID int64) ([]*FTPAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ftpCols+` FROM ftp_accounts WHERE user_id=? ORDER BY username`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*FTPAccount
	for rows.Next() {
		a, err := scanFTP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveFTP(ctx context.Context, a *FTPAccount) error {
	return s.deleteRow(ctx, `UPDATE ftp_accounts SET password_hash=?,home_subdir=?,quota_mb=?,status=? WHERE id=?`, a.PasswordHash, a.HomeSubdir, a.QuotaMB, a.Status, a.ID)
}

func (s *Store) DeleteFTP(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM ftp_accounts WHERE id=?`, id)
}

type SSHKey struct {
	ID          int64  `json:"id"`
	UserID      int64  `json:"user_id"`
	Label       string `json:"label"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	Authorized  bool   `json:"authorized"`
	CreatedAt   string `json:"created_at"`
}

func (s *Store) ListSSHKeys(ctx context.Context, userID int64) ([]*SSHKey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,label,public_key,fingerprint,authorized,created_at FROM ssh_keys WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []*SSHKey{}
	for rows.Next() {
		var k SSHKey
		var au int
		if err := rows.Scan(&k.ID, &k.UserID, &k.Label, &k.PublicKey, &k.Fingerprint, &au, &k.CreatedAt); err != nil {
			return nil, err
		}
		k.Authorized = au == 1
		out = append(out, &k)
	}
	return out, rows.Err()
}

func (s *Store) AddSSHKey(ctx context.Context, k SSHKey) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO ssh_keys(user_id,label,public_key,fingerprint,authorized) VALUES (?,?,?,?,?)`,
			k.UserID, k.Label, k.PublicKey, k.Fingerprint, b2i(k.Authorized))
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *Store) SetSSHKeyAuthorized(ctx context.Context, userID, id int64, on bool) error {
	return s.deleteRow(ctx, `UPDATE ssh_keys SET authorized=? WHERE id=? AND user_id=?`, b2i(on), id, userID)
}

func (s *Store) DeleteSSHKey(ctx context.Context, userID, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM ssh_keys WHERE id=? AND user_id=?`, id, userID)
}

func (s *Store) SetShellAccess(ctx context.Context, userID int64, mode string) error {
	return s.deleteRow(ctx, `UPDATE users SET shell_access=?, updated_at=? WHERE id=?`, mode, Now(), userID)
}

func (s *Store) CountRows(ctx context.Context, table string, userID int64) (int, error) {
	switch table {
	case "db_databases", "db_users", "ftp_accounts", "ssh_keys", "mailboxes":
	default:
		return 0, errors.New("unsupported table")
	}
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE user_id=?`, userID).Scan(&n)
	return n, err
}
