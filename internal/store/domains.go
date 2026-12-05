package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

type Domain struct {
	ID                int64   `json:"id"`
	UserID            int64   `json:"user_id"`
	Name              string  `json:"name"`
	Type              string  `json:"type"` // primary | addon | subdomain | alias
	ParentID          *int64  `json:"parent_id"`
	DocRoot           string  `json:"docroot"`
	PHPVersion        *string `json:"php_version"`
	ForceHTTPS        bool    `json:"force_https"`
	WWWMode           string  `json:"www_mode"`
	HotlinkEnabled    bool    `json:"hotlink_enabled"`
	HotlinkAllowed    string  `json:"hotlink_allowed"`    // JSON array of hosts
	HotlinkExtensions string  `json:"hotlink_extensions"` // comma separated
	WAFEnabled        bool    `json:"waf_enabled"`        // checked by the web firewall (ModSecurity)
	Status            string  `json:"status"`
	StatusDetail      *string `json:"status_detail"`
	CreatedAt         string  `json:"created_at"`
}

const domainCols = `id,user_id,name,type,parent_id,docroot,php_version,force_https,www_mode,hotlink_enabled,hotlink_allowed,
 hotlink_extensions,status,status_detail,created_at,waf_off`

func scanDomain(r scanner) (*Domain, error) {
	var d Domain
	var fh, hl, wafOff int
	err := r.Scan(&d.ID, &d.UserID, &d.Name, &d.Type, &d.ParentID, &d.DocRoot, &d.PHPVersion, &fh, &d.WWWMode, &hl,
		&d.HotlinkAllowed, &d.HotlinkExtensions, &d.Status, &d.StatusDetail, &d.CreatedAt, &wafOff)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	d.ForceHTTPS, d.HotlinkEnabled, d.WAFEnabled = fh == 1, hl == 1, wafOff == 0
	return &d, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) CreateDomain(ctx context.Context, d Domain) (*Domain, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO domains(user_id,name,type,parent_id,docroot,php_version,force_https,www_mode,status)
			VALUES (?,?,?,?,?,?,?,?,?)`, d.UserID, d.Name, d.Type, d.ParentID, d.DocRoot, d.PHPVersion, b2i(d.ForceHTTPS), d.WWWMode, "pending")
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
	return s.GetDomain(ctx, id)
}

func (s *Store) GetDomain(ctx context.Context, id int64) (*Domain, error) {
	return scanDomain(s.DB.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE id=?`, id))
}

func (s *Store) GetDomainByName(ctx context.Context, name string) (*Domain, error) {
	return scanDomain(s.DB.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE name=?`, name))
}

func (s *Store) ListDomains(ctx context.Context, userID int64) ([]*Domain, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+domainCols+` FROM domains WHERE user_id=? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListChildren returns domains whose parent is id, optionally filtered by type.
func (s *Store) ListChildren(ctx context.Context, id int64, types ...string) ([]*Domain, error) {
	q := `SELECT ` + domainCols + ` FROM domains WHERE parent_id=?`
	args := []any{id}
	if len(types) > 0 {
		q += ` AND type IN (` + strings.TrimSuffix(strings.Repeat("?,", len(types)), ",") + `)`
		for _, t := range types {
			args = append(args, t)
		}
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CountDomains counts a user's domains of the given types.
func (s *Store) CountDomains(ctx context.Context, userID int64, types ...string) (int, error) {
	q := `SELECT count(*) FROM domains WHERE user_id=?`
	args := []any{userID}
	if len(types) > 0 {
		q += ` AND type IN (` + strings.TrimSuffix(strings.Repeat("?,", len(types)), ",") + `)`
		for _, t := range types {
			args = append(args, t)
		}
	}
	var n int
	err := s.DB.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// PHPVersionInUse reports whether any of the user's domains (other than exceptID) uses the version.
func (s *Store) PHPVersionInUse(ctx context.Context, userID int64, version string, exceptID int64) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM domains WHERE user_id=? AND php_version=? AND id<>?`, userID, version, exceptID).Scan(&n)
	return n > 0, err
}

// SaveDomain persists the mutable fields.
func (s *Store) SaveDomain(ctx context.Context, d *Domain) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE domains SET docroot=?,php_version=?,force_https=?,www_mode=?,hotlink_enabled=?,hotlink_allowed=?,
			hotlink_extensions=?,status=?,status_detail=?,waf_off=? WHERE id=?`, d.DocRoot, d.PHPVersion, b2i(d.ForceHTTPS), d.WWWMode,
			b2i(d.HotlinkEnabled), d.HotlinkAllowed, d.HotlinkExtensions, d.Status, d.StatusDetail, b2i(!d.WAFEnabled), d.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) SetDomainStatus(ctx context.Context, id int64, status string, detail *string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE domains SET status=?,status_detail=? WHERE id=?`, status, detail, id)
		return err
	})
}

// DeleteDomain removes the domain; children (subdomains/aliases) and all dependent rows cascade.
func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- redirects ----

type Redirect struct {
	ID         int64  `json:"id"`
	DomainID   int64  `json:"domain_id"`
	SourcePath string `json:"source_path"`
	TargetURL  string `json:"target_url"`
	Code       int    `json:"code"`
	KeepPath   bool   `json:"keep_path"`
}

func (s *Store) ListRedirects(ctx context.Context, domainID int64) ([]*Redirect, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,domain_id,source_path,target_url,code,keep_path FROM domain_redirects WHERE domain_id=? ORDER BY source_path`, domainID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Redirect
	for rows.Next() {
		var r Redirect
		var kp int
		if err := rows.Scan(&r.ID, &r.DomainID, &r.SourcePath, &r.TargetURL, &r.Code, &kp); err != nil {
			return nil, err
		}
		r.KeepPath = kp == 1
		out = append(out, &r)
	}
	return out, rows.Err()
}

func (s *Store) AddRedirect(ctx context.Context, r Redirect) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO domain_redirects(domain_id,source_path,target_url,code,keep_path) VALUES (?,?,?,?,?)`,
			r.DomainID, r.SourcePath, r.TargetURL, r.Code, b2i(r.KeepPath))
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

func (s *Store) DeleteRedirect(ctx context.Context, domainID, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM domain_redirects WHERE id=? AND domain_id=?`, id, domainID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- PHP settings ----

func (s *Store) GetPHPSettings(ctx context.Context, domainID int64) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key,value FROM domain_php_settings WHERE domain_id=?`, domainID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *Store) SetPHPSettings(ctx context.Context, domainID int64, m map[string]string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM domain_php_settings WHERE domain_id=?`, domainID); err != nil {
			return err
		}
		for k, v := range m {
			if _, err := tx.ExecContext(ctx, `INSERT INTO domain_php_settings(domain_id,key,value) VALUES (?,?,?)`, domainID, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- error pages ----

type ErrorPage struct {
	Code int    `json:"code"`
	Path string `json:"path"`
}

func (s *Store) ListErrorPages(ctx context.Context, domainID int64) ([]ErrorPage, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT code,path FROM domain_error_pages WHERE domain_id=? ORDER BY code`, domainID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ErrorPage
	for rows.Next() {
		var e ErrorPage
		if err := rows.Scan(&e.Code, &e.Path); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) SetErrorPage(ctx context.Context, domainID int64, code int, path string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domain_error_pages(domain_id,code,path) VALUES (?,?,?)
			ON CONFLICT(domain_id,code) DO UPDATE SET path=excluded.path`, domainID, code, path)
		return err
	})
}

func (s *Store) DeleteErrorPage(ctx context.Context, domainID int64, code int) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM domain_error_pages WHERE domain_id=? AND code=?`, domainID, code)
		return err
	})
}

// ---- protected directories ----

type ProtectedUser struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
}

type ProtectedDir struct {
	ID       int64           `json:"id"`
	DomainID int64           `json:"domain_id"`
	Path     string          `json:"path"`
	Realm    string          `json:"realm"`
	Users    []ProtectedUser `json:"users"`
}

func (s *Store) ListProtectedDirs(ctx context.Context, domainID int64) ([]*ProtectedDir, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,domain_id,path,realm FROM protected_dirs WHERE domain_id=? ORDER BY path`, domainID)
	if err != nil {
		return nil, err
	}
	var dirs []*ProtectedDir
	for rows.Next() {
		var d ProtectedDir
		if err := rows.Scan(&d.ID, &d.DomainID, &d.Path, &d.Realm); err != nil {
			_ = rows.Close()
			return nil, err
		}
		d.Users = []ProtectedUser{}
		dirs = append(dirs, &d)
	}
	_ = rows.Close()
	for _, d := range dirs {
		ur, err := s.DB.QueryContext(ctx, `SELECT id,username,password_hash FROM protected_dir_users WHERE protected_dir_id=? ORDER BY username`, d.ID)
		if err != nil {
			return nil, err
		}
		for ur.Next() {
			var u ProtectedUser
			if err := ur.Scan(&u.ID, &u.Username, &u.PasswordHash); err != nil {
				_ = ur.Close()
				return nil, err
			}
			d.Users = append(d.Users, u)
		}
		_ = ur.Close()
	}
	return dirs, nil
}

func (s *Store) AddProtectedDir(ctx context.Context, domainID int64, path, realm string) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO protected_dirs(domain_id,path,realm) VALUES (?,?,?)`, domainID, path, realm)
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

func (s *Store) DeleteProtectedDir(ctx context.Context, domainID, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM protected_dirs WHERE id=? AND domain_id=?`, id, domainID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) AddProtectedUser(ctx context.Context, domainID, dirID int64, username, hash string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM protected_dirs WHERE id=? AND domain_id=?`, dirID, domainID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO protected_dir_users(protected_dir_id,username,password_hash) VALUES (?,?,?)
			ON CONFLICT(protected_dir_id,username) DO UPDATE SET password_hash=excluded.password_hash`, dirID, username, hash)
		return err
	})
}

func (s *Store) DeleteProtectedUser(ctx context.Context, domainID, dirID, userID int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM protected_dir_users WHERE id=? AND protected_dir_id IN
			(SELECT id FROM protected_dirs WHERE id=? AND domain_id=?)`, userID, dirID, domainID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- certificates ----

type Certificate struct {
	ID        int64   `json:"id"`
	DomainID  int64   `json:"domain_id"`
	Type      string  `json:"type"` // letsencrypt | custom | selfsigned
	Challenge *string `json:"challenge"`
	SANs      string  `json:"sans"` // JSON array
	CertPEM   string  `json:"-"`
	KeyEnc    []byte  `json:"-"`
	NotBefore string  `json:"not_before"`
	NotAfter  string  `json:"not_after"`
	AutoRenew bool    `json:"auto_renew"`
	Wildcard  bool    `json:"wildcard"`
	Status    string  `json:"status"`
	LastError *string `json:"last_error"`
	CreatedAt string  `json:"created_at"`
}

const certCols = `id,domain_id,type,challenge,sans,cert_pem,key_enc,not_before,not_after,auto_renew,status,last_error,created_at,is_wildcard`

func scanCert(r scanner) (*Certificate, error) {
	var c Certificate
	var ar, wc int
	err := r.Scan(&c.ID, &c.DomainID, &c.Type, &c.Challenge, &c.SANs, &c.CertPEM, &c.KeyEnc, &c.NotBefore, &c.NotAfter, &ar, &c.Status, &c.LastError, &c.CreatedAt, &wc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	c.AutoRenew, c.Wildcard = ar == 1, wc == 1
	return &c, err
}

func (s *Store) GetCertificate(ctx context.Context, domainID int64) (*Certificate, error) {
	return scanCert(s.DB.QueryRowContext(ctx, `SELECT `+certCols+` FROM certificates WHERE domain_id=? ORDER BY id DESC LIMIT 1`, domainID))
}

// ReplaceCertificate stores the single certificate of a domain (older rows are deleted).
func (s *Store) ReplaceCertificate(ctx context.Context, c Certificate) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE domain_id=?`, c.DomainID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO certificates(domain_id,type,challenge,sans,cert_pem,key_enc,not_before,not_after,auto_renew,status,is_wildcard)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, c.DomainID, c.Type, c.Challenge, c.SANs, c.CertPEM, c.KeyEnc, c.NotBefore, c.NotAfter, b2i(c.AutoRenew), "active", b2i(c.Wildcard))
		return err
	})
}

func (s *Store) DeleteCertificate(ctx context.Context, domainID int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE domain_id=?`, domainID)
		return err
	})
}

func (s *Store) SetCertificateError(ctx context.Context, id int64, msg string) {
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE certificates SET last_error=? WHERE id=?`, msg, id)
		return err
	})
}

// ListRenewable returns auto-renewing Let's Encrypt certificates expiring before the cutoff.
func (s *Store) ListRenewable(ctx context.Context, before string) ([]*Certificate, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+certCols+` FROM certificates WHERE type='letsencrypt' AND auto_renew=1 AND not_after < ? ORDER BY not_after`, before)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- ACME accounts and settings ----

type ACMEAccount struct {
	ID           int64
	DirectoryURL string
	Email        string
	KeyEnc       []byte
	Registration string
}

func (s *Store) GetACMEAccount(ctx context.Context, dir, email string) (*ACMEAccount, error) {
	var a ACMEAccount
	err := s.DB.QueryRowContext(ctx, `SELECT id,directory_url,email,key_enc,registration FROM acme_accounts WHERE directory_url=? AND email=?`, dir, email).
		Scan(&a.ID, &a.DirectoryURL, &a.Email, &a.KeyEnc, &a.Registration)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

func (s *Store) CreateACMEAccount(ctx context.Context, a ACMEAccount) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO acme_accounts(directory_url,email,key_enc,registration) VALUES (?,?,?,?)`,
			a.DirectoryURL, a.Email, a.KeyEnc, a.Registration)
		return err
	})
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value,updated_at) VALUES (?,?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, value, Now())
		return err
	})
}
