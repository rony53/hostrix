package store

import (
	"context"
	"database/sql"
	"errors"
)

// ResellerLimits are the limits in force for one reseller: those of its reseller package when it
// has one, else the values stored for the reseller itself (all unlimited by default).
type ResellerLimits struct {
	UserID            int64   `json:"user_id"`
	PackageID         *int64  `json:"reseller_package_id"`
	PackageName       *string `json:"package_name"`
	MaxAccounts       int64   `json:"max_accounts"`
	MaxDiskMB         int64   `json:"max_disk_mb"`
	MaxBandwidthMB    int64   `json:"max_bandwidth_mb"`
	AllowOvercommit   bool    `json:"allow_overcommit"`
	CanManagePackages bool    `json:"can_manage_packages"`
	CanImpersonate    bool    `json:"can_impersonate"`
}

// ResellerPackage is a plan an administrator gives to resellers.
type ResellerPackage struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	MaxAccounts       int64  `json:"max_accounts"`
	MaxDiskMB         int64  `json:"max_disk_mb"`
	MaxBandwidthMB    int64  `json:"max_bandwidth_mb"`
	AllowOvercommit   bool   `json:"allow_overcommit"`
	CanManagePackages bool   `json:"can_manage_packages"`
	CanImpersonate    bool   `json:"can_impersonate"`
	Resellers         int64  `json:"resellers"` // how many resellers have this package
	CreatedAt         string `json:"created_at"`
}

// ResellerUsage is what a reseller has handed out to its customers.
type ResellerUsage struct {
	Accounts    int64 `json:"accounts"`
	Suspended   int64 `json:"suspended"`
	DiskMB      int64 `json:"disk_mb"`      // sum of the customers' package quotas
	BandwidthMB int64 `json:"bandwidth_mb"` // sum of the customers' monthly allowances
	Packages    int64 `json:"packages"`     // hosting plans the reseller owns
}

// EnsureResellerLimits creates the default (unlimited) limits row for a reseller.
func (s *Store) EnsureResellerLimits(ctx context.Context, userID int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO reseller_limits(user_id) VALUES (?)`, userID)
		return err
	})
}

func (s *Store) GetResellerLimits(ctx context.Context, userID int64) (*ResellerLimits, error) {
	var l ResellerLimits
	err := s.DB.QueryRowContext(ctx, `SELECT l.user_id, p.id, p.name,
		COALESCE(p.max_accounts, l.max_accounts), COALESCE(p.max_disk_mb, l.max_disk_mb),
		COALESCE(p.max_bandwidth_mb, l.max_bandwidth_mb), COALESCE(p.allow_overcommit, l.allow_overcommit),
		COALESCE(p.can_manage_packages, l.can_manage_packages), COALESCE(p.can_impersonate, l.can_impersonate)
		FROM reseller_limits l LEFT JOIN reseller_packages p ON p.id=l.reseller_package_id WHERE l.user_id=?`, userID).
		Scan(&l.UserID, &l.PackageID, &l.PackageName, &l.MaxAccounts, &l.MaxDiskMB, &l.MaxBandwidthMB,
			&l.AllowOvercommit, &l.CanManagePackages, &l.CanImpersonate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &l, err
}

// SetResellerPackage gives a reseller a reseller package; nil takes it away, which leaves the
// reseller with the default (unlimited) limits.
func (s *Store) SetResellerPackage(ctx context.Context, userID int64, packageID *int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO reseller_limits(user_id) VALUES (?)`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE reseller_limits SET reseller_package_id=?, max_accounts=0, max_disk_mb=0,
			max_bandwidth_mb=0, allow_overcommit=0, can_manage_packages=1, can_impersonate=1 WHERE user_id=?`, packageID, userID)
		if isFK(err) {
			return ErrNotFound
		}
		return err
	})
}

// ResellerUsage sums what the customers of a reseller have been given.
func (s *Store) ResellerUsage(ctx context.Context, resellerID int64) (*ResellerUsage, error) {
	var u ResellerUsage
	err := s.DB.QueryRowContext(ctx, `SELECT count(*), COALESCE(SUM(u.status='suspended'),0),
		COALESCE(SUM(p.disk_mb),0), COALESCE(SUM(p.bandwidth_mb),0),
		(SELECT count(*) FROM packages WHERE owner_id=?)
		FROM users u LEFT JOIN packages p ON p.id=u.package_id WHERE u.parent_id=? AND u.role='user'`, resellerID, resellerID).
		Scan(&u.Accounts, &u.Suspended, &u.DiskMB, &u.BandwidthMB, &u.Packages)
	return &u, err
}

// CountPackageUsers counts the customers of a reseller that are on one hosting package.
func (s *Store) CountPackageUsers(ctx context.Context, resellerID, packageID int64) (int64, error) {
	var n int64
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE parent_id=? AND package_id=? AND role='user'`,
		resellerID, packageID).Scan(&n)
	return n, err
}

// ListSharedPackages are the administrators' ordinary hosting plans (no shell, shared isolation):
// what a reseller that may not make its own plans hands out.
func (s *Store) ListSharedPackages(ctx context.Context) ([]*Package, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+pkgCols+` FROM packages WHERE allow_shell=0 AND isolation='shared'
		AND owner_id IN (SELECT id FROM users WHERE role='admin') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Package
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---- reseller packages ----

const rpCols = `p.id, p.name, p.max_accounts, p.max_disk_mb, p.max_bandwidth_mb, p.allow_overcommit, p.can_manage_packages,
 p.can_impersonate, (SELECT count(*) FROM reseller_limits l WHERE l.reseller_package_id=p.id), p.created_at`

func scanResellerPackage(r scanner) (*ResellerPackage, error) {
	var p ResellerPackage
	err := r.Scan(&p.ID, &p.Name, &p.MaxAccounts, &p.MaxDiskMB, &p.MaxBandwidthMB, &p.AllowOvercommit,
		&p.CanManagePackages, &p.CanImpersonate, &p.Resellers, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

func (p *ResellerPackage) writeArgs() []any {
	return []any{p.Name, p.MaxAccounts, p.MaxDiskMB, p.MaxBandwidthMB, p.AllowOvercommit, p.CanManagePackages, p.CanImpersonate}
}

func (s *Store) GetResellerPackage(ctx context.Context, id int64) (*ResellerPackage, error) {
	return scanResellerPackage(s.DB.QueryRowContext(ctx, `SELECT `+rpCols+` FROM reseller_packages p WHERE p.id=?`, id))
}

func (s *Store) ListResellerPackages(ctx context.Context) ([]*ResellerPackage, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+rpCols+` FROM reseller_packages p ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []*ResellerPackage{}
	for rows.Next() {
		p, err := scanResellerPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) CreateResellerPackage(ctx context.Context, p ResellerPackage) (*ResellerPackage, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO reseller_packages(name,max_accounts,max_disk_mb,max_bandwidth_mb,
			allow_overcommit,can_manage_packages,can_impersonate) VALUES (?,?,?,?,?,?,?)`, p.writeArgs()...)
		if isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetResellerPackage(ctx, id)
}

func (s *Store) UpdateResellerPackage(ctx context.Context, id int64, p ResellerPackage) (*ResellerPackage, error) {
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE reseller_packages SET name=?,max_accounts=?,max_disk_mb=?,max_bandwidth_mb=?,
			allow_overcommit=?,can_manage_packages=?,can_impersonate=? WHERE id=?`, append(p.writeArgs(), id)...)
		if isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetResellerPackage(ctx, id)
}

// DeleteResellerPackage fails with ErrConflict while resellers still have it.
func (s *Store) DeleteResellerPackage(ctx context.Context, id int64) error {
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM reseller_packages WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	if isFK(err) {
		return ErrConflict
	}
	return err
}
