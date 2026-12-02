package store

import (
	"context"
	"database/sql"
	"errors"
)

type ResellerLimits struct {
	UserID            int64 `json:"user_id"`
	MaxAccounts       int64 `json:"max_accounts"`
	MaxDiskMB         int64 `json:"max_disk_mb"`
	MaxBandwidthMB    int64 `json:"max_bandwidth_mb"`
	AllowOvercommit   bool  `json:"allow_overcommit"`
	CanManagePackages bool  `json:"can_manage_packages"`
	CanImpersonate    bool  `json:"can_impersonate"`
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
	var oc, cm, ci int
	err := s.DB.QueryRowContext(ctx, `SELECT user_id,max_accounts,max_disk_mb,max_bandwidth_mb,allow_overcommit,can_manage_packages,can_impersonate
		FROM reseller_limits WHERE user_id=?`, userID).Scan(&l.UserID, &l.MaxAccounts, &l.MaxDiskMB, &l.MaxBandwidthMB, &oc, &cm, &ci)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	l.AllowOvercommit, l.CanManagePackages, l.CanImpersonate = oc == 1, cm == 1, ci == 1
	return &l, err
}

// DiskAllocatedMB sums the package disk quota of all customers of a reseller (for overcommit checks).
func (s *Store) DiskAllocatedMB(ctx context.Context, resellerID int64) (int64, error) {
	var n sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT SUM(p.disk_mb) FROM users u JOIN packages p ON p.id=u.package_id
		WHERE u.parent_id=? AND u.role='user'`, resellerID).Scan(&n)
	return n.Int64, err
}
