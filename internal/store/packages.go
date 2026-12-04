package store

import (
	"context"
	"database/sql"
	"errors"
)

type Package struct {
	ID             int64  `json:"id"`
	OwnerID        int64  `json:"owner_id"`
	Name           string `json:"name"`
	DiskMB         int64  `json:"disk_mb"`
	BandwidthMB    int64  `json:"bandwidth_mb"`
	Inodes         int64  `json:"inodes"`
	MaxDomains     int64  `json:"max_domains"`
	MaxSubdomains  int64  `json:"max_subdomains"`
	MaxAliases     int64  `json:"max_aliases"`
	MaxDatabases   int64  `json:"max_databases"`
	MaxMailboxes   int64  `json:"max_mailboxes"`
	MaxForwarders  int64  `json:"max_forwarders"`
	MaxFTP         int64  `json:"max_ftp"`
	MaxCron        int64  `json:"max_cron"`
	MaxApps        int64  `json:"max_apps"`
	CPUPercent     int64  `json:"cpu_percent"`
	MemoryMB       int64  `json:"memory_mb"`
	MaxProcesses   int64  `json:"max_processes"`
	IOWeight       int64  `json:"io_weight"`
	PHPMaxChildren int64  `json:"php_max_children"`
	MailPerHour    int64  `json:"mail_send_per_hour"`
	Isolation      string `json:"isolation"`
	AllowShell     bool   `json:"allow_shell"`
	CreatedAt      string `json:"created_at"`
}

const pkgCols = `id, owner_id, name, disk_mb, bandwidth_mb, inodes, max_domains, max_subdomains, max_aliases,
 max_databases, max_mailboxes, max_forwarders, max_ftp, max_cron, max_apps, cpu_percent, memory_mb, max_processes,
 io_weight, php_max_children, mail_send_per_hour, isolation, allow_shell, created_at`

func (p *Package) ptrs() []any {
	return []any{&p.ID, &p.OwnerID, &p.Name, &p.DiskMB, &p.BandwidthMB, &p.Inodes, &p.MaxDomains, &p.MaxSubdomains,
		&p.MaxAliases, &p.MaxDatabases, &p.MaxMailboxes, &p.MaxForwarders, &p.MaxFTP, &p.MaxCron, &p.MaxApps,
		&p.CPUPercent, &p.MemoryMB, &p.MaxProcesses, &p.IOWeight, &p.PHPMaxChildren, &p.MailPerHour, &p.Isolation,
		new(int), &p.CreatedAt}
}

func scanPackage(r scanner) (*Package, error) {
	var p Package
	var shell int
	ptrs := p.ptrs()
	ptrs[len(ptrs)-2] = &shell
	err := r.Scan(ptrs...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	p.AllowShell = shell == 1
	return &p, err
}

// DefaultPackage returns a package prefilled with schema defaults.
func DefaultPackage(owner int64, name string) Package {
	return Package{OwnerID: owner, Name: name, DiskMB: 1024, BandwidthMB: 10240, Inodes: 200000, MaxDomains: 1,
		MaxSubdomains: 10, MaxAliases: 5, MaxDatabases: 5, MaxMailboxes: 10, MaxForwarders: 10, MaxFTP: 5, MaxCron: 5,
		MaxApps: 2, CPUPercent: 100, MemoryMB: 1024, MaxProcesses: 200, IOWeight: 100, PHPMaxChildren: 8,
		MailPerHour: 200, Isolation: "shared"}
}

const pkgWriteCols = `owner_id,name,disk_mb,bandwidth_mb,inodes,max_domains,max_subdomains,max_aliases,max_databases,
 max_mailboxes,max_forwarders,max_ftp,max_cron,max_apps,cpu_percent,memory_mb,max_processes,io_weight,php_max_children,
 mail_send_per_hour,isolation,allow_shell`

func (p *Package) writeArgs() []any {
	shell := 0
	if p.AllowShell {
		shell = 1
	}
	return []any{p.OwnerID, p.Name, p.DiskMB, p.BandwidthMB, p.Inodes, p.MaxDomains, p.MaxSubdomains, p.MaxAliases,
		p.MaxDatabases, p.MaxMailboxes, p.MaxForwarders, p.MaxFTP, p.MaxCron, p.MaxApps, p.CPUPercent, p.MemoryMB,
		p.MaxProcesses, p.IOWeight, p.PHPMaxChildren, p.MailPerHour, p.Isolation, shell}
}

func (s *Store) CreatePackage(ctx context.Context, p Package) (*Package, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO packages(`+pkgWriteCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.writeArgs()...)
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
	return s.GetPackage(ctx, id)
}

func (s *Store) UpdatePackage(ctx context.Context, id int64, p Package) (*Package, error) {
	args := append(p.writeArgs(), id)
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE packages SET owner_id=?,name=?,disk_mb=?,bandwidth_mb=?,inodes=?,max_domains=?,
			max_subdomains=?,max_aliases=?,max_databases=?,max_mailboxes=?,max_forwarders=?,max_ftp=?,max_cron=?,max_apps=?,
			cpu_percent=?,memory_mb=?,max_processes=?,io_weight=?,php_max_children=?,mail_send_per_hour=?,isolation=?,allow_shell=?
			WHERE id=?`, args...)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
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
	return s.GetPackage(ctx, id)
}

func (s *Store) GetPackage(ctx context.Context, id int64) (*Package, error) {
	return scanPackage(s.DB.QueryRowContext(ctx, `SELECT `+pkgCols+` FROM packages WHERE id=?`, id))
}

// ListPackages: admin sees all; others see only packages they own.
func (s *Store) ListPackages(ctx context.Context, viewer *User) ([]*Package, error) {
	var rows *sql.Rows
	var err error
	if viewer.Role == "admin" {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+pkgCols+` FROM packages ORDER BY id`)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+pkgCols+` FROM packages WHERE owner_id=? ORDER BY id`, viewer.ID)
	}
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

// DeletePackage fails with ErrConflict while accounts still use it.
func (s *Store) DeletePackage(ctx context.Context, id int64) error {
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE id=?`, id)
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
