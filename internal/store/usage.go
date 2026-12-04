package store

import (
	"context"
	"database/sql"
	"errors"
)

// DiskUsage is the latest measurement of an account. MeasuredAt is "" before the first one.
type DiskUsage struct {
	FilesBytes, MailBytes, DBBytes, Inodes int64
	MeasuredAt                             string
}

// DayBytes is the web traffic of one UTC day.
type DayBytes struct {
	Day   string `json:"day"`
	Bytes int64  `json:"bytes"`
}

// LogCount is new traffic of one domain together with the position it was read up to.
type LogCount struct {
	Domain, Head string
	Offset       int64
	Days         map[string]int64
}

// SaveDiskUsage records a measurement under the given day.
func (s *Store) SaveDiskUsage(ctx context.Context, userID int64, day string, d DiskUsage) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO resource_usage(user_id,day,disk_mb,inodes,files_bytes,mail_bytes,db_bytes,measured_at)
			VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(user_id,day) DO UPDATE SET disk_mb=excluded.disk_mb, inodes=excluded.inodes,
			files_bytes=excluded.files_bytes, mail_bytes=excluded.mail_bytes, db_bytes=excluded.db_bytes, measured_at=excluded.measured_at`,
			userID, day, (d.FilesBytes+d.DBBytes)>>20, d.Inodes, d.FilesBytes, d.MailBytes, d.DBBytes, d.MeasuredAt)
		return err
	})
}

// SaveTraffic adds counted traffic and moves the log positions in one transaction, so that
// nothing is counted twice or lost.
func (s *Store) SaveTraffic(ctx context.Context, userID int64, logs []LogCount) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		for _, l := range logs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO usage_log_cursors(domain,head,offset) VALUES (?,?,?)
				ON CONFLICT(domain) DO UPDATE SET head=excluded.head, offset=excluded.offset`, l.Domain, l.Head, l.Offset); err != nil {
				return err
			}
			for day, n := range l.Days {
				if _, err := tx.ExecContext(ctx, `INSERT INTO resource_usage(user_id,day,bandwidth_bytes,bandwidth_mb) VALUES (?,?,?,?)
					ON CONFLICT(user_id,day) DO UPDATE SET bandwidth_bytes=bandwidth_bytes+excluded.bandwidth_bytes,
					bandwidth_mb=(bandwidth_bytes+excluded.bandwidth_bytes)>>20`, userID, day, n, n>>20); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// LogCursor returns how far a domain's access log has been counted (zero values if never).
func (s *Store) LogCursor(ctx context.Context, domain string) (head string, offset int64, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT head,offset FROM usage_log_cursors WHERE domain=?`, domain).Scan(&head, &offset)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return head, offset, err
}

// LatestDiskUsage returns the newest measurement of an account.
func (s *Store) LatestDiskUsage(ctx context.Context, userID int64) (DiskUsage, error) {
	var d DiskUsage
	err := s.DB.QueryRowContext(ctx, `SELECT files_bytes,mail_bytes,db_bytes,inodes,measured_at FROM resource_usage
		WHERE user_id=? AND measured_at IS NOT NULL ORDER BY day DESC LIMIT 1`, userID).
		Scan(&d.FilesBytes, &d.MailBytes, &d.DBBytes, &d.Inodes, &d.MeasuredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DiskUsage{}, nil
	}
	return d, err
}

// Traffic returns the days with web traffic in a month ("2006-01").
func (s *Store) Traffic(ctx context.Context, userID int64, month string) ([]DayBytes, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT day,bandwidth_bytes FROM resource_usage
		WHERE user_id=? AND day>=? AND day<=? AND bandwidth_bytes>0 ORDER BY day`, userID, month+"-01", month+"-31")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []DayBytes{}
	for rows.Next() {
		var d DayBytes
		if err := rows.Scan(&d.Day, &d.Bytes); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
