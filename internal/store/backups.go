package store

import (
	"context"
	"database/sql"
	"errors"
)

// BackupRun is one backup of an account, kept in a folder of its home.
type BackupRun struct {
	ID         int64   `json:"id"`
	UserID     int64   `json:"user_id"`
	Kind       string  `json:"kind"`  // manual | scheduled
	Scope      string  `json:"scope"` // JSON: what was included
	Dir        string  `json:"dir"`   // relative to the home
	SizeBytes  int64   `json:"size_bytes"`
	Status     string  `json:"status"` // running | succeeded | failed
	Error      *string `json:"error"`
	StartedAt  string  `json:"started_at"`
	FinishedAt *string `json:"finished_at"`
}

const backupCols = `id, user_id, kind, scope, COALESCE(snapshot_id,''), COALESCE(size_bytes,0), status, error, started_at, finished_at`

func scanBackup(r scanner) (*BackupRun, error) {
	var b BackupRun
	err := r.Scan(&b.ID, &b.UserID, &b.Kind, &b.Scope, &b.Dir, &b.SizeBytes, &b.Status, &b.Error, &b.StartedAt, &b.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// StartBackup records a run in the "running" state.
func (s *Store) StartBackup(ctx context.Context, b BackupRun) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO backup_runs(user_id,kind,scope,snapshot_id,status,started_at) VALUES (?,?,?,?,'running',?)`,
			b.UserID, b.Kind, b.Scope, b.Dir, Now())
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// FinishBackup stores the outcome; problem is empty on success.
func (s *Store) FinishBackup(ctx context.Context, id, size int64, problem string) error {
	status, msg := "succeeded", any(nil)
	if problem != "" {
		status, msg = "failed", problem
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE backup_runs SET status=?, error=?, size_bytes=?, finished_at=? WHERE id=?`, status, msg, size, Now(), id)
		return err
	})
}

// ListBackups returns an account's runs, newest first.
func (s *Store) ListBackups(ctx context.Context, userID int64) ([]*BackupRun, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+backupCols+` FROM backup_runs WHERE user_id=? ORDER BY id DESC LIMIT 200`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*BackupRun
	for rows.Next() {
		b, err := scanBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) GetBackup(ctx context.Context, id int64) (*BackupRun, error) {
	return scanBackup(s.DB.QueryRowContext(ctx, `SELECT `+backupCols+` FROM backup_runs WHERE id=?`, id))
}

func (s *Store) DeleteBackup(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM backup_runs WHERE id=?`, id)
		return err
	})
}
