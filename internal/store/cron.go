package store

import (
	"context"
	"database/sql"
	"errors"
)

type CronJob struct {
	ID       int64  `json:"id"`
	UserID   int64  `json:"user_id"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Enabled  bool   `json:"enabled"`
}

const cronCols = `id, user_id, schedule, command, enabled`

func scanCron(r scanner) (*CronJob, error) {
	var j CronJob
	var enabled int
	err := r.Scan(&j.ID, &j.UserID, &j.Schedule, &j.Command, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	j.Enabled = enabled == 1
	return &j, nil
}

func (s *Store) ListCron(ctx context.Context, userID int64) ([]*CronJob, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+cronCols+` FROM cron_jobs WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*CronJob
	for rows.Next() {
		j, err := scanCron(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) GetCron(ctx context.Context, id int64) (*CronJob, error) {
	return scanCron(s.DB.QueryRowContext(ctx, `SELECT `+cronCols+` FROM cron_jobs WHERE id=?`, id))
}

// SaveCron inserts a job (ID 0) or updates an existing one, and returns its id.
func (s *Store) SaveCron(ctx context.Context, j CronJob) (int64, error) {
	id := j.ID
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if j.ID != 0 {
			_, err := tx.ExecContext(ctx, `UPDATE cron_jobs SET schedule=?, command=?, enabled=? WHERE id=?`, j.Schedule, j.Command, b2i(j.Enabled), j.ID)
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO cron_jobs(user_id,schedule,command,enabled) VALUES (?,?,?,?)`, j.UserID, j.Schedule, j.Command, b2i(j.Enabled))
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *Store) DeleteCron(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM cron_jobs WHERE id=?`, id)
		return err
	})
}
