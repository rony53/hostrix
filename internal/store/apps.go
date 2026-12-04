package store

import (
	"context"
	"database/sql"
	"errors"
)

// App is a Node.js application.
type App struct {
	ID       int64             `json:"id"`
	UserID   int64             `json:"user_id"`
	DomainID *int64            `json:"domain_id"`
	Name     string            `json:"name"`
	Dir      string            `json:"app_root"`
	Entry    string            `json:"startup_file"`
	Port     int               `json:"port"`
	Status   string            `json:"status"` // wanted state: stopped | running
	EnvEnc   map[string][]byte `json:"-"`
}

const appCols = `id, user_id, domain_id, name, app_root, startup_file, port, status`

func scanApp(r scanner) (*App, error) {
	var a App
	err := r.Scan(&a.ID, &a.UserID, &a.DomainID, &a.Name, &a.Dir, &a.Entry, &a.Port, &a.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) queryApps(ctx context.Context, where string, args ...any) ([]*App, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+appCols+` FROM apps WHERE kind='node' AND `+where+` ORDER BY id`, args...) //nolint:gosec // G202: callers pass constant conditions; values are bound parameters
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListApps(ctx context.Context, userID int64) ([]*App, error) {
	return s.queryApps(ctx, `user_id=?`, userID)
}

// AppForDomain returns the application connected to a domain, or ErrNotFound.
func (s *Store) AppForDomain(ctx context.Context, domainID int64) (*App, error) {
	apps, err := s.queryApps(ctx, `domain_id=?`, domainID)
	if err != nil {
		return nil, err
	}
	if len(apps) == 0 {
		return nil, ErrNotFound
	}
	return apps[0], nil
}

func (s *Store) GetApp(ctx context.Context, id int64) (*App, error) {
	return scanApp(s.DB.QueryRowContext(ctx, `SELECT `+appCols+` FROM apps WHERE id=? AND kind='node'`, id))
}

func (s *Store) AppEnv(ctx context.Context, appID int64) (map[string][]byte, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key, value_enc FROM app_env_vars WHERE app_id=?`, appID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]byte{}
	for rows.Next() {
		var k string
		var v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// CreateApp inserts an application, assigning the lowest free port in [minPort,maxPort].
func (s *Store) CreateApp(ctx context.Context, a App, minPort, maxPort int) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT port FROM apps ORDER BY port`)
		if err != nil {
			return err
		}
		port := minPort
		for rows.Next() {
			var used int
			if err := rows.Scan(&used); err != nil {
				_ = rows.Close()
				return err
			}
			if used == port {
				port++
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if port > maxPort {
			return errors.New("no free application port")
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO apps(user_id,domain_id,name,kind,runtime_version,app_root,startup_file,port,status)
			VALUES (?,?,?,'node','system',?,?,?,'stopped')`, a.UserID, a.DomainID, a.Name, a.Dir, a.Entry, port)
		if err != nil {
			if isUnique(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return err
		}
		return setAppEnv(ctx, tx, id, a.EnvEnc)
	})
	return id, err
}

func setAppEnv(ctx context.Context, tx *sql.Tx, id int64, env map[string][]byte) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_env_vars WHERE app_id=?`, id); err != nil {
		return err
	}
	for k, v := range env {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_env_vars(app_id,key,value_enc) VALUES (?,?,?)`, id, k, v); err != nil {
			return err
		}
	}
	return nil
}

// SaveApp updates an application; a nil EnvEnc leaves its variables as they are.
func (s *Store) SaveApp(ctx context.Context, a App) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE apps SET domain_id=?, app_root=?, startup_file=?, status=? WHERE id=?`,
			a.DomainID, a.Dir, a.Entry, a.Status, a.ID); err != nil {
			return err
		}
		if a.EnvEnc == nil {
			return nil
		}
		return setAppEnv(ctx, tx, a.ID, a.EnvEnc)
	})
}

func (s *Store) DeleteApp(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM apps WHERE id=?`, id)
		return err
	})
}
