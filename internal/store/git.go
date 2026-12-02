package store

import (
	"context"
	"database/sql"
	"errors"
)

// GitDeploy checks a repository branch out into a folder of an account.
type GitDeploy struct {
	ID         int64   `json:"id"`
	UserID     int64   `json:"user_id"`
	Repo       string  `json:"repo"`
	Branch     string  `json:"branch"`
	Dir        string  `json:"dir"`
	AutoDeploy bool    `json:"auto_deploy"`
	PublicKey  string  `json:"public_key"`
	KeyEnc     []byte  `json:"-"`
	SecretEnc  []byte  `json:"-"`
	Status     string  `json:"status"` // never | running | ok | failed
	Commit     string  `json:"commit"`
	Output     string  `json:"output"`
	DeployedAt *string `json:"deployed_at"`
}

const gitCols = `id, user_id, repo, branch, dir, auto_deploy, public_key, key_enc, secret_enc, status, commit_info, output, deployed_at`

func scanGit(r scanner) (*GitDeploy, error) {
	var g GitDeploy
	err := r.Scan(&g.ID, &g.UserID, &g.Repo, &g.Branch, &g.Dir, &g.AutoDeploy, &g.PublicKey, &g.KeyEnc, &g.SecretEnc, &g.Status, &g.Commit, &g.Output, &g.DeployedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Store) ListGitDeploys(ctx context.Context, userID int64) ([]*GitDeploy, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+gitCols+` FROM git_deploys WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*GitDeploy
	for rows.Next() {
		g, err := scanGit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetGitDeploy(ctx context.Context, id int64) (*GitDeploy, error) {
	return scanGit(s.DB.QueryRowContext(ctx, `SELECT `+gitCols+` FROM git_deploys WHERE id=?`, id))
}

func (s *Store) CreateGitDeploy(ctx context.Context, g GitDeploy) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO git_deploys(user_id,repo,branch,dir,auto_deploy,public_key,key_enc,secret_enc) VALUES (?,?,?,?,?,?,?,?)`,
			g.UserID, g.Repo, g.Branch, g.Dir, b2i(g.AutoDeploy), g.PublicKey, g.KeyEnc, g.SecretEnc)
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

func (s *Store) SetGitOptions(ctx context.Context, id int64, branch string, auto bool) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE git_deploys SET branch=?, auto_deploy=? WHERE id=?`, branch, b2i(auto), id)
		return err
	})
}

// SetGitResult records the state of the latest deployment; an empty commit keeps the previous one.
func (s *Store) SetGitResult(ctx context.Context, id int64, status, commit, output string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE git_deploys SET status=?, commit_info=CASE WHEN ?='' THEN commit_info ELSE ? END, output=?, deployed_at=? WHERE id=?`,
			status, commit, commit, output, Now(), id)
		return err
	})
}

func (s *Store) DeleteGitDeploy(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM git_deploys WHERE id=?`, id)
		return err
	})
}
