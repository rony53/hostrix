package store

import (
	"context"
	"database/sql"
	"errors"
)

type Session struct {
	IDHash         string
	UserID         int64
	ImpersonatorID *int64
	CSRFSecret     string
	IP             string
	UserAgent      string
	MFAPassed      bool
	CreatedAt      string
	LastSeenAt     string
	ExpiresAt      string
}

func (s *Store) CreateSession(ctx context.Context, x Session) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		mfa := 0
		if x.MFAPassed {
			mfa = 1
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,impersonator_id,csrf_secret,ip,user_agent,mfa_passed,expires_at)
			VALUES (?,?,?,?,?,?,?,?)`, x.IDHash, x.UserID, x.ImpersonatorID, x.CSRFSecret, x.IP, x.UserAgent, mfa, x.ExpiresAt)
		return err
	})
}

func (s *Store) GetSession(ctx context.Context, idHash string) (*Session, error) {
	var x Session
	var mfa int
	err := s.DB.QueryRowContext(ctx, `SELECT id_hash,user_id,impersonator_id,csrf_secret,ip,user_agent,mfa_passed,created_at,last_seen_at,expires_at
		FROM sessions WHERE id_hash=?`, idHash).Scan(&x.IDHash, &x.UserID, &x.ImpersonatorID, &x.CSRFSecret, &x.IP, &x.UserAgent, &mfa,
		&x.CreatedAt, &x.LastSeenAt, &x.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	x.MFAPassed = mfa == 1
	return &x, err
}

func (s *Store) TouchSession(ctx context.Context, idHash string) {
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET last_seen_at=? WHERE id_hash=?`, Now(), idHash)
		return err
	})
}

func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, idHash)
		return err
	})
}

// DeleteUserSessions revokes every session of a user (password change, suspension, deletion),
// and the unused sign-in links to the account or made by it: they can be long-lived.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_links WHERE user_id=? OR created_by=?`, userID, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
		return err
	})
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, Now())
		return err
	})
}

// ---- API tokens ----

type APIToken struct {
	ID         int64   `json:"id"`
	UserID     int64   `json:"user_id"`
	Name       string  `json:"name"`
	Prefix     string  `json:"prefix"`
	Scopes     string  `json:"scopes"` // JSON array
	ExpiresAt  *string `json:"expires_at"`
	LastUsedAt *string `json:"last_used_at"`
	CreatedAt  string  `json:"created_at"`
	TokenHash  string  `json:"-"`
	TokenEnc   []byte  `json:"-"`        // the token, encrypted by the caller; set on creation only
	CanCopy    bool    `json:"can_copy"` // false for tokens made before copies were kept
}

func (s *Store) CreateAPIToken(ctx context.Context, t APIToken) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(user_id,name,token_hash,token_prefix,scopes,expires_at,token_enc) VALUES (?,?,?,?,?,?,?)`,
			t.UserID, t.Name, t.TokenHash, t.Prefix, t.Scopes, t.ExpiresAt, t.TokenEnc)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *Store) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	var t APIToken
	err := s.DB.QueryRowContext(ctx, `SELECT id,user_id,name,token_prefix,scopes,expires_at,last_used_at,created_at,token_hash
		FROM api_tokens WHERE token_hash=?`, hash).Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &t.TokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (s *Store) TouchAPIToken(ctx context.Context, id int64) {
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, Now(), id)
		return err
	})
}

func (s *Store) ListAPITokens(ctx context.Context, userID int64) ([]*APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,name,token_prefix,scopes,expires_at,last_used_at,created_at,token_enc IS NOT NULL
		FROM api_tokens WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &t.CanCopy); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// APITokenCopy returns the hash and the encrypted copy (nil if none was kept) of a user's token.
func (s *Store) APITokenCopy(ctx context.Context, id, userID int64) (hash string, enc []byte, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT token_hash,token_enc FROM api_tokens WHERE id=? AND user_id=?`, id, userID).Scan(&hash, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return hash, enc, err
}

func (s *Store) DeleteAPIToken(ctx context.Context, id, userID int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id=? AND user_id=?`, id, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
