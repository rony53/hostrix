package store

import (
	"context"
	"database/sql"
	"errors"
)

// LoginLink is a pending one-time sign-in link. Only the hash of its secret is stored.
type LoginLink struct {
	TokenHash string
	UserID    int64
	CreatedBy int64
	ExpiresAt string
}

// CreateLoginLink stores a link and drops those that have expired unused.
func (s *Store) CreateLoginLink(ctx context.Context, l LoginLink) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_links WHERE expires_at < ?`, Now()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO login_links(token_hash,user_id,created_by,expires_at) VALUES (?,?,?,?)`,
			l.TokenHash, l.UserID, l.CreatedBy, l.ExpiresAt)
		return err
	})
}

// DeleteLoginLinks removes the unused links somebody made for an account and says how many of
// them still worked.
func (s *Store) DeleteLoginLinks(ctx context.Context, userID, createdBy int64) (n int64, err error) {
	err = s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM login_links WHERE user_id=? AND created_by=? AND expires_at >= ?`, userID, createdBy, Now())
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// TakeLoginLink removes the link and returns it, so it can be used once only.
func (s *Store) TakeLoginLink(ctx context.Context, tokenHash string) (*LoginLink, error) {
	l := LoginLink{TokenHash: tokenHash}
	err := s.Write(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `DELETE FROM login_links WHERE token_hash=? RETURNING user_id,created_by,expires_at`,
			tokenHash).Scan(&l.UserID, &l.CreatedBy, &l.ExpiresAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}
