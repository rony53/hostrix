package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

type User struct {
	ID            int64   `json:"id"`
	Username      string  `json:"username"`
	Email         string  `json:"email"`
	PasswordHash  string  `json:"-"`
	Role          string  `json:"role"`
	ParentID      *int64  `json:"parent_id"`
	PackageID     *int64  `json:"package_id"`
	Status        string  `json:"status"`
	SuspendReason *string `json:"suspend_reason"`
	LinuxUser     *string `json:"linux_user"`
	UID           *int64  `json:"uid"`
	GID           *int64  `json:"gid"`
	ShellAccess   string  `json:"shell_access"`
	Locale        string  `json:"locale"`
	Timezone      string  `json:"timezone"`
	TOTPSecretEnc []byte  `json:"-"`
	TOTPEnabled   bool    `json:"totp_enabled"`
	TOTPLastStep  int64   `json:"-"`
	FailedLogins  int     `json:"-"`
	LockedUntil   *string `json:"-"`
	LastLoginAt   *string `json:"last_login_at"`
	CreatedAt     string  `json:"created_at"`
}

const userCols = `id, username, email, password_hash, role, parent_id, package_id, status, suspend_reason,
 linux_user, uid, gid, shell_access, locale, timezone, totp_secret_enc, totp_enabled, totp_last_step,
 failed_logins, locked_until, last_login_at, created_at`

type scanner interface{ Scan(dest ...any) error }

func scanUser(r scanner) (*User, error) {
	var u User
	var totp int
	err := r.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.ParentID, &u.PackageID, &u.Status,
		&u.SuspendReason, &u.LinuxUser, &u.UID, &u.GID, &u.ShellAccess, &u.Locale, &u.Timezone, &u.TOTPSecretEnc,
		&totp, &u.TOTPLastStep, &u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.TOTPEnabled = totp == 1
	return &u, err
}

// NewUser carries the fields for account creation. Hosting=true allocates uid/gid and a linux_user.
type NewUser struct {
	Username, Email, PasswordHash, Role string
	ParentID, PackageID                 *int64
	Hosting                             bool
}

// CreateUser inserts a user, allocating a UID atomically when Hosting is set.
func (s *Store) CreateUser(ctx context.Context, n NewUser) (*User, error) {
	var id int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var linux *string
		var uid *int64
		if n.Hosting {
			var next string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='uid.next'`).Scan(&next); err != nil {
				return err
			}
			v, err := strconv.ParseInt(next, 10, 64)
			if err != nil {
				return err
			}
			uid = &v
			linux = &n.Username
			if _, err := tx.ExecContext(ctx, `UPDATE settings SET value=?, updated_at=? WHERE key='uid.next'`,
				strconv.FormatInt(v+1, 10), Now()); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO users(username,email,password_hash,role,parent_id,package_id,linux_user,uid,gid)
			VALUES (?,?,?,?,?,?,?,?,?)`, n.Username, n.Email, n.PasswordHash, n.Role, n.ParentID, n.PackageID, linux, uid, uid)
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
	return s.GetUser(ctx, id)
}

func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
}

func (s *Store) GetUserByUsername(ctx context.Context, name string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username=?`, name))
}

// ListUsers returns the users a viewer may see: admin all, reseller own customers (+self), user self.
func (s *Store) ListUsers(ctx context.Context, viewer *User, limit, offset int) ([]*User, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	switch viewer.Role {
	case "admin":
		rows, err = s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY id LIMIT ? OFFSET ?`, limit, offset)
	case "reseller":
		rows, err = s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE parent_id=? OR id=? ORDER BY id LIMIT ? OFFSET ?`,
			viewer.ID, viewer.ID, limit, offset)
	default:
		rows, err = s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, viewer.ID)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsersByParent counts customers of a reseller (for quota checks).
func (s *Store) CountUsersByParent(ctx context.Context, parent int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE parent_id=? AND role='user'`, parent).Scan(&n)
	return n, err
}

func (s *Store) execUser(ctx context.Context, q string, args ...any) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) SetUserStatus(ctx context.Context, id int64, status string, reason *string) error {
	return s.execUser(ctx, `UPDATE users SET status=?, suspend_reason=?, updated_at=? WHERE id=?`, status, reason, Now(), id)
}

func (s *Store) SetUserPackage(ctx context.Context, id int64, pkg *int64) error {
	return s.execUser(ctx, `UPDATE users SET package_id=?, updated_at=? WHERE id=?`, pkg, Now(), id)
}

func (s *Store) SetPassword(ctx context.Context, id int64, hash string) error {
	return s.execUser(ctx, `UPDATE users SET password_hash=?, password_changed_at=?, failed_logins=0, locked_until=NULL, updated_at=? WHERE id=?`,
		hash, Now(), Now(), id)
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	err := s.execUser(ctx, `DELETE FROM users WHERE id=?`, id)
	if isFK(err) {
		return ErrConflict
	}
	return err
}

// RecordLoginResult updates failure counters/lockout (success resets them).
func (s *Store) RecordLoginResult(ctx context.Context, id int64, ok bool, maxFails int, lockUntil string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if ok {
			_, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=? WHERE id=?`, Now(), id)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins=failed_logins+1,
			locked_until=CASE WHEN failed_logins+1 >= ? THEN ? ELSE locked_until END WHERE id=?`, maxFails, lockUntil, id)
		return err
	})
}

// ---- TOTP ----

func (s *Store) SetTOTPSecret(ctx context.Context, id int64, enc []byte) error {
	return s.execUser(ctx, `UPDATE users SET totp_secret_enc=?, totp_enabled=0, totp_last_step=0 WHERE id=?`, enc, id)
}

func (s *Store) EnableTOTP(ctx context.Context, id, step int64) error {
	return s.execUser(ctx, `UPDATE users SET totp_enabled=1, totp_last_step=? WHERE id=?`, step, id)
}

func (s *Store) DisableTOTP(ctx context.Context, id int64) error {
	return s.execUser(ctx, `UPDATE users SET totp_enabled=0, totp_secret_enc=NULL, totp_last_step=0 WHERE id=?`, id)
}

// AdvanceTOTPStep atomically records a used step; false means the step was already consumed (replay).
func (s *Store) AdvanceTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	ok := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step < ?`, step, id, step)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, id int64, hashes []string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id=?`, id); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)`, id, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// UseRecoveryCode consumes a recovery code; true if it existed and was unused.
func (s *Store) UseRecoveryCode(ctx context.Context, id int64, hash string) (bool, error) {
	used := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL`, Now(), id, hash)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		used = n == 1
		return nil
	})
	return used, err
}

func (s *Store) AddLoginAttempt(ctx context.Context, username, ip string, ok bool) {
	v := 0
	if ok {
		v = 1
	}
	_ = s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO login_attempts(username, ip, success) VALUES (?,?,?)`, username, ip, v)
		return err
	})
}
