package store

import (
	"context"
	"database/sql"
	"errors"
)

// ---------------------------------------------------------------- e-mail

// MailDomain marks a domain that receives mail. KeyEnc is the sealed DKIM private key.
type MailDomain struct {
	DomainID     int64  `json:"domain_id"`
	UserID       int64  `json:"user_id"`
	Name         string `json:"name"`
	Selector     string `json:"selector"`
	KeyEnc       []byte `json:"-"`
	PublicRecord string `json:"dkim_record"`
}

const mailDomainSelect = `SELECT m.domain_id,d.user_id,d.name,m.dkim_selector,m.dkim_key_enc,m.dkim_public
 FROM mail_domains m JOIN domains d ON d.id=m.domain_id`

func scanMailDomain(r scanner) (*MailDomain, error) {
	var m MailDomain
	var public sql.NullString
	err := r.Scan(&m.DomainID, &m.UserID, &m.Name, &m.Selector, &m.KeyEnc, &public)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	m.PublicRecord = public.String
	return &m, err
}

func (s *Store) CreateMailDomain(ctx context.Context, m MailDomain) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO mail_domains(domain_id,dkim_selector,dkim_key_enc,dkim_public) VALUES (?,?,?,?)`,
			m.DomainID, m.Selector, m.KeyEnc, m.PublicRecord)
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
}

func (s *Store) GetMailDomain(ctx context.Context, domainID int64) (*MailDomain, error) {
	return scanMailDomain(s.DB.QueryRowContext(ctx, mailDomainSelect+` WHERE m.domain_id=?`, domainID))
}

func (s *Store) ListMailDomains(ctx context.Context, userID int64) ([]*MailDomain, error) {
	rows, err := s.DB.QueryContext(ctx, mailDomainSelect+` WHERE d.user_id=? ORDER BY d.name`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []*MailDomain{}
	for rows.Next() {
		m, err := scanMailDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteMailDomain(ctx context.Context, domainID int64) error {
	return s.deleteRow(ctx, `DELETE FROM mail_domains WHERE domain_id=?`, domainID)
}

type Mailbox struct {
	ID           int64  `json:"id"`
	UserID       int64  `json:"user_id"`
	DomainID     int64  `json:"domain_id"`
	LocalPart    string `json:"local_part"`
	Address      string `json:"address"`
	PasswordHash string `json:"-"`
	QuotaMB      int    `json:"quota_mb"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
}

const mailboxSelect = `SELECT b.id,b.user_id,b.domain_id,b.local_part,b.local_part||'@'||d.name,b.password_hash,b.quota_mb,b.status,b.created_at
 FROM mailboxes b JOIN domains d ON d.id=b.domain_id`

func scanMailbox(r scanner) (*Mailbox, error) {
	var b Mailbox
	err := r.Scan(&b.ID, &b.UserID, &b.DomainID, &b.LocalPart, &b.Address, &b.PasswordHash, &b.QuotaMB, &b.Status, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &b, err
}

// CreateMailbox adds an active mailbox. It also restores a deleted row when ID is set, so that a
// refused deletion can be undone.
func (s *Store) CreateMailbox(ctx context.Context, b Mailbox) (*Mailbox, error) {
	var id int64
	if b.Status == "" {
		b.Status = "active"
	}
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO mailboxes(user_id,domain_id,local_part,password_hash,quota_mb,status) VALUES (?,?,?,?,?,?)`,
			b.UserID, b.DomainID, b.LocalPart, b.PasswordHash, b.QuotaMB, b.Status)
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
	return s.GetMailbox(ctx, id)
}

func (s *Store) GetMailbox(ctx context.Context, id int64) (*Mailbox, error) {
	return scanMailbox(s.DB.QueryRowContext(ctx, mailboxSelect+` WHERE b.id=?`, id))
}

func (s *Store) ListMailboxes(ctx context.Context, userID int64) ([]*Mailbox, error) {
	rows, err := s.DB.QueryContext(ctx, mailboxSelect+` WHERE b.user_id=? ORDER BY d.name,b.local_part`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []*Mailbox{}
	for rows.Next() {
		b, err := scanMailbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) SaveMailbox(ctx context.Context, b *Mailbox) error {
	return s.deleteRow(ctx, `UPDATE mailboxes SET password_hash=?,quota_mb=?,status=? WHERE id=?`, b.PasswordHash, b.QuotaMB, b.Status, b.ID)
}

func (s *Store) DeleteMailbox(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM mailboxes WHERE id=?`, id)
}
