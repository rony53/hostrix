package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/hostrix/hostrix/internal/proto"
)

// MailFeatures is everything of one mail domain besides its mailboxes.
type MailFeatures struct {
	Forwarders []proto.MailForward
	Lists      []proto.MailList
	Replies    []proto.MailReply
	Spam       *proto.MailSpam // nil: never set
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func each(ctx context.Context, q querier, query string, domainID int64, scan func(*sql.Rows) error) error {
	rows, err := q.QueryContext(ctx, query, domainID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) GetMailFeatures(ctx context.Context, domainID int64) (MailFeatures, error) {
	f := MailFeatures{Forwarders: []proto.MailForward{}, Lists: []proto.MailList{}, Replies: []proto.MailReply{}}
	err := each(ctx, s.DB, `SELECT source,destination,keep_copy FROM mail_aliases WHERE domain_id=? AND kind='forwarder' ORDER BY source,id`, domainID,
		func(r *sql.Rows) error {
			var source, to string
			var keep int
			if err := r.Scan(&source, &to, &keep); err != nil {
				return err
			}
			if n := len(f.Forwarders); n == 0 || f.Forwarders[n-1].Local != source {
				f.Forwarders = append(f.Forwarders, proto.MailForward{Local: source, KeepCopy: keep == 1})
			}
			last := &f.Forwarders[len(f.Forwarders)-1]
			last.To = append(last.To, to)
			return nil
		})
	if err != nil {
		return f, err
	}
	err = each(ctx, s.DB, `SELECT l.name,l.restricted,m.email FROM mailing_lists l JOIN mailing_list_members m ON m.list_id=l.id WHERE l.domain_id=? ORDER BY l.name,m.email`, domainID,
		func(r *sql.Rows) error {
			var name, member string
			var restricted int
			if err := r.Scan(&name, &restricted, &member); err != nil {
				return err
			}
			if n := len(f.Lists); n == 0 || f.Lists[n-1].Local != name {
				f.Lists = append(f.Lists, proto.MailList{Local: name, Restricted: restricted == 1})
			}
			last := &f.Lists[len(f.Lists)-1]
			last.Members = append(last.Members, member)
			return nil
		})
	if err != nil {
		return f, err
	}
	err = each(ctx, s.DB, `SELECT local_part,kind,subject,body,starts_on,ends_on,interval_days FROM mail_replies WHERE domain_id=? ORDER BY local_part,kind`, domainID,
		func(r *sql.Rows) error {
			var m proto.MailReply
			if err := r.Scan(&m.Local, &m.Kind, &m.Subject, &m.Body, &m.Starts, &m.Ends, &m.IntervalDays); err != nil {
				return err
			}
			f.Replies = append(f.Replies, m)
			return nil
		})
	if err != nil {
		return f, err
	}
	var sp proto.MailSpam
	var allow, block string
	err = s.DB.QueryRowContext(ctx, `SELECT action,level,allow,block FROM mail_spam WHERE domain_id=?`, domainID).Scan(&sp.Action, &sp.Level, &allow, &block)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	f.Spam = &sp
	return f, errors.Join(json.Unmarshal([]byte(allow), &sp.Allow), json.Unmarshal([]byte(block), &sp.Block))
}

// SaveMailFeatures replaces them all, or nothing.
func (s *Store) SaveMailFeatures(ctx context.Context, domainID int64, f MailFeatures) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM mail_aliases WHERE domain_id=? AND kind='forwarder'`, `DELETE FROM mailing_lists WHERE domain_id=?`,
			`DELETE FROM mail_replies WHERE domain_id=?`, `DELETE FROM mail_spam WHERE domain_id=?`} {
			if _, err := tx.ExecContext(ctx, q, domainID); err != nil {
				return err
			}
		}
		for _, w := range f.Forwarders {
			for _, to := range w.To {
				if _, err := tx.ExecContext(ctx, `INSERT INTO mail_aliases(domain_id,source,destination,kind,keep_copy) VALUES (?,?,?,'forwarder',?)`,
					domainID, w.Local, to, b2i(w.KeepCopy)); err != nil {
					return err
				}
			}
		}
		for _, l := range f.Lists {
			res, err := tx.ExecContext(ctx, `INSERT INTO mailing_lists(domain_id,name,owner_email,restricted) VALUES (?,?,'',?)`, domainID, l.Local, b2i(l.Restricted))
			if err != nil {
				return err
			}
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			for _, m := range l.Members {
				if _, err := tx.ExecContext(ctx, `INSERT INTO mailing_list_members(list_id,email) VALUES (?,?)`, id, m); err != nil {
					return err
				}
			}
		}
		for _, r := range f.Replies {
			if _, err := tx.ExecContext(ctx, `INSERT INTO mail_replies(domain_id,local_part,kind,subject,body,starts_on,ends_on,interval_days) VALUES (?,?,?,?,?,?,?,?)`,
				domainID, r.Local, r.Kind, r.Subject, r.Body, r.Starts, r.Ends, r.IntervalDays); err != nil {
				return err
			}
		}
		if f.Spam != nil {
			allow, err1 := json.Marshal(append([]string{}, f.Spam.Allow...))
			block, err2 := json.Marshal(append([]string{}, f.Spam.Block...))
			if err := errors.Join(err1, err2); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mail_spam(domain_id,action,level,allow,block) VALUES (?,?,?,?,?)`,
				domainID, f.Spam.Action, f.Spam.Level, string(allow), string(block)); err != nil {
				return err
			}
		}
		return nil
	})
}
