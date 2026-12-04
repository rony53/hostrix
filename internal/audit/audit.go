// Package audit writes the append-only, hash-chained audit trail to audit.db.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/hostrix/hostrix/internal/store"
)

type Entry struct {
	ActorID        int64
	ActorName      string
	ImpersonatorID int64
	IP             string
	Action         string // e.g. "account.create"
	TargetType     string
	TargetID       string
	Outcome        string // success | denied | error
	Detail         map[string]any
}

type Log struct {
	s    *store.Store
	mu   sync.Mutex
	last string
}

// New wraps an opened, migrated audit store.
func New(s *store.Store) (*Log, error) {
	l := &Log{s: s}
	err := s.DB.QueryRow(`SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&l.last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if l.last == "" {
		l.last = strings.Repeat("0", 64)
	}
	return l, nil
}

var secretKeys = []string{"password", "secret", "token", "key", "totp", "code"}

// redact removes anything that looks like a secret from detail before it is stored.
func redact(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		lk := strings.ToLower(k)
		hide := false
		for _, s := range secretKeys {
			if strings.Contains(lk, s) {
				hide = true
			}
		}
		if hide {
			out[k] = "[redacted]"
		} else {
			out[k] = v
		}
	}
	return out
}

// Write appends an entry. Failures are returned so security-relevant callers can decide to fail closed.
func (l *Log) Write(ctx context.Context, e Entry) error {
	if l == nil { // auditing disabled (tests)
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Outcome == "" {
		e.Outcome = "success"
	}
	detail, _ := json.Marshal(redact(e.Detail))
	if e.Detail == nil {
		detail = []byte("{}")
	}
	at := store.Now()
	var imp any
	if e.ImpersonatorID != 0 {
		imp = e.ImpersonatorID
	}
	canonical := strings.Join([]string{at, e.ActorName, e.Action, e.TargetType, e.TargetID, e.Outcome, string(detail), e.IP}, "\x1f")
	sum := sha256.Sum256([]byte(l.last + canonical))
	hash := hex.EncodeToString(sum[:])
	err := l.s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor_id,actor_name,impersonator_id,ip,action,target_type,target_id,outcome,detail,prev_hash,row_hash)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, at, nullInt(e.ActorID), e.ActorName, imp, e.IP, e.Action, e.TargetType, e.TargetID, e.Outcome, string(detail), l.last, hash)
		return err
	})
	if err == nil {
		l.last = hash
	}
	return err
}

func nullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// Verify walks the chain and returns the id of the first broken row (0 if intact).
func (l *Log) Verify(ctx context.Context) (int64, error) {
	rows, err := l.s.DB.QueryContext(ctx, `SELECT id, at, actor_name, action, COALESCE(target_type,''), COALESCE(target_id,''), outcome, detail, COALESCE(ip,''), prev_hash, row_hash FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	prev := strings.Repeat("0", 64)
	for rows.Next() {
		var id int64
		var at, actor, action, tt, tid, outcome, detail, ip, ph, rh string
		if err := rows.Scan(&id, &at, &actor, &action, &tt, &tid, &outcome, &detail, &ip, &ph, &rh); err != nil {
			return 0, err
		}
		canonical := strings.Join([]string{at, actor, action, tt, tid, outcome, detail, ip}, "\x1f")
		sum := sha256.Sum256([]byte(prev + canonical))
		if ph != prev || hex.EncodeToString(sum[:]) != rh {
			return id, nil
		}
		prev = rh
	}
	return 0, rows.Err()
}
