// Package autoreply is the program Postfix hands a copy of every message that may need an automatic
// reply. It runs as a system user of its own: hosting accounts may not send mail directly, and this
// keeps it that way.
package autoreply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxHeader = 256 << 10

// RestrictedFile in ReplyDir lists the mailing lists only signed-in senders may write to (no domain
// name starts with "_").
const RestrictedFile = "_restricted"

// no reply waits longer than this between answers to one sender, so older notes can go
const keepMarks = (mailspec.MaxInterval + 1) * 24 * time.Hour

// Program delivers automatic replies.
type Program struct {
	ReplyDir string // written by the agent: <domain>/<local>.json
	StateDir string // when each sender was last answered
	Send     func(ctx context.Context, to string, msg []byte) error
}

// Deliver handles one message. user is "local=domain", as mailspec.Aliases writes it; sender is the
// envelope sender. A message that needs no reply is not an error.
func (p *Program) Deliver(ctx context.Context, sender, user string, msg io.Reader, now time.Time) error {
	defer func() { _, _ = io.Copy(io.Discard, msg) }() // Postfix expects the whole message to be read
	local, domain, ok := strings.Cut(user, "=")
	if !ok || mailspec.LocalPart(local) != nil {
		return nil
	}
	if d, err := validate.Domain(domain); err != nil || d != domain {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(p.ReplyDir, domain, local+".json")) //nolint:gosec // G304: both names were checked above
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var replies []proto.MailReply
	if err := json.Unmarshal(b, &replies); err != nil {
		return err
	}
	r := mailspec.PickReply(replies, now)
	if r == nil {
		return nil
	}
	m, err := mail.ReadMessage(io.LimitReader(msg, maxHeader))
	if err != nil {
		return nil // a message without readable headers is not answered
	}
	address := local + "@" + domain
	if mailspec.NoReplyReason(sender, address, m.Header) != "" {
		return nil
	}
	to, err := mailspec.Address(sender)
	if err != nil {
		return nil
	}
	// a reply needs no sign-in: with a forged sender it would be a way into a closed list
	closed, err := p.closedLists()
	if err != nil {
		return err
	}
	if slices.Contains(closed, to) {
		return nil
	}
	sum := sha256.Sum256([]byte(address + " " + r.Kind + " " + to))
	mark := filepath.Join(p.StateDir, hex.EncodeToString(sum[:]))
	if st, err := os.Stat(mark); err == nil && now.Sub(st.ModTime()) < time.Duration(r.IntervalDays)*24*time.Hour {
		return nil
	}
	if err := os.MkdirAll(p.StateDir, 0o700); err != nil {
		return err
	}
	p.prune(now)
	// marked before sending: a reply lost is better than a stream of them
	if err := os.WriteFile(mark, nil, 0o600); err != nil {
		return err
	}
	if err := os.Chtimes(mark, now, now); err != nil {
		return err
	}
	return p.Send(ctx, to, mailspec.ComposeReply(address, to, r, m.Header.Get("Message-ID"), now))
}

func (p *Program) closedLists() ([]string, error) {
	b, err := os.ReadFile(filepath.Join(p.ReplyDir, RestrictedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	return out, json.Unmarshal(b, &out)
}

// prune removes old notes, at most once a day: anybody can make up sender addresses.
func (p *Program) prune(now time.Time) {
	last := filepath.Join(p.StateDir, ".pruned")
	if st, err := os.Stat(last); err == nil && now.Sub(st.ModTime()) < 24*time.Hour {
		return
	}
	if os.WriteFile(last, nil, 0o600) != nil || os.Chtimes(last, now, now) != nil {
		return
	}
	entries, err := os.ReadDir(p.StateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if st, err := e.Info(); err == nil && !strings.HasPrefix(e.Name(), ".") && now.Sub(st.ModTime()) > keepMarks {
			_ = os.Remove(filepath.Join(p.StateDir, e.Name()))
		}
	}
}
