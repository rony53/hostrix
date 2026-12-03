package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/hostrix/hostrix/internal/store"
)

func TestMailDomainsAndMailboxes(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user", Hosting: true})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.CreateDomain(ctx, store.Domain{UserID: u.ID, Name: "example.com", Type: "primary", DocRoot: "domains/example.com/public_html", WWWMode: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMailDomain(ctx, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("mail is off by default: %v", err)
	}
	if err := s.CreateMailDomain(ctx, store.MailDomain{DomainID: d.ID, Selector: "hostrix", KeyEnc: []byte("sealed"), PublicRecord: "v=DKIM1"}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListMailDomains(ctx, u.ID)
	if err != nil || len(list) != 1 || list[0].Name != "example.com" || string(list[0].KeyEnc) != "sealed" {
		t.Fatalf("list: %v %+v", err, list)
	}
	box, err := s.CreateMailbox(ctx, store.Mailbox{UserID: u.ID, DomainID: d.ID, LocalPart: "info", PasswordHash: "h", QuotaMB: 100})
	if err != nil || box.Address != "info@example.com" || box.Status != "active" {
		t.Fatalf("mailbox: %v %+v", err, box)
	}
	if _, err := s.CreateMailbox(ctx, store.Mailbox{UserID: u.ID, DomainID: d.ID, LocalPart: "info", PasswordHash: "h"}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate: %v", err)
	}
	if n, err := s.CountRows(ctx, "mailboxes", u.ID); err != nil || n != 1 {
		t.Errorf("count: %d %v", n, err)
	}
	box.Status, box.QuotaMB = "suspended", 5
	if err := s.SaveMailbox(ctx, box); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetMailbox(ctx, box.ID); got.Status != "suspended" || got.QuotaMB != 5 {
		t.Errorf("saved: %+v", got)
	}
	if err := s.DeleteMailbox(ctx, box.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMailDomain(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
}
