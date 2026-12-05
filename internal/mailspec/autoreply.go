package mailspec

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

// NoReplyReason says why a message must not be answered automatically, or "" if it may be.
// sender is the envelope sender, recipient the address the reply would come from.
func NoReplyReason(sender, recipient string, h mail.Header) string {
	from, err := Address(sender)
	if err != nil {
		return "no usable sender"
	}
	local := from[:strings.LastIndexByte(from, '@')]
	switch {
	case from == strings.ToLower(recipient):
		return "own message"
	case local == "mailer-daemon" || local == "postmaster" || local == "noreply" || local == "no-reply" ||
		strings.HasPrefix(local, "owner-") || strings.HasSuffix(local, "-request") || strings.HasPrefix(local, "bounce"):
		return "sender is a program"
	}
	if v := strings.TrimSpace(h.Get("Auto-Submitted")); v != "" && !strings.EqualFold(v, "no") {
		return "automatic message"
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk":
		return "bulk mail"
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "list-") {
			return "mailing list"
		}
	}
	if h.Get("X-Auto-Response-Suppress") != "" {
		return "sender asks for no replies"
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("X-Spam"))), "yes") {
		return "spam"
	}
	// only mail written to the address is answered, not copies that reached it some other way
	for _, field := range []string{"To", "Cc", "Resent-To"} {
		if strings.Contains(strings.ToLower(h.Get(field)), strings.ToLower(recipient)) {
			return ""
		}
	}
	return "not addressed to " + recipient
}

// PickReply chooses the reply to send at a given moment: a vacation message between its dates,
// otherwise the autoresponder.
func PickReply(replies []proto.MailReply, now time.Time) *proto.MailReply {
	today := now.Format(time.DateOnly)
	var auto *proto.MailReply
	for i := range replies {
		r := &replies[i]
		switch r.Kind {
		case proto.ReplyVacation:
			if r.Starts <= today && today <= r.Ends {
				return r
			}
		case proto.ReplyAuto:
			auto = r
		}
	}
	return auto
}

var oneLine = strings.NewReplacer("\r", " ", "\n", " ")

// ComposeReply writes the reply message. It is marked as automatic so that no other
// autoresponder answers it.
func ComposeReply(from, to string, r *proto.MailReply, inReplyTo string, now time.Time) []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n",
		from, to, mime.QEncoding.Encode("utf-8", oneLine.Replace(r.Subject)), now.Format(time.RFC1123Z),
		hex.EncodeToString(id), from[strings.LastIndexByte(from, '@')+1:])
	if v := strings.TrimSpace(oneLine.Replace(inReplyTo)); strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") && len(v) < 500 {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", v, v)
	}
	b.WriteString("Auto-Submitted: auto-replied\r\nPrecedence: bulk\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(r.Body, "\r\n", "\n"), "\n", "\r\n") + "\r\n"))
	_ = w.Close()
	return b.Bytes()
}
