package install

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/actions"
)

func webmailRecord(root string) string {
	b, _ := readFile(root, actions.DefaultPaths().MailStateDir+"/webmail.json")
	return b
}

func TestWebmailFollowsMail(t *testing.T) {
	root, _ := mailRoot(t)
	f := &aptFake{}
	in := webInstaller(f, root, nil)
	in.Mail, in.mailReady = true, true
	if err := in.webmailStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !in.webmailReady || !f.ran("roundcube-core") || !strings.Contains(webmailRecord(root), `"done"`) {
		t.Errorf("ready=%v record=%s calls=%v", in.webmailReady, webmailRecord(root), f.calls)
	}
}

func TestWebmailFailureKeepsTheInstallationGoing(t *testing.T) {
	root, _ := mailRoot(t)
	in := webInstaller(&aptFake{failOn: "roundcube-core"}, root, nil)
	in.Mail, in.mailReady = true, true
	if err := in.webmailStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if in.webmailReady || !strings.Contains(in.Out.(*bytes.Buffer).String(), "WARNING") || !strings.Contains(webmailRecord(root), `"failed"`) {
		t.Errorf("record=%s", webmailRecord(root))
	}
}

func TestWebmailOnlyWithMail(t *testing.T) {
	root, _ := mailRoot(t)
	f := &aptFake{}
	in := webInstaller(f, root, nil)
	in.Mail = true // asked for, but the mail server failed
	if err := in.webmailStep(context.Background()); err != nil || len(f.calls) != 0 {
		t.Errorf("err=%v calls=%v", err, f.calls)
	}
}

// "install --force" without --mail brings an existing webmail up to date, without package work
func TestForceReconfiguresWebmail(t *testing.T) {
	root, _ := mailRoot(t)
	if err := webInstaller(&aptFake{}, root, nil).webmailConfigure(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := &aptFake{}
	in := webInstaller(f, root, nil)
	in.Force = true
	if err := in.webmailStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !in.webmailReady || !f.ran("updatedb.sh") || f.ran("apt-get") {
		t.Errorf("ready=%v calls=%v", in.webmailReady, f.calls)
	}
}
