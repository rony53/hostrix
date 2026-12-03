package install

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/platform"
)

func mailStep(t *testing.T, f *aptFake, wanted bool, distro string) (*installer, string, error) {
	t.Helper()
	var out bytes.Buffer
	in := &installer{Options: Options{Run: f, Root: t.TempDir(), Out: &out, Mail: wanted}, plat: platform.Info{ID: distro, Family: "debian"}, host: "panel.test"}
	err := in.mailServer(context.Background())
	return in, out.String(), err
}

func TestMailIsOptIn(t *testing.T) {
	f := &aptFake{}
	in, _, err := mailStep(t, f, false, "ubuntu")
	if err != nil || len(f.calls) != 0 || in.mailReady {
		t.Errorf("without --mail nothing may happen: %v %v", err, f.calls)
	}
}

func TestMailFailureDoesNotStopThePanel(t *testing.T) {
	in, out, err := mailStep(t, &aptFake{failOn: "postfix-sqlite"}, true, "ubuntu")
	if err != nil || in.mailReady || !strings.Contains(out, "WARNING") {
		t.Errorf("err=%v ready=%v out=%s", err, in.mailReady, out)
	}
}

func TestMailOnlyOnUbuntu(t *testing.T) {
	f := &aptFake{}
	in, out, err := mailStep(t, f, true, "debian")
	if err != nil || len(f.calls) != 0 || in.mailReady || !strings.Contains(out, "Ubuntu") {
		t.Errorf("err=%v calls=%v out=%s", err, f.calls, out)
	}
}

func TestPostfixRefusesRelayAndSpoofing(t *testing.T) {
	main := postfixMain("panel.test")
	for _, want := range []string{
		"myhostname = panel.test",
		"smtpd_relay_restrictions = permit_sasl_authenticated, reject_unauth_destination",
		"authorized_submit_users = root",
		"smtpd_milters = unix:rspamd/proxy.sock",
		"non_smtpd_milters =\n",
		"smtpd_sasl_auth_enable = no",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("main.cf lacks %q", want)
		}
	}
	if strings.Contains(main, "permit_mynetworks") {
		t.Error("local tenants must not relay without signing in")
	}
	joined := strings.Join(postfixSubmission(), "\n")
	for _, want := range []string{"submission/inet/smtpd_sender_restrictions=reject_sender_login_mismatch", "submissions/inet/smtpd_tls_wrappermode=yes",
		"submissions/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject"} {
		if !strings.Contains(joined, want) {
			t.Errorf("submission lacks %q", want)
		}
	}
}

func TestRspamdOnlySignsAuthenticatedMail(t *testing.T) {
	files := rspamdFiles()
	if c := files["dkim_signing.conf"]; !strings.Contains(c, "sign_local = false;") || !strings.Contains(c, "/var/lib/hostrix-mail/dkim/$domain.$selector.key") {
		t.Errorf("dkim: %s", c)
	}
	// tenants share the machine: no TCP service of the filter may accept their requests
	for _, name := range []string{"worker-normal.inc", "worker-controller.inc"} {
		if !strings.Contains(files[name], "enabled = false;") {
			t.Errorf("%s must be disabled", name)
		}
	}
	if !strings.Contains(files["worker-proxy.inc"], `bind_socket = "/var/spool/postfix/rspamd/proxy.sock`) {
		t.Error("milter must listen on a socket only postfix can open")
	}
}
