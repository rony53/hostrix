//go:build linux

package actions

import (
	"context"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/proto"
)

// unitRunner reports nginx as running, pure-ftpd as stopped and dovecot as not installed.
type unitRunner struct{}

func (unitRunner) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	line := strings.Join(c.Args, " ")
	switch {
	case line == "is-active nginx.service":
		return execx.Result{Stdout: "active\n"}, nil
	case strings.HasPrefix(line, "is-active"):
		return execx.Result{Stdout: "inactive\n", Code: 3}, nil
	case strings.HasPrefix(line, "show") && strings.Contains(line, "dovecot"):
		return execx.Result{Stdout: "not-found\n"}, nil
	}
	return execx.Result{Stdout: "loaded\n"}, nil
}

func TestServiceStatusHidesUninstalledUnits(t *testing.T) {
	e, _ := testEnv(t)
	e.Run = unitRunner{}
	out, err := serviceStatus(context.Background(), e, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range out.(proto.ServiceStatusResult).Services {
		got[s.Name] = s.Active
	}
	if _, ok := got["dovecot"]; ok {
		t.Error("a service that is not installed is listed")
	}
	if got["nginx"] != "active" || got["pure-ftpd"] != "inactive" {
		t.Errorf("states: %v", got)
	}
}

// nftables.service only loads /etc/nftables.conf; it is normally stopped, and starting it would
// flush the panel's firewall and the guards' bans.
func TestServiceStatusDoesNotOfferStoppedNftables(t *testing.T) {
	e, _ := testEnv(t)
	e.Run = unitRunner{}
	out, err := serviceStatus(context.Background(), e, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range out.(proto.ServiceStatusResult).Services {
		if s.Name == "nftables" {
			t.Errorf("a stopped nftables.service is listed: %+v", s)
		}
	}
}
