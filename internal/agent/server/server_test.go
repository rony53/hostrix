//go:build linux

package server

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
)

type okRunner struct{ out string }

func (r okRunner) Run(context.Context, execx.Cmd) (execx.Result, error) {
	return execx.Result{Stdout: r.out}, nil
}

func start(t *testing.T, allowSelf bool) (sock string, key []byte, journal string) {
	t.Helper()
	dir := t.TempDir()
	sock = filepath.Join(dir, "agent.sock")
	journal = filepath.Join(dir, "j.jsonl")
	key = []byte("0123456789abcdef0123456789abcdef")
	env := &actions.Env{Run: okRunner{"active\n"}, Paths: actions.Paths{HomeBase: dir, SystemdDir: dir},
		Plat: platform.Info{ID: "ubuntu", Family: "debian"}, Locks: &txn.Locks{}, Journal: txn.NewJournal(journal),
		Chown:     func(string, int, int) error { return nil },
		FChown:    func(*os.File, int, int) error { return nil },
		RootChown: func(*os.Root, string, int, int) error { return nil }}
	allowed := map[uint32]bool{}
	if allowSelf {
		allowed[uint32(os.Getuid())] = true
	}
	srv := &Server{Env: env, Registry: actions.Registry(), Key: key, Socket: sock, AllowedUIDs: allowed}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return
}

func call(t *testing.T, sock string, req *proto.Request) (proto.Response, error) {
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteFrame(c, req); err != nil {
		return proto.Response{}, err
	}
	var resp proto.Response
	err = proto.ReadFrame(c, &resp)
	return resp, err
}

func signed(key []byte, action string, args any, role, nonce string) *proto.Request {
	b, _ := json.Marshal(args)
	r := &proto.Request{ID: nonce, Action: action, Args: b, Actor: proto.Actor{UserID: 1, Username: "admin", Role: role}, TS: time.Now().Unix(), Nonce: nonce}
	r.Sign(key)
	return r
}

func TestEndToEnd(t *testing.T) {
	sock, key, journal := start(t, true)

	resp, err := call(t, sock, signed(key, proto.ActPing, struct{}{}, "admin", "n1"))
	if err != nil || !resp.OK {
		t.Fatalf("ping: %v %+v", err, resp)
	}
	resp, _ = call(t, sock, signed(key, proto.ActServiceStatus, struct{}{}, "admin", "n2"))
	var st proto.ServiceStatusResult
	_ = json.Unmarshal(resp.Result, &st)
	if !resp.OK || len(st.Services) == 0 || st.Services[0].Active != "active" {
		t.Errorf("status: %+v", resp)
	}

	// replay of the same nonce
	r := signed(key, proto.ActPing, struct{}{}, "admin", "n3")
	if resp, _ := call(t, sock, r); !resp.OK {
		t.Fatal("first use failed")
	}
	if resp, _ := call(t, sock, r); resp.OK || resp.Error.Code != proto.CodeAuth {
		t.Errorf("replay accepted: %+v", resp)
	}
	// bad signature
	bad := signed([]byte("wrong-key-wrong-key-wrong-key-12"), proto.ActPing, struct{}{}, "admin", "n4")
	if resp, _ := call(t, sock, bad); resp.OK || resp.Error.Code != proto.CodeAuth {
		t.Errorf("bad sig accepted: %+v", resp)
	}
	// role downgrade is enforced
	if resp, _ := call(t, sock, signed(key, proto.ActServiceControl, proto.ServiceControlArgs{Name: "nginx", Op: "restart"}, "user", "n5")); resp.OK || resp.Error.Code != proto.CodeForbidden {
		t.Errorf("user restarted a service: %+v", resp)
	}
	// unknown action
	if resp, _ := call(t, sock, signed(key, "sh.exec", map[string]string{"cmd": "id"}, "admin", "n6")); resp.OK || resp.Error.Code != proto.CodeUnknown {
		t.Errorf("unknown action: %+v", resp)
	}
	j, _ := os.ReadFile(journal)
	if n := strings.Count(string(j), "\n"); n < 6 {
		t.Errorf("journal has %d lines, want >= 6", n)
	}
}

func TestPeerNotAllowed(t *testing.T) {
	sock, key, _ := start(t, false)
	resp, err := call(t, sock, signed(key, proto.ActPing, struct{}{}, "admin", "x1"))
	if err == nil && resp.OK {
		t.Error("peer with non-allowed uid must be dropped")
	}
}
