//go:build linux

// Package server is the agent's Unix-socket listener: SO_PEERCRED identity check, HMAC
// envelope verification, replay protection, dispatch into the action registry, journaling.
package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
)

type Server struct {
	Env         *actions.Env
	Registry    map[string]actions.Spec
	Key         []byte
	Socket      string
	SocketGroup string          // group that may connect (e.g. "hostrix"); empty = leave as is (tests)
	AllowedUIDs map[uint32]bool // peers allowed to speak to the agent
	Log         *slog.Logger

	mu     sync.Mutex
	nonces map[string]time.Time
}

// Serve listens until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if s.Log == nil {
		s.Log = slog.Default()
	}
	s.nonces = map[string]time.Time{}
	_ = os.Remove(s.Socket) // stale socket from a crash
	old := unix.Umask(0o117)
	ln, err := net.Listen("unix", s.Socket)
	unix.Umask(old)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	if err := os.Chmod(s.Socket, 0o660); err != nil {
		return err
	}
	if s.SocketGroup != "" {
		g, err := user.LookupGroup(s.SocketGroup)
		if err != nil {
			return err
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(s.Socket, 0, gid); err != nil {
			return err
		}
	}
	go func() { <-ctx.Done(); _ = ln.Close() }()
	s.Log.Info("agent listening", "socket", s.Socket)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, c.(*net.UnixConn))
	}
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) { cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}

func (s *Server) handle(ctx context.Context, c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	uid, err := peerUID(c)
	if err != nil || !s.AllowedUIDs[uid] {
		s.Log.Warn("rejected peer", "uid", uid, "err", err)
		return
	}
	for {
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		var req proto.Request
		if err := proto.ReadFrame(c, &req); err != nil {
			if !errors.Is(err, io.EOF) {
				s.Log.Debug("read frame", "err", err)
			}
			return
		}
		resp := s.process(ctx, uid, &req)
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := proto.WriteFrame(c, resp); err != nil {
			return
		}
	}
}

func (s *Server) process(ctx context.Context, peer uint32, req *proto.Request) proto.Response {
	resp := proto.Response{ID: req.ID}
	if err := req.Verify(s.Key, time.Now()); err != nil {
		resp.Error = &proto.Error{Code: proto.CodeAuth, Message: err.Error()}
		s.journal(req, peer, resp)
		return resp
	}
	if !s.claimNonce(req.Nonce) {
		resp.Error = &proto.Error{Code: proto.CodeAuth, Message: "replayed nonce"}
		s.journal(req, peer, resp)
		return resp
	}
	actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp = actions.Dispatch(actx, s.Env, s.Registry, req)
	s.journal(req, peer, resp)
	if resp.OK {
		s.Log.Info("action", "id", req.ID, "action", req.Action, "actor", req.Actor.Username, "ok", true)
	} else { // error text comes from validators/tools, never from request secrets
		s.Log.Warn("action failed", "id", req.ID, "action", req.Action, "actor", req.Actor.Username,
			"code", resp.Error.Code, "message", resp.Error.Message, "detail", resp.Error.Detail)
	}
	return resp
}

// claimNonce records a nonce for the replay window; false if already seen.
func (s *Server) claimNonce(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.nonces) > 4096 {
		for k, exp := range s.nonces {
			if now.After(exp) {
				delete(s.nonces, k)
			}
		}
	}
	if _, seen := s.nonces[n]; seen {
		return false
	}
	s.nonces[n] = now.Add(2 * proto.ReplayWindow)
	return true
}

func (s *Server) journal(req *proto.Request, peer uint32, resp proto.Response) {
	e := txn.JournalEntry{ID: req.ID, Action: req.Action, ActorID: req.Actor.UserID, Actor: req.Actor.Username,
		Role: req.Actor.Role, PeerUID: peer, ArgsHash: txn.HashArgs(req.Args), OK: resp.OK}
	if resp.Error != nil {
		e.Code = resp.Error.Code
	}
	if err := s.Env.Journal.Append(e); err != nil {
		s.Log.Error("journal write failed", "err", err)
	}
}
