// Package proto defines the API<->agent wire protocol: framed JSON requests carrying an
// HMAC-signed envelope, plus the typed argument structs of every whitelisted action.
// This is the only package imported by both internal/api and internal/agent.
package proto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Action names: the complete whitelist for Phase 2.
const (
	ActPing             = "sys.ping"
	ActAccountCreate    = "account.create"
	ActAccountSuspend   = "account.suspend"
	ActAccountUnsuspend = "account.unsuspend"
	ActAccountDelete    = "account.delete"
	ActAccountLimits    = "account.apply_limits"
	ActServiceStatus    = "service.status"
	ActServiceControl   = "service.control"
)

// Error codes returned by the agent.
const (
	CodeInvalid   = "invalid_argument"
	CodeNotFound  = "not_found"
	CodeConflict  = "conflict"
	CodeForbidden = "forbidden"
	CodeInternal  = "internal"
	CodeUnknown   = "unknown_action"
	CodeAuth      = "unauthenticated"
)

// Actor identifies who the API says is behind a request (asserted, not proven: see security-model R1).
type Actor struct {
	UserID       int64  `json:"user_id"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	Impersonator int64  `json:"impersonator,omitempty"`
}

// Request is the signed envelope.
type Request struct {
	ID     string          `json:"id"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
	Actor  Actor           `json:"actor"`
	TS     int64           `json:"ts"` // unix seconds
	Nonce  string          `json:"nonce"`
	Sig    string          `json:"sig"`
}

// Error is a structured agent failure.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"` // validator/tool output, safe to show to admins
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Response is the agent's reply.
type Response struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// MaxFrame bounds a single message (1 MiB) so a peer cannot exhaust agent memory.
const MaxFrame = 1 << 20

// ReplayWindow is how far a request timestamp may deviate from the agent's clock.
const ReplayWindow = 30 * time.Second

func (r *Request) mac(key []byte) string {
	c := *r
	c.Sig = ""
	b, _ := json.Marshal(&c) // struct marshalling is deterministic; Args is compacted RawMessage
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// Sign fills ID-independent fields TS/Nonce must already be set; it sets Sig.
func (r *Request) Sign(key []byte) { r.Sig = r.mac(key) }

// Verify checks signature and freshness. Replay (nonce reuse) is checked by the agent server.
func (r *Request) Verify(key []byte, now time.Time) error {
	want := r.mac(key)
	if !hmac.Equal([]byte(want), []byte(r.Sig)) {
		return errors.New("bad signature")
	}
	d := now.Sub(time.Unix(r.TS, 0))
	if d < -ReplayWindow || d > ReplayWindow {
		return errors.New("request outside replay window")
	}
	if r.Nonce == "" {
		return errors.New("missing nonce")
	}
	return nil
}

// WriteFrame writes a 4-byte big-endian length followed by the JSON encoding of v.
func WriteFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return fmt.Errorf("frame too large: %d", len(b))
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b))) //nolint:gosec // G115: length checked against MaxFrame above
	copy(buf[4:], b)
	_, err = w.Write(buf)
	return err
}

// ReadFrame reads one frame into v, rejecting oversize frames before allocating.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return fmt.Errorf("invalid frame length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ---- Action argument structs (all strictly decoded with DisallowUnknownFields by the agent) ----

// Limits are the resource limits applied to an account (0 = unlimited).
type Limits struct {
	DiskMB       int64 `json:"disk_mb"`
	Inodes       int64 `json:"inodes"`
	CPUPercent   int64 `json:"cpu_percent"`
	MemoryMB     int64 `json:"memory_mb"`
	MaxProcesses int64 `json:"max_processes"`
	IOWeight     int64 `json:"io_weight"`
}

type AccountCreateArgs struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
	GID      int64  `json:"gid"`
	Limits   Limits `json:"limits"`
}

type AccountRefArgs struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
}

type AccountDeleteArgs struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
	KeepHome bool   `json:"keep_home"`
}

type AccountLimitsArgs struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
	Limits   Limits `json:"limits"`
}

type ServiceControlArgs struct {
	Name string `json:"name"`
	Op   string `json:"op"` // start|stop|restart|reload
}

// Results.
type ActionResult struct {
	Warnings []string `json:"warnings,omitempty"`
}

type ServiceState struct {
	Name   string `json:"name"`
	Unit   string `json:"unit"`
	Active string `json:"active"` // active|inactive|failed|activating|unknown
}

type ServiceStatusResult struct {
	Services []ServiceState `json:"services"`
}
