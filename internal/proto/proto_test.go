package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"
)

func newReq(t *testing.T) *Request {
	args, _ := json.Marshal(AccountRefArgs{Username: "alice", UID: 10001})
	return &Request{ID: "1", Action: ActAccountSuspend, Args: args, Actor: Actor{UserID: 1, Username: "admin", Role: "admin"},
		TS: time.Now().Unix(), Nonce: "n1"}
}

func TestSignVerify(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	r := newReq(t)
	r.Sign(key)
	if err := r.Verify(key, time.Now()); err != nil {
		t.Fatal(err)
	}
	// survives a wire round trip
	var buf bytes.Buffer
	if err := WriteFrame(&buf, r); err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := ReadFrame(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(key, time.Now()); err != nil {
		t.Fatalf("verify after roundtrip: %v", err)
	}
	// tamper with args
	got.Args = json.RawMessage(`{"username":"bob","uid":10002}`)
	if got.Verify(key, time.Now()) == nil {
		t.Error("tampered args must fail")
	}
	// tamper with actor role
	g2 := *r
	g2.Actor.Role = "admin"
	g2.Actor.UserID = 99
	if g2.Verify(key, time.Now()) == nil {
		t.Error("tampered actor must fail")
	}
	// wrong key
	if r.Verify([]byte("another-key-another-key-another-k"), time.Now()) == nil {
		t.Error("wrong key must fail")
	}
}

func TestReplayWindow(t *testing.T) {
	key := []byte("k")
	r := newReq(t)
	r.TS = time.Now().Add(-time.Minute).Unix()
	r.Sign(key)
	if r.Verify(key, time.Now()) == nil {
		t.Error("stale request must fail")
	}
	r.TS = time.Now().Add(time.Minute).Unix()
	r.Sign(key)
	if r.Verify(key, time.Now()) == nil {
		t.Error("future request must fail")
	}
	r.TS = time.Now().Unix()
	r.Nonce = ""
	r.Sign(key)
	if r.Verify(key, time.Now()) == nil {
		t.Error("missing nonce must fail")
	}
}

func TestFrameLimits(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrame+1)
	var v Request
	if err := ReadFrame(bytes.NewReader(hdr[:]), &v); err == nil {
		t.Error("oversize frame must be rejected")
	}
	binary.BigEndian.PutUint32(hdr[:], 0)
	if err := ReadFrame(bytes.NewReader(hdr[:]), &v); err == nil {
		t.Error("zero frame must be rejected")
	}
	// unknown fields rejected
	var buf bytes.Buffer
	_ = WriteFrame(&buf, map[string]any{"id": "1", "evil": true})
	if err := ReadFrame(&buf, &v); err == nil {
		t.Error("unknown field must be rejected")
	}
}
