package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

var fsOps = map[string]bool{
	"list": true, "stat": true, "read": true, "put": true, "commit": true, "abort": true, "mkdir": true, "touch": true,
	"move": true, "copy": true, "delete": true, "chmod": true, "archive": true, "extract": true, "search": true,
	"usage": true, "trash.list": true, "trash.restore": true, "trash.empty": true,
}

var fsHeavy = map[string]bool{"archive": true, "extract": true, "copy": true, "usage": true, "search": true, "delete": true, "trash.empty": true}

const fsMaxConcurrent = 4

func (e *Env) fsAcquire(user string) (release func(), ok bool) {
	e.fsMu.Lock()
	if e.fsSlots == nil {
		e.fsSlots = map[string]chan struct{}{}
	}
	ch, found := e.fsSlots[user]
	if !found {
		ch = make(chan struct{}, fsMaxConcurrent)
		e.fsSlots[user] = ch
	}
	e.fsMu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, true
	default:
		return nil, false
	}
}

// fsExec runs a file-manager request in the helper process under the tenant's own uid.
func fsExec(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FSArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	if err := authorizeOwner(ctx, proto.Owner{Username: a.Username}); err != nil {
		return nil, err
	}
	if !fsOps[a.Req.Op] {
		return nil, fmt.Errorf("unknown file operation %q: %w", a.Req.Op, errInvalid)
	}
	if len(a.Req.Data) > proto.MaxChunk {
		return nil, fmt.Errorf("chunk larger than %d bytes: %w", proto.MaxChunk, errInvalid)
	}
	if _, err := e.requireAccount(ctx, a.Username, a.UID); err != nil {
		return nil, err
	}
	release, ok := e.fsAcquire(a.Username)
	if !ok {
		return nil, perr(proto.CodeConflict, "too many concurrent file operations; try again")
	}
	defer release()

	in, err := json.Marshal(proto.HelperIn{Home: e.home(a.Username), Req: a.Req})
	if err != nil {
		return nil, err
	}
	timeout := 45 * time.Second
	if fsHeavy[a.Req.Op] {
		timeout = 110 * time.Second
	}
	out, stderr, err := e.Helper(ctx, uint32(a.UID), uint32(a.UID), in, timeout) //nolint:gosec // G115: requireAccount above has matched the UID to the system account
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("file helper failed: %w %s", err, stderr)
	}
	var ho proto.HelperOut
	if jerr := json.Unmarshal(out, &ho); jerr != nil {
		return nil, fmt.Errorf("file helper returned invalid output: %w %s", jerr, stderr)
	}
	if !ho.OK {
		code := proto.CodeInternal
		switch ho.Code {
		case "not_found":
			code = proto.CodeNotFound
		case "conflict":
			code = proto.CodeConflict
		case "invalid":
			code = proto.CodeInvalid
		case "forbidden":
			code = proto.CodeForbidden
		}
		return nil, perr(code, "%s", ho.Message)
	}
	if ho.Resp == nil {
		ho.Resp = &proto.FSResponse{}
	}
	return ho.Resp, nil
}
