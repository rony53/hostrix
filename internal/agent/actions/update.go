package actions

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/selfupdate"
	"github.com/hostrix/hostrix/internal/version"
)

func (e *Env) updateStatusPath() string { return filepath.Join(e.Paths.UpdateDir, "status.json") }

// fetch downloads at most limit bytes of url into w.
func (e *Env) fetch(ctx context.Context, url string, limit int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "hostrix-updater/"+version.Version)
	resp, err := e.Download.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("no release has been published yet (404)")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if n > limit {
		return fmt.Errorf("download is larger than allowed")
	}
	return nil
}

// latestRelease downloads the newest manifest and verifies its signature before parsing it.
func (e *Env) latestRelease(ctx context.Context) (selfupdate.Manifest, error) {
	var none selfupdate.Manifest
	base := e.Paths.UpdateURL + "/latest/download/"
	var manifest, sig bytes.Buffer
	if err := e.fetch(ctx, base+selfupdate.ManifestName, selfupdate.MaxManifest, &manifest); err != nil {
		return none, err
	}
	if err := e.fetch(ctx, base+selfupdate.SignatureName, selfupdate.MaxManifest, &sig); err != nil {
		return none, err
	}
	if err := os.MkdirAll(e.Paths.UpdateDir, 0o700); err != nil {
		return none, err
	}
	tmp, err := os.MkdirTemp(e.Paths.UpdateDir, "verify-")
	if err != nil {
		return none, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	signers, sigFile := filepath.Join(tmp, "signers"), filepath.Join(tmp, "sig")
	if err := os.WriteFile(signers, []byte(e.Signers), 0o600); err != nil {
		return none, err
	}
	if err := os.WriteFile(sigFile, sig.Bytes(), 0o600); err != nil {
		return none, err
	}
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "ssh-keygen", Stdin: bytes.NewReader(manifest.Bytes()),
		Args: []string{"-Y", "verify", "-f", signers, "-I", selfupdate.SignIdentity, "-n", selfupdate.SignNamespace, "-s", sigFile}})
	if err != nil {
		return none, err
	}
	if res.Code != 0 {
		return none, fmt.Errorf("the release signature is NOT valid; refusing it")
	}
	return selfupdate.ParseManifest(manifest.Bytes())
}

func updateCheck(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.UpdateCheckArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	out := proto.UpdateCheckResult{Current: version.Version, Configured: selfupdate.Configured(e.Signers)}
	if s := selfupdate.ReadStatus(e.updateStatusPath()); s != nil {
		out.Last = &proto.UpdateState{State: s.State, From: s.From, To: s.To, Message: s.Message, Time: s.Time}
	}
	if !out.Configured {
		return out, nil
	}
	m, err := e.latestRelease(ctx)
	if err != nil {
		out.Problem = err.Error()
		return out, nil
	}
	out.Latest, out.Notes = m.Version, m.Notes
	out.Available = selfupdate.Newer(m.Version, version.Version)
	return out, nil
}

func updateApply(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.UpdateApplyArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if !selfupdate.Configured(e.Signers) {
		return nil, perr(proto.CodeForbidden, "this build has no release key; updates are disabled")
	}
	defer e.Locks.Lock("update")()
	if s := selfupdate.ReadStatus(e.updateStatusPath()); s != nil && s.State == "running" {
		if t, err := time.Parse(time.RFC3339, s.Time); err == nil && time.Since(t) < 10*time.Minute {
			return nil, perr(proto.CodeForbidden, "an update is already running")
		}
	}
	m, err := e.latestRelease(ctx)
	if err != nil {
		return nil, perr(proto.CodeForbidden, "%s", err.Error())
	}
	if m.Version != a.Version {
		return nil, perr(proto.CodeForbidden, "the latest release changed to %s; check again", m.Version)
	}
	if !selfupdate.Newer(m.Version, version.Version) {
		return nil, perr(proto.CodeForbidden, "%s is not newer than the installed %s", m.Version, version.Version)
	}
	staged := filepath.Join(e.Paths.UpdateDir, "staged")
	if err := os.RemoveAll(staged); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(staged, 0o700); err != nil {
		return nil, err
	}
	tarball, err := os.OpenFile(filepath.Join(e.Paths.UpdateDir, selfupdate.Asset), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tarball.Close() }()
	sum := sha256.New()
	url := e.Paths.UpdateURL + "/download/v" + m.Version + "/" + selfupdate.Asset
	if err := e.fetch(ctx, url, m.Size, io.MultiWriter(tarball, sum)); err != nil {
		return nil, perr(proto.CodeForbidden, "%s", err.Error())
	}
	if hex.EncodeToString(sum.Sum(nil)) != m.SHA256 {
		return nil, perr(proto.CodeForbidden, "the downloaded file does not match the signed checksum; refusing it")
	}
	if _, err := tarball.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := selfupdate.Extract(tarball, staged); err != nil {
		return nil, perr(proto.CodeForbidden, "%s", err.Error())
	}
	st := selfupdate.Status{State: "running", From: version.Version, To: m.Version, Message: "starting", Time: time.Now().UTC().Format(time.RFC3339)}
	if err := selfupdate.WriteStatus(e.updateStatusPath(), st); err != nil {
		return nil, err
	}
	// The currently installed (trusted) binary performs the swap, outside this unit's sandbox.
	if _, err := e.run(ctx, "systemd-run", "--unit=hostrix-update", "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "apply-update", "--staged", staged, "--version", m.Version); err != nil {
		st.State, st.Message = "failed", "could not start the updater"
		_ = selfupdate.WriteStatus(e.updateStatusPath(), st)
		return nil, err
	}
	return proto.ActionResult{}, nil
}
