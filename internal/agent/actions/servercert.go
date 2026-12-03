package actions

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// mailName is the name the mail server calls itself, or empty when there is no mail server.
func (e *Env) mailName(ctx context.Context) (string, error) {
	if !exists(filepath.Join(e.Paths.MailTLSDir, "tls.key")) {
		return "", nil
	}
	res, err := e.run(ctx, "postconf", "-h", "myhostname")
	return strings.TrimSpace(res.Stdout), err
}

func serverCertInfo(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	name, err := e.mailName(ctx)
	if err != nil {
		return nil, err
	}
	return proto.ServerCertInfo{MailHost: name}, nil
}

func (e *Env) groupID(ctx context.Context, name string) (int, error) {
	res, err := e.run(ctx, "getent", "group", name)
	if err != nil {
		return 0, err
	}
	f := strings.Split(strings.TrimSpace(res.Stdout), ":")
	if len(f) < 3 {
		return 0, fmt.Errorf("group %s not found", name)
	}
	return strconv.Atoi(f[2])
}

// serverCertInstall replaces the certificate of the server's own services. The panel's API is
// unprivileged and not trusted with more than this: only a working pair for this server's own
// name is accepted, and it only goes into the fixed places.
func serverCertInstall(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.ServerCertArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if len(a.CertPEM) > 64<<10 || len(a.KeyPEM) > 16<<10 {
		return nil, fmt.Errorf("%w: certificate or key too large", validate.ErrInvalid)
	}
	chain, err := parseChain(a.CertPEM)
	if err != nil {
		return nil, err
	}
	if _, err := tls.X509KeyPair([]byte(a.CertPEM), []byte(a.KeyPEM)); err != nil {
		return nil, fmt.Errorf("%w: private key does not match the certificate", validate.ErrInvalid)
	}
	leaf := chain[0]
	b, err := os.ReadFile(filepath.Join(e.Paths.Root, "/etc/hostname"))
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(string(b))
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, fmt.Errorf("%w: the certificate is not valid for this server's name %s", validate.ErrInvalid, host)
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("%w: certificate has expired", validate.ErrInvalid)
	}
	defer e.Locks.Lock("web")()
	mail, err := e.mailName(ctx)
	if err != nil {
		return nil, err
	}
	withMail := mail != "" && leaf.VerifyHostname(mail) == nil
	withFTP := exists(e.Paths.FTPCert)
	gid, err := e.groupID(ctx, "hostrix")
	if err != nil {
		return nil, err
	}

	tx := &txn.Tx{}
	// the panel's key belongs to the group the API runs as; the undo step is registered first
	// so that it runs after the old content is back
	ownKey := func() error { return e.Chown(e.Paths.PanelKey, 0, gid) }
	write := func() error {
		if err := txn.WriteFileTx(tx, e.Paths.PanelCert, []byte(a.CertPEM), 0o644); err != nil {
			return err
		}
		tx.OnRollback(ownKey)
		if err := txn.WriteFileTx(tx, e.Paths.PanelKey, []byte(a.KeyPEM), 0o440); err != nil {
			return err
		}
		if err := ownKey(); err != nil {
			return err
		}
		if withFTP {
			if err := txn.WriteFileTx(tx, e.Paths.FTPCert, []byte(a.KeyPEM+a.CertPEM), 0o600); err != nil {
				return err
			}
		}
		if withMail {
			if err := txn.WriteFileTx(tx, filepath.Join(e.Paths.MailTLSDir, "tls.crt"), []byte(a.CertPEM), 0o644); err != nil {
				return err
			}
			if err := txn.WriteFileTx(tx, filepath.Join(e.Paths.MailTLSDir, "tls.key"), []byte(a.KeyPEM), 0o600); err != nil {
				return err
			}
		}
		return nil
	}
	// "try-" leaves a service the administrator stopped stopped
	reload := func() error {
		if err := e.testNginx(ctx); err != nil {
			return err
		}
		if err := e.reload(ctx, nginxUnit(e)); err != nil {
			return err
		}
		var steps [][2]string
		if withFTP {
			steps = append(steps, [2]string{"try-restart", "pure-ftpd"})
		}
		if withMail {
			steps = append(steps, [2]string{"try-reload-or-restart", "postfix"}, [2]string{"try-reload-or-restart", "dovecot"})
		}
		var errs []error
		for _, s := range steps {
			_, err := e.run(ctx, "systemctl", s[0], s[1])
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	if err = write(); err == nil {
		err = reload()
	}
	if err != nil {
		if rerr := tx.Rollback(); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
		_ = reload()
		return nil, err
	}
	return proto.ActionResult{}, nil
}
