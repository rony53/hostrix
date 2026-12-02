//go:build !linux

package execx

import (
	"context"
	"errors"
	"time"
)

func RunAsUser(ctx context.Context, uid, gid uint32, stdin []byte, timeout time.Duration, maxOut int64) ([]byte, string, error) {
	return nil, "", errors.New("tenant helper requires Linux")
}
