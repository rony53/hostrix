package actions

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	maxUsageDomains = 500
	maxLogRead      = 32 << 20 // per log and call; the caller asks again while More is set
	maxHeadLine     = 4096
)

// usageCollect measures an account's home directory and counts new traffic in its access logs.
func usageCollect(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.UsageArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	if len(a.Logs) > maxUsageDomains {
		return nil, fmt.Errorf("%w: too many domains", validate.ErrInvalid)
	}
	for _, c := range a.Logs { // the name becomes part of a path: only a normalised domain passes
		if d, err := validate.Domain(c.Domain); err != nil || d != c.Domain {
			return nil, fmt.Errorf("%w: invalid domain %q", validate.ErrInvalid, c.Domain)
		}
		if c.Offset < 0 {
			return nil, fmt.Errorf("%w: negative offset", validate.ErrInvalid)
		}
	}
	var res proto.UsageResult
	for _, c := range a.Logs {
		l, err := countLog(ctx, filepath.Join(e.Paths.LogDir, c.Domain+".access.log"), c)
		if err != nil {
			res.Warnings = append(res.Warnings, "traffic of "+c.Domain+" not counted: "+err.Error())
			continue
		}
		res.Logs = append(res.Logs, l)
	}
	if a.Disk {
		d, err := measureHome(ctx, e.home(a.Username))
		if err != nil { // the traffic counted above must not be lost with it
			res.Warnings = append(res.Warnings, "disk use not measured: "+err.Error())
		}
		res.Disk = d
	}
	return res, nil
}

// measureHome adds up the tenant's files. The tree is the tenant's to change while it is read,
// so the walk is confined to the home directory and never follows symlinks.
func measureHome(ctx context.Context, home string) (*proto.UsageDisk, error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	var d proto.UsageDisk
	err = fs.WalkDir(root.FS(), ".", func(p string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || p == "." {
			return nil // unreadable or removed meanwhile
		}
		d.Inodes++
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		d.FilesBytes += info.Size()
		if strings.HasPrefix(p, "mail/") {
			d.MailBytes += info.Size()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// countLog reads what was added to an access log since the cursor. If the log was rotated, the
// rest of the previous file (<log>.1) is counted first.
func countLog(ctx context.Context, path string, c proto.UsageCursor) (proto.UsageLog, error) {
	out := proto.UsageLog{UsageCursor: c, Days: map[string]int64{}}
	head, err := logHead(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if c.Head != "" && c.Head != head {
		if old, err := logHead(path + ".1"); err == nil && old == c.Head {
			end, more, err := countFrom(ctx, path+".1", c.Offset, out.Days)
			if err != nil {
				return out, err
			}
			if more {
				out.Offset, out.More = end, true
				return out, nil
			}
		}
		out.Offset = 0
	}
	if head == "" { // not even one complete line yet
		out.Head, out.Offset = "", 0
		return out, nil
	}
	if fi, err := os.Stat(path); err == nil && out.Offset > fi.Size() {
		out.Offset = 0 // truncated
	}
	end, more, err := countFrom(ctx, path, out.Offset, out.Days)
	if err != nil {
		return out, err
	}
	out.Head, out.Offset, out.More = head, end, more
	return out, nil
}

// logHead identifies a log file by its first line; "" while that line is incomplete.
func logHead(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, maxHeadLine)
	n, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	line, _, found := strings.Cut(string(b[:n]), "\n")
	if !found && n < maxHeadLine {
		return "", nil
	}
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:]), nil
}

// countFrom adds the complete lines after offset to days and returns where it stopped.
func countFrom(ctx context.Context, path string, offset int64, days map[string]int64) (end int64, more bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return offset, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return offset, false, err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	end = offset
	for end-offset < maxLogRead {
		if ctx.Err() != nil {
			return end, false, ctx.Err()
		}
		line, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return end, false, nil // an unfinished line is counted next time
		}
		if err != nil {
			return end, false, err
		}
		end += int64(len(line))
		if day, n, ok := parseAccessLine(line); ok {
			days[day] += n
		}
	}
	return end, true, nil
}

// parseAccessLine reads the day and the body size from a line in nginx's "combined" format.
// The text before the request is partly chosen by the visitor (the user name), so the date is
// the last bracket before the first quote; nginx escapes quotes inside variables.
func parseAccessLine(line string) (day string, bytes int64, ok bool) {
	before, rest, found := strings.Cut(line, `"`)
	if !found {
		return "", 0, false
	}
	open := strings.LastIndexByte(before, '[')
	if open < 0 {
		return "", 0, false
	}
	stamp, _, found := strings.Cut(before[open+1:], "]")
	if !found {
		return "", 0, false
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", stamp)
	if err != nil {
		return "", 0, false
	}
	_, after, found := strings.Cut(rest, `"`)
	if !found {
		return "", 0, false
	}
	fields := strings.Fields(after)
	if len(fields) < 2 {
		return "", 0, false
	}
	n, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || n < 0 {
		return "", 0, false
	}
	return t.UTC().Format("2006-01-02"), n, true
}
