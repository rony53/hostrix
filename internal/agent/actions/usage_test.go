package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func collect(t *testing.T, e *Env, a proto.UsageArgs) proto.UsageResult {
	t.Helper()
	out, err := usageCollect(context.Background(), e, raw(t, a))
	if err != nil {
		t.Fatal(err)
	}
	return out.(proto.UsageResult)
}

func logLine(date, bytes string) string {
	// the user field is chosen by the visitor: it must not shift the columns
	return `203.0.113.9 - a [01/Jan/1999:00:00:00 +0000] x [` + date + `] "GET /a HTTP/1.1" 200 ` + bytes + ` "-" "agent 999"` + "\n"
}

func TestUsageDisk(t *testing.T) {
	e, _ := testEnv(t)
	home := e.home("alice")
	put(t, filepath.Join(home, "domains/a.test/public_html/index.html"), strings.Repeat("a", 1000))
	put(t, filepath.Join(home, "mail/a.test/info/new/1"), strings.Repeat("m", 300))
	outside := filepath.Join(t.TempDir(), "big")
	put(t, filepath.Join(outside, "f"), strings.Repeat("z", 100000))
	if err := os.Symlink(outside, filepath.Join(home, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	r := collect(t, e, proto.UsageArgs{Username: "alice", UID: 10000, Disk: true})
	if r.Disk == nil || r.Disk.MailBytes != 300 {
		t.Fatalf("disk: %+v", r.Disk)
	}
	if r.Disk.FilesBytes < 1300 || r.Disk.FilesBytes > 2000 {
		t.Errorf("files bytes %d: a symlink must not be followed", r.Disk.FilesBytes)
	}
	if r.Disk.Inodes < 8 {
		t.Errorf("inodes %d", r.Disk.Inodes)
	}
}

func TestUsageBandwidthIsCountedOnce(t *testing.T) {
	e, _ := testEnv(t)
	e.Paths.LogDir = t.TempDir()
	log := filepath.Join(e.Paths.LogDir, "a.test.access.log")
	first := logLine("01/Dec/2026:10:00:00 +0000", "100") + logLine("01/Dec/2026:23:30:00 -0200", "40")
	put(t, log, first+"198.51.100.1 - - [02/Dec/2026:10:00:00 +0000] \"GET / HT") // a line still being written
	args := func(c proto.UsageCursor) proto.UsageArgs {
		return proto.UsageArgs{Username: "alice", UID: 10000, Logs: []proto.UsageCursor{c}}
	}

	r := collect(t, e, args(proto.UsageCursor{Domain: "a.test"}))
	l := r.Logs[0]
	if l.Days["2026-12-01"] != 100 || l.Days["2026-12-02"] != 40 || len(l.Days) != 2 {
		t.Fatalf("days (UTC): %v", l.Days)
	}
	if l.Offset != int64(len(first)) {
		t.Errorf("offset %d, want %d", l.Offset, len(first))
	}
	if again := collect(t, e, args(l.UsageCursor)).Logs[0]; len(again.Days) != 0 || again.Offset != l.Offset {
		t.Errorf("counted twice: %+v", again)
	}

	more := logLine("03/Dec/2026:10:00:00 +0000", "7")
	put(t, log, first+more)
	if n := collect(t, e, args(l.UsageCursor)).Logs[0]; n.Days["2026-12-03"] != 7 || len(n.Days) != 1 {
		t.Errorf("appended lines: %v", n.Days)
	}

	// rotation: the old file moved to .1 still has unread lines, the new one starts over
	put(t, log+".1", first+more)
	put(t, log, logLine("04/Dec/2026:10:00:00 +0000", "5"))
	n := collect(t, e, args(l.UsageCursor)).Logs[0]
	if n.Days["2026-12-03"] != 7 || n.Days["2026-12-04"] != 5 || len(n.Days) != 2 {
		t.Errorf("after rotation: %v", n.Days)
	}
}

func TestUsageRejectsPaths(t *testing.T) {
	e, _ := testEnv(t)
	for _, d := range []string{"../etc/passwd", "a.test/../../x", "A.TEST"} {
		_, err := usageCollect(context.Background(), e, raw(t, proto.UsageArgs{Username: "alice", UID: 10000, Logs: []proto.UsageCursor{{Domain: d}}}))
		if err == nil {
			t.Errorf("accepted domain %q", d)
		}
	}
	if _, err := usageCollect(context.Background(), e, raw(t, proto.UsageArgs{Username: "root", UID: 0, Disk: true})); err == nil {
		t.Error("accepted root")
	}
}

func TestUsageTrafficSurvivesAFailedDiskScan(t *testing.T) {
	e, _ := testEnv(t)
	e.Paths.LogDir = t.TempDir()
	put(t, filepath.Join(e.Paths.LogDir, "a.test.access.log"), logLine("01/Dec/2026:10:00:00 +0000", "100"))
	r := collect(t, e, proto.UsageArgs{Username: "nohome", UID: 10000, Disk: true, Logs: []proto.UsageCursor{{Domain: "a.test"}}})
	if r.Disk != nil || len(r.Warnings) != 1 || len(r.Logs) != 1 || r.Logs[0].Days["2026-12-01"] != 100 {
		t.Errorf("result: %+v", r)
	}
}
