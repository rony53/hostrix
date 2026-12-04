package mdb

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func all(t *testing.T, in string) []string {
	t.Helper()
	sp := NewSplitter(iotest.OneByteReader(strings.NewReader(in)), 1<<20) // byte-at-a-time stresses buffer edges
	var out []string
	for {
		s, err := sp.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		out = append(out, s)
	}
}

func eq(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d stmts %q want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("stmt %d: %q want %q", i, got[i], want[i])
		}
	}
}

func TestSplitBasics(t *testing.T) {
	eq(t, all(t, "CREATE TABLE a (id INT);\nINSERT INTO a VALUES (1);\n"), "CREATE TABLE a (id INT)", "INSERT INTO a VALUES (1)")
	eq(t, all(t, "SELECT 1"), "SELECT 1")
	eq(t, all(t, "  \n\n ;;  SELECT 2 ; "), "SELECT 2")
}

func TestSplitQuotes(t *testing.T) {
	eq(t, all(t, `INSERT INTO t VALUES ('a;b', "c;d", `+"`e;f`"+`);SELECT 1;`),
		`INSERT INTO t VALUES ('a;b', "c;d", `+"`e;f`"+`)`, "SELECT 1")
	eq(t, all(t, `INSERT INTO t VALUES ('it''s; ok');SELECT 2;`), `INSERT INTO t VALUES ('it''s; ok')`, "SELECT 2")
	eq(t, all(t, `INSERT INTO t VALUES ('back\'slash; still');SELECT 3;`), `INSERT INTO t VALUES ('back\'slash; still')`, "SELECT 3")
	eq(t, all(t, `INSERT INTO t VALUES ('x\\');SELECT 4;`), `INSERT INTO t VALUES ('x\\')`, "SELECT 4")
}

func TestSplitComments(t *testing.T) {
	in := "-- a comment; with semicolon\nSELECT 1; # another; one\nSELECT 2; /* block; comment */ SELECT 3;\n--no-space is not a comment;\n"
	got := all(t, in)
	eq(t, got, "SELECT 1", "SELECT 2", "SELECT 3", "--no-space is not a comment")
	// executable comments are preserved for the server
	eq(t, all(t, "/*!40101 SET NAMES utf8mb4 */;\nSELECT 5;"), "/*!40101 SET NAMES utf8mb4 */", "SELECT 5")
	eq(t, all(t, "/*M!100100 SET x=1 */;"), "/*M!100100 SET x=1 */")
}

func TestSplitDelimiter(t *testing.T) {
	in := "DELIMITER ;;\nCREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN SET NEW.x = 1; SET NEW.y = 2; END;;\nDELIMITER ;\nSELECT 9;\n"
	eq(t, all(t, in), "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN SET NEW.x = 1; SET NEW.y = 2; END", "SELECT 9")
	eq(t, all(t, "delimiter //\nSELECT 1//\ndelimiter ;\nSELECT 2;"), "SELECT 1", "SELECT 2")
	// a statement merely starting with "d" is untouched
	eq(t, all(t, "DROP TABLE x;\nDELETE FROM y;\ndescribe z;"), "DROP TABLE x", "DELETE FROM y", "describe z")
	if _, err := NewSplitter(strings.NewReader("DELIMITER 'x'\n"), 100).Next(); err == nil {
		t.Error("quoted delimiter accepted")
	}
}

// Client-only commands are not interpreted by us: they are passed to the server as (invalid) SQL, never executed.
func TestClientCommandsAreJustSQL(t *testing.T) {
	got := all(t, "\\! id;\nsystem id;\nsource /etc/passwd;\nSELECT 1;")
	if len(got) != 4 || got[0] != `\! id` || got[1] != "system id" || got[2] != "source /etc/passwd" {
		t.Errorf("%q", got)
	}
}

func TestSplitLimitsAndErrors(t *testing.T) {
	if _, err := NewSplitter(strings.NewReader("SELECT '"+strings.Repeat("a", 5000)+"';"), 1000).Next(); err == nil {
		t.Error("oversize statement accepted")
	}
	if _, err := NewSplitter(strings.NewReader("SELECT 'unterminated"), 1000).Next(); err == nil {
		// unterminated string at EOF yields the partial text as a statement (the server will reject it)
		t.Log("partial statement returned; server rejects it")
	}
	if _, err := NewSplitter(strings.NewReader("/* never closed"), 1000).Next(); err == nil {
		t.Error("unterminated comment accepted")
	}
	// a large realistic dump line
	long := "INSERT INTO t VALUES " + strings.Repeat("(1,'x;y'),", 20000) + "(2,'z');"
	got := all(t, long)
	if len(got) != 1 || !strings.HasSuffix(got[0], "(2,'z')") {
		t.Errorf("long statement: %d parts", len(got))
	}
}
