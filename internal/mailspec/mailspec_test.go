package mailspec

import (
	"strings"
	"testing"
)

func TestLocalPart(t *testing.T) {
	for _, ok := range []string{"info", "a", "john.doe", "sales-bd", "x_1", strings.Repeat("a", 64)} {
		if err := LocalPart(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Info", ".a", "a.", "a..b", "a b", "a@b", "a/b", "../x", "a'b", "a%u", "a+tag", "a\n", strings.Repeat("a", 65)} {
		if err := LocalPart(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDKIMKeyAndRecord(t *testing.T) {
	key, err := GenerateDKIM()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(key), "PRIVATE KEY") {
		t.Fatalf("not a PEM private key")
	}
	rec, err := DKIMRecord(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rec, "v=DKIM1; k=rsa; p=MIIB") {
		t.Errorf("record: %s", rec)
	}
	if strings.ContainsAny(rec, "\n\"") {
		t.Errorf("record must be a single unquoted line: %q", rec)
	}
}

func TestDKIMRecordRefusesGarbage(t *testing.T) {
	for _, bad := range [][]byte{nil, []byte("hello"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")} {
		if _, err := DKIMRecord(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
