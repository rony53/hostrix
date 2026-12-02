//go:build linux

package actions

import (
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestDBDetails(t *testing.T) {
	s := newSvc(t)
	if _, err := s.call(t, dbDetails, aliceA, proto.DBDetailsArgs{Owner: alice, Name: "alice_shop"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"information_schema.schemata", "information_schema.events", "information_schema.triggers", "information_schema.routines", "'alice_shop'"} {
		if s.sql.has(want) == 0 {
			t.Errorf("missing query: %s", want)
		}
	}
	before := len(s.sql.stmts)
	for _, bad := range []string{"bobby_shop", "alice_x' OR '1'='1", "mysql"} {
		if _, err := s.call(t, dbDetails, aliceA, proto.DBDetailsArgs{Owner: alice, Name: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, q := range s.sql.stmts[before:] {
		if q != "SELECT VERSION(), @@sql_mode, @@socket" {
			t.Errorf("a refused name reached SQL: %s", q)
		}
	}
}
