package cronspec

import (
	"strings"
	"testing"
)

func TestOnCalendar(t *testing.T) {
	for in, want := range map[string]string{
		"* * * * *":      "*-*-* *:*:00",
		"0 3 * * *":      "*-*-* 03:00:00",
		"*/15 * * * *":   "*-*-* *:00,15,30,45:00",
		"30 2 1,15 * *":  "*-*-01,15 02:30:00",
		"0 0 * 6 *":      "*-06-* 00:00:00",
		"0 9 * * 1-5":    "Mon,Tue,Wed,Thu,Fri *-*-* 09:00:00",
		"0 9 * * 0":      "Sun *-*-* 09:00:00",
		"0 9 * * 7":      "Sun *-*-* 09:00:00",
		"5 4 1 * 1":      "*-*-01 04:05:00|Mon *-*-* 04:05:00",
		"10-12 0 * * *":  "*-*-* 00:10,11,12:00",
		"0 8-20/6 * * *": "*-*-* 08,14,20:00:00",
	} {
		got, err := OnCalendar(in)
		if err != nil || strings.Join(got, "|") != want {
			t.Errorf("%q = %q, %v; want %q", in, strings.Join(got, "|"), err, want)
		}
	}
	for _, bad := range []string{"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
		"a * * * *", "*/0 * * * *", "5-1 * * * *", "-1 * * * *", "* * * * *;reboot", "@daily", "1,,2 * * * *"} {
		if _, err := OnCalendar(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCommand(t *testing.T) {
	if c, err := Command("  php ~/domains/x/public_html/cron.php >/dev/null  "); err != nil || !strings.HasPrefix(c, "php ") {
		t.Errorf("%q %v", c, err)
	}
	for _, bad := range []string{"", "   ", "a\nb", "a\rb", "a\x00b", "a b", strings.Repeat("x", MaxCommand+1)} {
		if _, err := Command(bad); err == nil {
			t.Errorf("%.20q accepted", bad)
		}
	}
}
