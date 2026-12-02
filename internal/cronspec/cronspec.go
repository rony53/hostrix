// Package cronspec validates scheduled jobs (shared by the API and the agent) and translates the
// familiar five-field cron syntax into systemd calendar expressions.
package cronspec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hostrix/hostrix/internal/validate"
)

const MaxCommand = 1000

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

// Command accepts one shell line. It runs as the account's own user, so its content is not
// restricted, but it must not be able to continue onto further lines of the job script.
func Command(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > MaxCommand || !utf8.ValidString(s) {
		return "", bad("command must be 1-%d characters", MaxCommand)
	}
	for _, r := range s {
		if r != '\t' && (unicode.IsControl(r) || r == ' ' || r == ' ') {
			return "", bad("command must be a single line without control characters")
		}
	}
	return s, nil
}

type field struct {
	name     string
	min, max int
}

var fields = []field{{"minute", 0, 59}, {"hour", 0, 23}, {"day of month", 1, 31}, {"month", 1, 12}, {"day of week", 0, 7}}

// values expands one field. all is true when it does not restrict anything ("*").
func values(f field, s string) (list []int, all bool, err error) {
	if s == "*" {
		return nil, true, nil
	}
	set := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		rng, stepText, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			if step, err = number(stepText); err != nil || step < 1 || step > f.max {
				return nil, false, bad("%s: invalid step %q", f.name, stepText)
			}
		}
		lo, hi := f.min, f.max
		if rng != "*" {
			a, b, isRange := strings.Cut(rng, "-")
			if lo, err = number(a); err != nil {
				return nil, false, bad("%s: %q is not a number", f.name, a)
			}
			hi = lo
			if isRange {
				if hi, err = number(b); err != nil {
					return nil, false, bad("%s: %q is not a number", f.name, b)
				}
			} else if hasStep {
				hi = f.max
			}
		}
		if lo < f.min || hi > f.max || lo > hi {
			return nil, false, bad("%s must be within %d-%d", f.name, f.min, f.max)
		}
		for v := lo; v <= hi; v += step {
			set[v] = true
		}
	}
	for v := range set {
		list = append(list, v)
	}
	sort.Ints(list)
	return list, false, nil
}

func number(s string) (int, error) {
	if s == "" || len(s) > 2 || strings.TrimLeft(s, "0123456789") != "" {
		return 0, fmt.Errorf("not a number")
	}
	return strconv.Atoi(s)
}

func join(list []int, all bool, format string) string {
	if all {
		return "*"
	}
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = fmt.Sprintf(format, v)
	}
	return strings.Join(out, ",")
}

var weekdays = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// OnCalendar converts a five-field schedule. When both the day of month and the day of week are
// restricted, cron runs on either, which takes two systemd expressions.
func OnCalendar(schedule string) ([]string, error) {
	parts := strings.Fields(schedule)
	if len(parts) != 5 || len(schedule) > 200 {
		return nil, bad("a schedule has five fields: minute hour day month weekday")
	}
	var v [5][]int
	var all [5]bool
	for i, f := range fields {
		var err error
		if v[i], all[i], err = values(f, parts[i]); err != nil {
			return nil, err
		}
	}
	clock := join(v[1], all[1], "%02d") + ":" + join(v[0], all[0], "%02d") + ":00"
	month := join(v[3], all[3], "%02d")
	days := ""
	if !all[4] {
		on := map[int]bool{}
		for _, d := range v[4] {
			on[(d+6)%7] = true // cron: 0 and 7 are Sunday; here Monday is index 0
		}
		var names []string
		for i, n := range weekdays {
			if on[i] {
				names = append(names, n)
			}
		}
		days = strings.Join(names, ",") + " "
	}
	date := func(day string) string { return "*-" + month + "-" + day + " " + clock }
	switch {
	case !all[2] && !all[4]:
		return []string{date(join(v[2], false, "%02d")), days + date("*")}, nil
	case !all[4]:
		return []string{days + date("*")}, nil
	default:
		return []string{date(join(v[2], all[2], "%02d"))}, nil
	}
}
