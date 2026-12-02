package sysinfo

import (
	"math"
	"testing"
)

func TestParsers(t *testing.T) {
	a, ok := parseStat("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 1 1 1\n")
	if !ok || a.total != 1000 || a.busy != 200 {
		t.Fatalf("a=%+v", a)
	}
	b, _ := parseStat("cpu  200 0 200 1600 0 0 0 0 0 0\n")
	if p := cpuPercent(a, b); math.Abs(p-20) > 0.01 {
		t.Errorf("cpu%% = %v want 20", p)
	}
	if cpuPercent(b, a) != 0 {
		t.Error("counter going backwards must yield 0")
	}
	total, used, st, su := parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 200 kB\nSwapFree: 50 kB\n")
	if total != 1000*1024 || used != 600*1024 || st != 200*1024 || su != 150*1024 {
		t.Errorf("mem %d %d %d %d", total, used, st, su)
	}
	if l := parseLoad("0.50 1.25 2.00 1/100 999"); l != [3]float64{0.5, 1.25, 2} {
		t.Errorf("load %v", l)
	}
	if u := parseUptime("12345.67 9999.1"); u != 12345.67 {
		t.Errorf("uptime %v", u)
	}
	rx, tx := parseNetDev("Inter-|   Receive\n face |bytes packets\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n")
	if rx != 100 || tx != 200 {
		t.Errorf("net %d %d", rx, tx)
	}
	if _, ok := parseStat("garbage"); ok {
		t.Error("garbage must not parse")
	}
}
