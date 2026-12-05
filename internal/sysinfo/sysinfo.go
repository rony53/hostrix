// Package sysinfo collects dashboard metrics from /proc (CPU, memory, load, uptime, network, disk).
package sysinfo

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Stats struct {
	Hostname   string     `json:"hostname"`
	NumCPU     int        `json:"num_cpu"`
	CPUPercent float64    `json:"cpu_percent"`
	Load       [3]float64 `json:"load"`
	MemTotal   uint64     `json:"mem_total"`
	MemUsed    uint64     `json:"mem_used"`
	SwapTotal  uint64     `json:"swap_total"`
	SwapUsed   uint64     `json:"swap_used"`
	DiskTotal  uint64     `json:"disk_total"`
	DiskUsed   uint64     `json:"disk_used"`
	NetRxBytes uint64     `json:"net_rx_bytes"`
	NetTxBytes uint64     `json:"net_tx_bytes"`
	UptimeSecs float64    `json:"uptime_secs"`
	SampledAt  string     `json:"sampled_at"`
}

// cpuTimes holds the aggregate counters of the first line of /proc/stat.
type cpuTimes struct{ busy, total uint64 }

func parseStat(s string) (cpuTimes, bool) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var v []uint64
		for _, x := range f[1:] {
			n, err := strconv.ParseUint(x, 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			v = append(v, n)
		}
		var total uint64
		for i, n := range v {
			if i < 8 { // user nice system idle iowait irq softirq steal (guest already counted in user)
				total += n
			}
		}
		idle := v[3]
		if len(v) > 4 {
			idle += v[4]
		}
		return cpuTimes{busy: total - idle, total: total}, true
	}
	return cpuTimes{}, false
}

func cpuPercent(a, b cpuTimes) float64 {
	if b.total <= a.total {
		return 0
	}
	return 100 * float64(b.busy-a.busy) / float64(b.total-a.total)
}

func parseMeminfo(s string) (total, used, swapTotal, swapUsed uint64) {
	m := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(f[0], 10, 64)
		m[k] = n * 1024
	}
	total = m["MemTotal"]
	avail, ok := m["MemAvailable"]
	if !ok {
		avail = m["MemFree"] + m["Buffers"] + m["Cached"]
	}
	if total > avail {
		used = total - avail
	}
	swapTotal = m["SwapTotal"]
	if swapTotal > m["SwapFree"] {
		swapUsed = swapTotal - m["SwapFree"]
	}
	return
}

func parseLoad(s string) (l [3]float64) {
	f := strings.Fields(s)
	for i := 0; i < 3 && i < len(f); i++ {
		l[i], _ = strconv.ParseFloat(f[i], 64)
	}
	return
}

func parseUptime(s string) float64 {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

// parseNetDev sums rx/tx bytes over all non-loopback interfaces.
func parseNetDev(s string) (rx, tx uint64) {
	for _, line := range strings.Split(s, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(name) == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(f[0], 10, 64)
		t, _ := strconv.ParseUint(f[8], 10, 64)
		rx += r
		tx += t
	}
	return
}

func read(root, name string) string {
	b, _ := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // G304: fixed names under the proc or sys root
	return string(b)
}

// collect gathers a snapshot from procRoot (normally /proc). CPU percent is filled by the Sampler.
func collect(procRoot string) (Stats, cpuTimes) {
	var s Stats
	s.NumCPU = runtime.NumCPU()
	s.Hostname, _ = os.Hostname()
	s.MemTotal, s.MemUsed, s.SwapTotal, s.SwapUsed = parseMeminfo(read(procRoot, "meminfo"))
	s.Load = parseLoad(read(procRoot, "loadavg"))
	s.UptimeSecs = parseUptime(read(procRoot, "uptime"))
	s.NetRxBytes, s.NetTxBytes = parseNetDev(read(procRoot, "net/dev"))
	s.DiskTotal, s.DiskUsed = diskUsage("/")
	c, _ := parseStat(read(procRoot, "stat"))
	return s, c
}

// Sampler refreshes stats in the background so API calls never block on /proc reads.
type Sampler struct {
	mu   sync.RWMutex
	cur  Stats
	last cpuTimes
	// processes of the last sample and what they add up to per user id
	procs map[int]proc
	users map[int]UserUsage
	root  string
}

func NewSampler() *Sampler { return NewSamplerAt("/proc") }

// NewSamplerAt reads from another proc tree (tests).
func NewSamplerAt(procRoot string) *Sampler { return &Sampler{root: procRoot} }

// User returns what the processes of a system user took in the last sample.
func (s *Sampler) User(uid int) UserUsage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.users[uid]
}

// Sample takes one measurement now.
func (s *Sampler) Sample() {
	st, c := collect(s.root)
	procs := readProcs(s.root)
	st.SampledAt = time.Now().UTC().Format(time.RFC3339)
	s.mu.Lock()
	if s.last.total != 0 {
		st.CPUPercent = cpuPercent(s.last, c)
	}
	var ticks uint64
	if c.total > s.last.total {
		ticks = c.total - s.last.total
	}
	s.users, s.procs = byUser(s.procs, procs, ticks, st.NumCPU), procs
	s.last, s.cur = c, st
	s.mu.Unlock()
}

// Run samples every interval until ctx is done.
func (s *Sampler) Run(ctx context.Context, every time.Duration) {
	s.Sample()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sample()
		}
	}
}

// Latest returns the most recent snapshot.
func (s *Sampler) Latest() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}
