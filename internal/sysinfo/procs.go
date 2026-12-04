package sysinfo

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// UserUsage is what the processes of one system user take at the moment.
type UserUsage struct {
	CPUPercent  float64 // 100 = one core
	MemoryBytes uint64  // private resident memory: pages shared between processes are not counted
	Processes   int
}

type proc struct {
	uid                int
	ticks, start, anon uint64
}

// parsePidStat reads CPU ticks and the start time from /proc/<pid>/stat. The command name may hold
// spaces and parentheses, so the fields are counted from the last ")".
func parsePidStat(s string) (ticks, start uint64, ok bool) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, 0, false
	}
	user, err1 := strconv.ParseUint(f[11], 10, 64)
	system, err2 := strconv.ParseUint(f[12], 10, 64)
	start, err3 := strconv.ParseUint(f[19], 10, 64)
	return user + system, start, err1 == nil && err2 == nil && err3 == nil
}

// parsePidStatus reads the real user id and the memory from /proc/<pid>/status.
func parsePidStatus(s string) (uid int, memory uint64, ok bool) {
	var rss, anon uint64
	hasAnon := false
	for _, line := range strings.Split(s, "\n") {
		k, rest, found := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !found || len(f) == 0 {
			continue
		}
		switch k {
		case "Uid":
			n, err := strconv.Atoi(f[0])
			uid, ok = n, err == nil
		case "VmRSS":
			rss, _ = strconv.ParseUint(f[0], 10, 64)
		case "RssAnon":
			anon, _ = strconv.ParseUint(f[0], 10, 64)
			hasAnon = true
		}
	}
	if !hasAnon { // kernels before 4.5
		anon = rss
	}
	return uid, anon * 1024, ok
}

// readProcs lists the processes under procRoot. One that ends while being read is left out.
func readProcs(procRoot string) map[int]proc {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	out := map[int]proc{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(procRoot, e.Name())
		ticks, start, ok1 := parsePidStat(read(dir, "stat"))
		uid, mem, ok2 := parsePidStatus(read(dir, "status"))
		if ok1 && ok2 {
			out[pid] = proc{uid: uid, ticks: ticks, start: start, anon: mem}
		}
	}
	return out
}

// byUser adds the processes up per user. CPU is the share of all ticks the machine had between the
// two samples; a process that started in between counts with everything it has used.
func byUser(prev, cur map[int]proc, totalTicks uint64, numCPU int) map[int]UserUsage {
	out := map[int]UserUsage{}
	for pid, p := range cur {
		u := out[p.uid]
		u.Processes++
		u.MemoryBytes += p.anon
		if prev != nil && totalTicks > 0 {
			used := p.ticks
			if old, ok := prev[pid]; ok && old.start == p.start {
				used = 0
				if p.ticks > old.ticks {
					used = p.ticks - old.ticks
				}
			}
			u.CPUPercent += 100 * float64(numCPU) * float64(used) / float64(totalTicks)
		}
		out[p.uid] = u
	}
	return out
}
