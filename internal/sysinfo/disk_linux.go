//go:build linux

package sysinfo

import "syscall"

func diskUsage(path string) (total, used uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	total = st.Blocks * uint64(st.Bsize)             //nolint:gosec // G115: the block size is positive
	used = (st.Blocks - st.Bfree) * uint64(st.Bsize) //nolint:gosec // G115: the block size is positive
	return
}
