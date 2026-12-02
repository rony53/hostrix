//go:build !linux

package sysinfo

func diskUsage(path string) (total, used uint64) { return 0, 0 }
