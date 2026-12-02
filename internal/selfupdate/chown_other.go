//go:build !linux

package selfupdate

func chownLike(string, string) error { return nil }
