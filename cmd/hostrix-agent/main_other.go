//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "hostrix-agent only runs on Linux")
	os.Exit(1)
}
