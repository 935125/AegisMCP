//go:build !windows && !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package instance

import "fmt"

func acquireFile(string) (func() error, error) {
	return nil, fmt.Errorf("instance: kernel file locking is unsupported on this platform")
}
