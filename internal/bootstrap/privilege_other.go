//go:build !linux

package bootstrap

// EnsureNonRoot is a no-op on non-Linux platforms (container privilege drop applies to Linux).
func EnsureNonRoot() error {
	return nil
}
