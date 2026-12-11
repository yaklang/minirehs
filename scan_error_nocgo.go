//go:build !cgo

package minirehs

func classifyPCREErrorCategory(_ error) (string, bool) { return "", false }
func extractPCRENativeCode(_ error) *int               { return nil }
func isPCREExecutionLimit(_ error) bool                { return false }
