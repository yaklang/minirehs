//go:build !cgo

package minirehs

import "testing"

func programMergedSingletonMode(_ testing.TB, _ Database) string {
	return "NoCGO"
}
