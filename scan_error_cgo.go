//go:build cgo

package minirehs

import (
	"errors"

	pcrelite "github.com/VillanCh/go-pcre2-lite"
)

func classifyPCREErrorCategory(err error) (string, bool) {
	switch {
	case errors.Is(err, pcrelite.ErrMatchLimit):
		return "match_limit", true
	case errors.Is(err, pcrelite.ErrDepthLimit):
		return "depth_limit", true
	case errors.Is(err, pcrelite.ErrBadUTF):
		return "bad_utf", true
	case errors.Is(err, pcrelite.ErrNoMemory):
		return "out_of_memory", true
	case errors.Is(err, pcrelite.ErrClosed):
		return "closed", true
	default:
		return "", false
	}
}

func extractPCRENativeCode(err error) *int {
	var native *pcrelite.MatchError
	if errors.As(err, &native) {
		code := native.Code
		return &code
	}
	return nil
}

func isPCREExecutionLimit(err error) bool {
	return errors.Is(err, pcrelite.ErrMatchLimit) || errors.Is(err, pcrelite.ErrDepthLimit)
}
