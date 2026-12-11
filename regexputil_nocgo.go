//go:build !cgo

package minirehs

import (
	"errors"
	"regexp"
	"sync"
)

// dualRegexp provides the pure-Go RE2 implementation when built with CGO_ENABLED=0.
// PCRE2-only constructs require CGO_ENABLED=1 (go-pcre2-lite).
type dualRegexp struct {
	raw  string
	once sync.Once
	re   *regexp.Regexp
}

func newDualRegexp(raw string) *dualRegexp {
	return &dualRegexp{raw: raw}
}

func (d *dualRegexp) init() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		if re, err := regexp.Compile(d.raw); err == nil {
			d.re = re
		}
	})
}

func (d *dualRegexp) CanUse() bool {
	if d == nil {
		return false
	}
	d.init()
	return d.re != nil
}

func (d *dualRegexp) Match(b []byte) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.Match(b), nil
	}
	return false, errors.New("minirehs: PCRE2 fallback requires CGO_ENABLED=1")
}

func (d *dualRegexp) MatchString(s string) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.MatchString(s), nil
	}
	return false, errors.New("minirehs: PCRE2 fallback requires CGO_ENABLED=1")
}

func (d *dualRegexp) FindAllByteIndex(b []byte, n int) ([][2]int, error) {
	if d == nil {
		return nil, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		locs := d.re.FindAllIndex(b, n)
		if len(locs) == 0 {
			return nil, nil
		}
		out := make([][2]int, len(locs))
		for i, l := range locs {
			out[i] = [2]int{l[0], l[1]}
		}
		return out, nil
	}
	return nil, errors.New("minirehs: PCRE2 fallback requires CGO_ENABLED=1")
}

func (d *dualRegexp) FindAllMatchIndex(s string) ([][]int, error) {
	if d == nil {
		return nil, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.FindAllStringIndex(s, -1), nil
	}
	return nil, errors.New("minirehs: PCRE2 fallback requires CGO_ENABLED=1")
}
