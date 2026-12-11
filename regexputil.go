//go:build cgo

package minirehs

import (
	"errors"
	"regexp"
	"sync"
	"unsafe"

	regexp2 "github.com/VillanCh/go-pcre2-lite/regexp2"
)

// dualRegexp wraps Go's standard library RE2 engine as primary and falls back to
// VillanCh/go-pcre2-lite/regexp2 for PCRE2-only constructs (lookaround, backrefs).
type dualRegexp struct {
	raw  string
	once sync.Once
	re   *regexp.Regexp
	re2  *regexp2.Regexp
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
			return
		}
		if re2, err := regexp2.Compile(d.raw, regexp2.None); err == nil {
			d.re2 = re2
		}
	})
}

func (d *dualRegexp) CanUse() bool {
	if d == nil {
		return false
	}
	d.init()
	return d.re != nil || d.re2 != nil
}

func (d *dualRegexp) Match(b []byte) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.Match(b), nil
	}
	if d.re2 != nil {
		return d.re2.MatchBytes(b)
	}
	return false, errors.New("minirehs: no usable regexp")
}

func (d *dualRegexp) MatchString(s string) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.MatchString(s), nil
	}
	if d.re2 != nil {
		return d.re2.MatchString(s)
	}
	return false, errors.New("minirehs: no usable regexp")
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
	if d.re2 == nil {
		return nil, errors.New("minirehs: no usable regexp")
	}
	return d.re2.FindAllByteIndex(b, n)
}

func (d *dualRegexp) FindAllMatchIndex(s string) ([][]int, error) {
	if d == nil {
		return nil, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.FindAllStringIndex(s, -1), nil
	}
	if d.re2 == nil {
		return nil, errors.New("minirehs: no usable regexp")
	}
	var view []byte
	if len(s) > 0 {
		view = unsafe.Slice(unsafe.StringData(s), len(s))
	}
	spans, err := d.re2.FindAllByteIndex(view, -1)
	if len(spans) == 0 {
		return nil, err
	}
	results := make([][]int, len(spans))
	for i, sp := range spans {
		results[i] = []int{sp[0], sp[1]}
	}
	return results, err
}
