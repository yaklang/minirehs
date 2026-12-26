package ragel

import "errors"

// RequestFormPlan frames captured form/query arguments. The first '='
// and raw ampersands delimit fields. HTML references are
// indivisible in values only. Names use the supplied FormPlan. Values
// share the permissive, case-preserving percent projection.
type RequestFormPlan struct {
	form  *FormPlan
	wire  *PercentPlan
	limit int
}

func CompileRequestFormPlan(form *FormPlan, wire *PercentPlan, maxFields int) (*RequestFormPlan, error) {
	if form == nil || form.names == nil || form.literalPlus || form.objects != nil || form.assignment != nil || wire == nil ||
		wire.options != (PercentOptions{AllowMalformed: true, PlusAsSpace: true}) || maxFields <= 0 {
		return nil, errors.New("ragel: invalid request form declaration")
	}
	return &RequestFormPlan{form, wire, maxFields}, nil
}

// Value projects another explicitly requested layer. The origin table
// indexes up to 16384 input bytes. Buffers must not alias src.
func (p *RequestFormPlan) Value(src, data []byte, positions []uint16) RequestValue {
	var x requestValueState
	x.begin(p.wire, 0, data, positions)
	for _, c := range src {
		x.put(c)
	}
	return x.finish()
}

type RequestPair struct {
	FormPair
	Value RequestValue
}

// RequestFormReader reserves at most ten bytes while deciding whether
// '&' is a separator. A rejected candidate contributes to the next key,
// never to both fields. The previous value remains readable until Next.
type RequestFormReader struct {
	p            *RequestFormPlan
	pos, fields  int
	key          formScan
	pair         FormPair
	value        requestValueState
	data         []byte
	positions    []uint16
	ref          [10]byte
	nref         int
	active, done bool
	status       GrammarStatus
}

func (r *RequestFormReader) Reset(p *RequestFormPlan, base int, data []byte, positions []uint16) error {
	if p == nil || len(data) == 0 || len(positions) < len(data) {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	*r = RequestFormReader{p: p, pos: base, data: data, positions: positions}
	return nil
}
func (r *RequestFormReader) Done() bool { return r.done }
func (r *RequestFormReader) Status() GrammarStatus {
	s := r.status
	if r.p != nil && !r.done {
		s |= Partial
		if r.active && r.pair.Equal >= 0 {
			s |= r.value.Status
			if r.nref != 0 || r.value.pending != 0 {
				s |= Pending
			}
		}
	}
	return s
}

func (r *RequestFormReader) keyBytes(b []byte, start int) bool {
	r.key.pos = start
	complete := r.key.read(r.p.form, b, false, &r.pair, nil, nil, r.active)
	r.active = true
	if r.pair.Equal >= 0 {
		r.value.begin(r.p.wire, r.pair.Equal+1, r.data, r.positions)
	}
	return complete
}

func (r *RequestFormReader) valueByte(c byte) {
	if r.value.RawStart == r.value.RawEnd && c == r.p.form.root && c != 0 {
		r.pair.Rooted = true
	} else {
		r.pair.ValueFlags |= uint16(r.p.form.value[c])
	}
	r.value.put(c)
}

func (r *RequestFormReader) commit(end int, out *RequestPair) {
	r.pair.End = end
	*out = RequestPair{FormPair: r.pair}
	if r.pair.Equal >= 0 {
		out.Value = r.value.finish()
		out.Plus = out.Plus || r.key.details.KeyPlus || out.Value.view.trace.literalPlus
		r.status |= out.Value.Status
	}
	r.active = false
	r.fields++
}

func (r *RequestFormReader) split(out *RequestPair) {
	at := r.pos - r.nref
	r.commit(at, out)
	if r.nref > 1 {
		r.keyBytes(r.ref[1:r.nref], at+1)
	}
	r.nref = 0
}

// Next may have consumed a bounded prefix of the following key. Advance
// by used, not by End. A final empty call releases any pending field.
func (r *RequestFormReader) Next(src []byte, final bool, out *RequestPair) (used int, ok bool, err error) {
	if r.p == nil || out == nil || r.done {
		return 0, false, errGrammarLifecycle
	}
	if len(src) > startUnset-r.pos {
		return 0, false, errGrammarOffset
	}
	if r.fields == r.p.limit {
		if r.active || len(src) > 0 {
			r.status |= Overflow
		}
		r.pos += len(src)
		r.done = final
		return len(src), false, nil
	}
	for used < len(src) {
		c := src[used]
		if !r.active || r.pair.Equal < 0 {
			end := r.keyBytes(src[used:used+1], r.pos)
			used++
			r.pos++
			if end {
				r.commit(r.pos-1, out)
				return used, true, nil
			}
			continue
		}
		if r.nref != 0 {
			if c == ';' {
				r.ref[r.nref] = c
				if _, complete := requestEntity(r.ref[:r.nref+1]); complete {
					for _, b := range r.ref[:r.nref+1] {
						r.valueByte(b)
					}
					r.nref = 0
					used++
					r.pos++
					continue
				}
			}
			if r.nref == len(r.ref)-1 || !isAlphaASCII(c) && (c < '0' || c > '9') && c != '#' {
				r.split(out)
				return used, true, nil
			}
			r.ref[r.nref] = c
			r.nref++
		} else if r.p.form.value[c]&formActionEnd != 0 {
			r.ref[0] = c
			r.nref = 1
		} else {
			r.valueByte(c)
		}
		used++
		r.pos++
	}
	if !final {
		return used, false, nil
	}
	if r.nref != 0 {
		r.split(out)
		r.done = !r.active
		return used, true, nil
	}
	if r.active {
		if r.pair.Equal < 0 {
			r.key.read(r.p.form, nil, true, &r.pair, nil, nil, true)
		}
		r.commit(r.pos, out)
		ok = true
	}
	r.done = true
	return used, ok, nil
}

// Syntax and printable conversion differ for a numeric reference.
// A complete numeric reference always owns its '&', including non-ASCII.
func requestEntity(b []byte) (byte, bool) {
	if len(b) < 4 || len(b) > 10 || b[0] != '&' || b[len(b)-1] != ';' {
		return 0, false
	}
	if b[1] != '#' {
		c, n := decodeHTMLEntity(b)
		switch c {
		case '\'', '"', '&', '<', '>':
			return c, n == len(b)
		}
		return 0, false
	}
	digits, base := b[2:len(b)-1], 10
	if digits[0]|32 == 'x' {
		digits, base = digits[1:], 16
	}
	if len(digits) == 0 {
		return 0, false
	}
	n := 0
	for _, c := range digits {
		d := unhexByte(c)
		if d < 0 || d >= base {
			return 0, false
		}
		n = n*base + d
	}
	if n < 0x20 || n >= 0x7f {
		return 0, true
	}
	return byte(n), true
}

// FoldRequestEntities consumes one layer. The input is a distinct
// derived view. A missing semicolon cannot start an unbounded search.
func FoldRequestEntities(src, dst []byte) (int, bool) {
	n := 0
	changed := false
	for i := 0; i < len(src); i++ {
		if n == len(dst) {
			return 0, false
		}
		c := src[i]
		if c == '&' {
			for j := i + 1; j < len(src) && j-i < 10; j++ {
				if src[j] == '&' {
					break
				}
				if src[j] == ';' {
					if v, ok := requestEntity(src[i : j+1]); ok && v != 0 {
						c = v
						i = j
						changed = true
					}
					break
				}
			}
		}
		dst[n] = c
		n++
	}
	return n, changed
}
