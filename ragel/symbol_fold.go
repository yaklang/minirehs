package ragel

import "errors"

// UnitSource describes the production of a byte on a selected transport
// track. The value of a non-literal valid source is the source width of
// the whole unit (also for each of its UTF-8 continuation bytes).
type UnitSource uint8

const (
	UnitLiteral   UnitSource = 0
	UnitMapped    UnitSource = 1
	UnitEscape    UnitSource = 2
	UnitPercent   UnitSource = 3
	UnitUnicode   UnitSource = 6
	UnitSurrogate UnitSource = 12
	UnitInvalid   UnitSource = 255
)

// SymbolReducer is bounded state allocated once per workspace and track.
// Reset starts a physical field. At the first divergent unit the necessary
// prefix state moves to the new lane or Fork copies it into that lane.
// Step returning false retires this subscription until the next Reset;
// Seal still runs once if the track completes. Reducers never see a byte
// slice, the underlying cursor or another subscriber's mutable state.
type SymbolReducer interface {
	Reset()
	Fork(SymbolReducer)
	Step(byte, UnitSource) bool
	Seal() uint64
}

// SymbolFoldSpec binds a shared finite reduction to role masks. Set a bit
// for each participating FieldRole. Percent and escaped tracks reuse the
// active decoder (or install it if no other consumer has requested it).
type SymbolFoldSpec struct {
	RawRoles, PercentRoles, EscapedRoles uint64
	Percent                              *PercentPlan
	MinBytes, MaxBytes                   int
	New                                  func() SymbolReducer
}
type SymbolFold struct {
	spec  SymbolFoldSpec
	roles [MaxFieldRoles]uint8
}

func CompileSymbolFold(spec SymbolFoldSpec) (*SymbolFold, error) {
	if spec.New == nil || spec.RawRoles|spec.PercentRoles|spec.EscapedRoles == 0 || spec.MinBytes < 0 || spec.MaxBytes < max(1, spec.MinBytes) || spec.MaxBytes > viewScratchCap {
		return nil, errors.New("ragel: invalid symbol fold")
	}
	if spec.PercentRoles != 0 {
		p := spec.Percent
		if p == nil || p.options.AllowMalformed || p.options.PreserveEscapedNUL || p.options.Reject != [4]uint64{} {
			return nil, errors.New("ragel: unsupported symbol decoder")
		}
	}
	p := &SymbolFold{spec: spec}
	for role := range p.roles {
		bit := uint64(1) << role
		if spec.RawRoles&bit != 0 {
			p.roles[role] |= 1 << ViewRaw
		}
		if spec.PercentRoles&bit != 0 {
			p.roles[role] |= 1 << ViewPercent
		}
		if spec.EscapedRoles&bit != 0 {
			p.roles[role] |= 1 << ViewJSON
		}
	}
	return p, nil
}

func (b *Builder) ObserveSymbolFold(p *SymbolFold) error {
	if p == nil || p.spec.New == nil {
		return errors.New("ragel: missing symbol fold")
	}
	u := b.viewTerms
	cfg := new(scopeProgram)
	if u.scopes != nil {
		*cfg = *u.scopes
		if cfg.fold != nil && cfg.fold != p {
			return errors.New("ragel: conflicting symbol fold")
		}
	}
	if p.spec.PercentRoles != 0 {
		if u.percent != nil && (p.spec.Percent.options != u.percent.options || p.spec.MaxBytes > u.pctLimit) {
			return errors.New("ragel: incompatible symbol percent track")
		}
		if u.percent == nil {
			u.percent, u.pctLimit = p.spec.Percent, p.spec.MaxBytes
		}
	}
	if p.spec.EscapedRoles != 0 {
		if u.jsonLimit != 0 && u.jsonLimit < p.spec.MaxBytes {
			return errors.New("ragel: insufficient escaped track")
		}
		if u.jsonLimit == 0 {
			u.jsonLimit = p.spec.MaxBytes
		}
	}
	cfg.fold = p
	u.scopes = cfg
	b.viewTerms = u
	return nil
}

// Read returns only a committed scalar for the requested role and track.
// Invalid, partial, skipped and expired tracks cannot provide proof.
func (p *SymbolFold) Read(f RegionFacts, view ViewKind) (uint64, bool) {
	if p == nil || f.current() == nil || view > ViewJSON || p.roles[f.lane.fieldRole]&(1<<view) == 0 {
		return 0, false
	}
	x := f.scope(ViewSpec{Kind: view, Percent: p.spec.Percent})
	if x == nil || x.plan.fold != p || x.fold.views&(1<<view) == 0 {
		return 0, false
	}
	return x.fold.value, true
}

type symbolLane struct {
	reducer SymbolReducer
	value   uint64
	views   uint8
	live    bool
}

func (s *symbolLane) start(p *SymbolFold, role FieldRole, n int) {
	s.value, s.views, s.live = 0, 0, false
	if p == nil || n < p.spec.MinBytes || n > p.spec.MaxBytes {
		return
	}
	s.views = p.roles[role]
	if s.views != 0 {
		s.reducer.Reset()
		s.live = true
	}
}
func (s *symbolLane) fork(src *symbolLane, view ViewKind) {
	s.value = 0
	s.views = src.views & (1 << view)
	s.live = false
	if s.views == 0 {
		return
	}
	src.views &^= s.views
	s.live = src.live
	if src.views == 0 {
		s.reducer, src.reducer = src.reducer, s.reducer
		src.live = false
	} else {
		s.reducer.Fork(src.reducer)
	}
}
