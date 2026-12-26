package ragel

import (
	"errors"
	"math/bits"
)

// RunPart constrains one complete run of the declared byte alphabet.
// Prefix is literal. Bounds include the prefix.
type RunPart struct {
	Prefix   string
	Min, Max int
}

// RunSeriesSpec describes a sequence of up to eight delimited runs
// embedded in arbitrary bytes. The final run must stop at a terminal
// byte or EOF. Each start is a run boundary, even after a failed match.
// Optional folded literals share the traversal. Bits 0..62 are usable.
// FrameEnd requests the first folded marker, the first byte matching its
// lead, and the closest FrameStart preceding the marker (all offsets).
type RunSeriesSpec struct {
	Parts              []RunPart
	Separator          byte
	Alphabet, Terminal [256]bool
	Literals           []LiteralBit
	FrameStart         byte
	FrameEnd           string
}

type RunSeriesPlan struct {
	flags      [256]byte
	prefix     [][256]byte
	parts      [8]RunPart
	size       int
	output     byte
	literals   *LiteralMask
	markerSize int
}

const (
	runBody byte = 1 << iota
	runSeparator
	runTerminal
	runStart
	runEnd
)

func CompileRunSeries(s RunSeriesSpec) (*RunSeriesPlan, error) {
	n := len(s.Parts)
	if n < 1 || n > 8 || s.Alphabet[s.Separator] {
		return nil, errors.New("ragel: invalid run series size or separator")
	}
	p := &RunSeriesPlan{size: n, output: 1 << (n - 1), markerSize: len(s.FrameEnd)}
	width := 0
	for i, r := range s.Parts {
		if r.Min < len(r.Prefix) || r.Max < r.Min || len(r.Prefix) > 64 {
			return nil, errors.New("ragel: invalid run bounds")
		}
		p.parts[i] = r
		width = max(width, len(r.Prefix))
	}
	p.prefix = make([][256]byte, width)
	for i, r := range s.Parts {
		for j := range p.prefix {
			if j < len(r.Prefix) {
				b := r.Prefix[j]
				if !s.Alphabet[b] {
					return nil, errors.New("ragel: prefix outside run alphabet")
				}
				p.prefix[j][b] |= 1 << i
			} else {
				for b := range p.flags {
					p.prefix[j][b] |= 1 << i
				}
			}
		}
	}
	for i := range p.flags {
		if s.Alphabet[i] {
			p.flags[i] |= runBody
		}
		if s.Terminal[i] {
			if s.Alphabet[i] {
				return nil, errors.New("ragel: terminal in run alphabet")
			}
			p.flags[i] |= runTerminal
		}
	}
	p.flags[s.Separator] |= runSeparator
	for _, l := range s.Literals {
		if l.Bit < 0 || l.Bit >= 63 {
			return nil, errors.New("ragel: invalid run observation bit")
		}
	}
	if s.FrameEnd != "" {
		p.flags[s.FrameStart] |= runStart
		for i := range p.flags {
			if asciiLowerLUT[byte(i)] == asciiLowerLUT[s.FrameEnd[0]] {
				p.flags[i] |= runEnd
			}
		}
		for i := 0; i < len(s.FrameEnd); i++ {
			if asciiLowerLUT[s.FrameEnd[i]] == asciiLowerLUT[s.FrameStart] {
				return nil, errors.New("ragel: ambiguous frame start")
			}
		}
		s.Literals = append(append([]LiteralBit(nil), s.Literals...), LiteralBit{Bit: 63, Text: s.FrameEnd})
	}
	if len(s.Literals) != 0 {
		var err error
		p.literals, err = CompileLiteralMask(s.Literals)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// RunSeries holds offsets in a single input field. Before excludes both
// the series and all following bytes. Offsets are half-open.
type RunSeries struct {
	Start      [8]int
	End, Count int
	Before     uint64
}

func (s *RunSeries) Part(i int) (int, int) {
	if i < 0 || i >= s.Count || s.Count > len(s.Start) {
		return 0, 0
	}
	if i+1 == s.Count {
		return s.Start[i], s.End
	}
	return s.Start[i], s.Start[i+1] - 1
}

// RunObservations reports the lexical observations for all bytes read.
// Missing offsets are -1. A missing start never refers to the last field.
type RunObservations struct {
	Literals                uint64
	Frame, Marker, FirstEnd int
	// The first two separators are recorded even for unclassified runs.
	FirstSeparator, SecondSeparator int
	Status                          GrammarStatus
}

type RunSeriesReader struct {
	plan             *RunSeriesPlan
	seen             RunObservations
	starts           [8]int
	before           [8]uint64
	n, start, open   int
	literal          uint16
	at, live, prefix byte
	final            bool
}

func (p *RunSeriesPlan) Start() RunSeriesReader {
	if p == nil {
		return RunSeriesReader{seen: RunObservations{Status: Invalid}}
	}
	return RunSeriesReader{plan: p, open: -1, prefix: byte(1<<p.size - 1),
		seen: RunObservations{Frame: -1, Marker: -1, FirstEnd: -1, FirstSeparator: -1, SecondSeparator: -1, Status: Partial | Pending}}
}

func (r *RunSeriesReader) Observations() RunObservations { return r.seen }

func (r *RunSeriesReader) boundary(class byte, out *RunSeries) bool {
	p := r.plan
	length := r.n - r.start
	live := ((r.live << 1) | 1) & r.prefix
	for set := live; set != 0; set &= set - 1 {
		slot := bits.TrailingZeros8(set)
		limits := &p.parts[slot]
		if length < limits.Min || length > limits.Max {
			live &^= 1 << slot
		}
	}
	hit := live&p.output != 0 && class&runTerminal != 0
	if hit {
		*out = RunSeries{Count: p.size, End: r.n}
		first := (int(r.at) + 9 - p.size) & 7
		out.Before = r.before[first]
		for i := 0; i < p.size; i++ {
			out.Start[i] = r.starts[(first+i)&7]
		}
	}
	r.live = 0
	if class&runSeparator != 0 {
		if r.seen.SecondSeparator < 0 {
			if r.seen.FirstSeparator < 0 {
				r.seen.FirstSeparator = r.n
			} else {
				r.seen.SecondSeparator = r.n
			}
		}
		r.live = live
	}
	r.at = (r.at + 1) & 7
	r.start = r.n + 1
	r.starts[r.at], r.before[r.at] = r.start, r.seen.Literals
	r.prefix = byte(1<<p.size - 1)
	return hit
}

// Next consumes through the next complete match or chunk end. On a hit
// call again with the unconsumed suffix, including an empty final suffix.
// A final EOF match may consume zero bytes. No input is retained.
func (r *RunSeriesReader) Next(chunk []byte, final bool, out *RunSeries) (used int, ok bool) {
	p := r.plan
	if r.final {
		return 0, false
	}
	if p == nil || out == nil {
		r.final = true
		r.seen.Status = Invalid
		return 0, false
	}
	if len(chunk) >= int(^uint(0)>>1)-r.n {
		r.final = true
		r.seen.Status = Partial | Overflow
		return 0, false
	}
	for i, c := range chunk {
		class := p.flags[c]
		if class&runStart != 0 {
			r.open = r.n
		}
		if class&runEnd != 0 && r.seen.FirstEnd < 0 {
			r.seen.FirstEnd = r.n
		}
		if p.literals != nil {
			next, bits, _ := p.literals.Step(r.literal, c)
			r.literal = next
			r.seen.Literals |= bits &^ (uint64(1) << 63)
			if bits>>63 != 0 && r.seen.Marker < 0 {
				r.seen.Frame, r.seen.Marker = r.open, r.n+1-p.markerSize
			}
		}
		if class&runBody != 0 {
			if off := r.n - r.start; off < len(p.prefix) {
				r.prefix &= p.prefix[off][c]
			}
		} else if r.boundary(class, out) {
			r.n++
			return i + 1, true
		}
		r.n++
	}
	if !final {
		return len(chunk), false
	}
	r.final = true
	r.seen.Status = 0
	return len(chunk), r.boundary(runTerminal, out)
}

// Scan delivers completed spans in wire order. A false return from visit
// stops at that record. The observation then covers only the read prefix.
func (p *RunSeriesPlan) Scan(data []byte, visit func(RunSeries) bool) RunObservations {
	r := p.Start()
	var v RunSeries
	for {
		n, ok := r.Next(data, true, &v)
		if !ok || visit != nil && !visit(v) {
			return r.Observations()
		}
		data = data[n:]
	}
}
