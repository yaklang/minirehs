package ragel_test

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestGuardedStepsSharePatternWithoutSharingEffects(t *testing.T) {
	b := ragel.NewBuilder()
	left := ragel.BuildByteSetMask(". ")
	right := ragel.BuildByteSetMask(". ")
	atom := b.LitI("tag")
	guard := b.GuardPrevBoundary(left, b.GuardNextBoundary(right, atom))
	whole := b.Chain("whole", 0, ragel.Step(b.Cat(3, guard)))
	plain := b.Chain("plain", 0, ragel.Step(atom))
	tail := b.Chain("tail", 0, ragel.Step(b.Lit("go")), ragel.Gap(7), ragel.Step(guard))
	pair := b.Chain("pair", 0, ragel.Step(atom), ragel.Gap(1), ragel.Step(guard))
	reverse := b.Chain("reverse", 0, ragel.Step(guard), ragel.Gap(1), ragel.Step(atom))
	either := b.Chain("either", 0, ragel.Step(ragel.Alt(guard, b.Lit("else"))))
	f := b.Flag("guard")
	b.RuleFlag(f, guard)
	mb := b.Slot("all")
	b.RuleCount(mb, 1, atom)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.NumPatterns() != 3 {
		t.Fatal("lost physical pattern deduplication", p.NumPatterns())
	}
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, tc := range []struct {
		raw  string
		hits [6]uint16
	}{
		{"goxTag", [6]uint16{0, 1, 0, 0, 0, 0}},
		{"go tagx", [6]uint16{0, 1, 0, 0, 0, 0}},
		{"go TAG", [6]uint16{1, 1, 1, 0, 0, 1}},
		{"tag.tag", [6]uint16{2, 2, 0, 1, 1, 2}},
		{"atag.tag", [6]uint16{1, 2, 0, 1, 0, 1}},
		{"tag.tagx", [6]uint16{1, 2, 0, 0, 1, 1}},
		{"else", [6]uint16{0, 0, 0, 0, 0, 1}},
		{"xtagx", [6]uint16{0, 1, 0, 0, 0, 0}},
	} {
		if err := p.Scan([]byte(tc.raw), s); err != nil {
			t.Fatal(err)
		}
		got := [6]uint16{s.ChainHits[whole], s.ChainHits[plain], s.ChainHits[tail], s.ChainHits[pair], s.ChainHits[reverse], s.ChainHits[either]}
		if got != tc.hits || s.HasFlag(f) != (tc.hits[0] > 0) || s.Slot(mb) != int32(tc.hits[1]) || s.CatHits[3] != tc.hits[0] {
			t.Errorf("%q: got %v want %v flag=%v count=%d cat=%d", tc.raw, got, tc.hits, s.HasFlag(f), s.Slot(mb), s.CatHits[3])
		}
	}
}

func TestGuardedGateAndCheckpointVeto(t *testing.T) {
	b := ragel.NewBuilder()
	b.GateToggle(ragel.CtxCodeFenceMask, b.GuardPrevNot('!', b.Lit("%%")))
	v := b.Chain("veto", 0, ragel.Step(b.Action(func(c *ragel.ActionCtx) { c.Veto() }, b.Lit("tag"))))
	y := b.Chain("plain", 0, ragel.Step(b.Lit("tag")))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := p.Scan([]byte("!%%tag %%tag %%tag"), s); err != nil {
		t.Fatal(err)
	}
	if s.TotalFenceToggles != 2 || s.ChainHits[v] != 0 || s.ChainHits[y] != 3 || s.UnfencedHits[y] != 2 {
		t.Errorf("toggles=%d veto=%d plain=%d visible=%d", s.TotalFenceToggles, s.ChainHits[v], s.ChainHits[y], s.UnfencedHits[y])
	}
}

func TestGuardedBatchAndDecodedLanes(t *testing.T) {
	b := ragel.NewBuilder()
	dots := ragel.BuildByteSetMask(".")
	token := b.GuardPrevBoundary(dots, b.LitI("tag"))
	id := b.Chain("dotted", 0, ragel.Step(token))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var lanes []*ragel.Scratch
	for i := 0; i < 4; i++ {
		s, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		lanes = append(lanes, s)
	}
	data := [][]byte{[]byte("xtag"), []byte("a.tAg"), []byte("x%2Etag"), []byte("x%61tag")}
	for run := 0; run < 4; run++ {
		if err := p.ScanStreamBatch(data, 0, ragel.StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, lanes); err != nil {
			t.Fatal(err)
		}
		for i, s := range lanes {
			original := (i + run) % 4
			if (s.TrackChainHits(ragel.TrackRaw, id) > 0) != (original == 1) ||
				(s.Stats.HasDecoded && s.TrackChainHits(ragel.TrackDecoded, id) > 0) != (original == 2) {
				t.Fatalf("run %d lane %d failed to isolate guarded tracks", run, i)
			}
		}
		data[0], data[1], data[2], data[3] = data[1], data[2], data[3], data[0]
	}
	// The separate raw document API must still expose this physical hit.
	hits, err := p.ScanAllMatches([]byte("xtag"), lanes[0])
	if err != nil || len(hits) != 1 {
		t.Fatal("missing physical match", hits, err)
	}
	p.EvalSegmentMatches(hits, 0, 4, 0, lanes[0])
	if lanes[0].ChainHits[id] != 1 {
		t.Fatal("lost raw segment transition")
	}
}

func TestTagAttributeGuard(t *testing.T) {
	b := ragel.NewBuilder()
	flag, plain := b.Flag("in tag"), b.Flag("physical")
	token := b.Lit(" id")
	b.RuleFlag(flag, b.GuardTagAttribute(7, 3, 6, token))
	b.RuleFlag(plain, token)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cases := []struct {
		in       string
		raw, dec bool
	}{
		{"<a id", true, false},
		{"<A:2   id", true, false},
		{"<a:3    id", true, false},
		{"<a:3     id", false, false},
		{"<a:4x id", false, false},
		{"<a:4. id", false, false},
		{"<a <2 id", true, false},
		{"<a > id", false, false},
		{"<1a id", false, false},
		{"<a:x%20id", false, true},
		{"not a tag id", false, false},
		{"%3ca:x id", false, true},
	}
	for _, prog := range []*ragel.Program{p, p.PureGoView()} {
		lanes := make([]*ragel.Scratch, len(cases))
		inputs := make([][]byte, len(cases))
		for i := range lanes {
			lanes[i], err = prog.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer lanes[i].Close()
		}
		for offset := range cases {
			for i := range cases {
				inputs[i] = []byte(cases[(i+offset)%len(cases)].in)
			}
			if err := prog.ScanStreamBatch(inputs, 0, ragel.StreamOptions{EnableInlineDecode: true}, lanes); err != nil {
				t.Fatal(err)
			}
			for i, s := range lanes {
				tc := cases[(i+offset)%len(cases)]
				a := s.TrackHasFlag(ragel.TrackRaw, flag)
				d := s.Stats.HasDecoded && s.TrackHasFlag(ragel.TrackDecoded, flag)
				if a != tc.raw || d != tc.dec {
					t.Fatalf("%q raw=%v decoded=%v, want %v %v", tc.in, a, d, tc.raw, tc.dec)
				}
				if tc.in != "<a:x%20id" && !s.TrackHasFlag(ragel.TrackRaw, plain) {
					t.Fatalf("guard affected independent flag on %q", tc.in)
				}
			}
		}
	}
}
