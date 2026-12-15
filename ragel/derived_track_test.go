package ragel

import (
	"encoding/base64"
	"testing"
)

type numberedSubstate int

func (*numberedSubstate) Reset()                     {}
func (*numberedSubstate) Step(*ActionCtx, byte) bool { return false }
func (*numberedSubstate) OnEOF(*ActionCtx)           {}

func TestDerivedTrackLifecycle(t *testing.T) {
	b := NewBuilder()
	flag := b.Flag("token")
	b.RuleFlag(flag, b.LitI("blue"))
	created := 0
	sub := b.RegisterTrackState("numbered", false, func() TrackState {
		created++
		n := numberedSubstate(created)
		return &n
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	created = 0 // Compilation probes optional EOF-only submachines.
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectChainPositions: true, CollectDecodedLayout: true}
	encoded := base64.StdEncoding.EncodeToString([]byte("blue fields with spaces"))
	for i, src := range []string{"plain", encoded, "%62lue+field", "plain", encoded, "%62lue+field", "plain", encoded, "%62lue+field"} {
		syntax := SyntaxOptions{}
		if i >= 3 && i < 6 {
			syntax = SyntaxOptions{Languages: SyntaxAll, IncludeBase64: true}
		}
		if err := scanner.SetSyntax(syntax, nil); err != nil {
			t.Fatal(err)
		}
		if err := scanner.Begin(0, opts, RegionLimits{}, func(id int, data []byte, sc *Scratch) {
			if created != 3 {
				t.Fatalf("created %d submachines", created)
			}
			if i == 0 && (sc.decTrack.trackRuntime != nil || sc.b64Track.trackRuntime != nil) {
				t.Fatal("materialized tracks on plain input")
			}
			if i == 1 && (sc.decTrack.trackRuntime != nil || sc.b64Track.trackRuntime == nil) {
				t.Fatal("unexpected track on encoded input")
			}
			for j, k := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
				present := j == 0 || j == 1 && i%3 == 2 || j == 2 && i%3 == 1
				state := sc.TrackSubState(k, sub)
				_, positions := sc.TrackChainPositions(k)
				if (state != nil) != present || positions != present || (sc.TrackSyntax(k) != nil) != (present && syntax.Languages != 0) || sc.TrackHasFlag(k, flag) != (present && j != 0) {
					t.Fatalf("step %d track %d present=%t state=%v pos=%v syntax=%v blue=%v", i, k, present, state, positions, sc.TrackSyntax(k) != nil, sc.TrackHasFlag(k, flag))
				}
				if present && int(*state.(*numberedSubstate)) != j+1 {
					t.Fatalf("factory order changed for track %d", j)
				}
				if j != 0 && (sc.TrackLayout(k) != nil) != present {
					t.Fatalf("step %d track %d stale layout", i, j)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		if ok, err := scanner.Push(i, []byte(src)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if st, err := scanner.Finish(); err != nil || st.Scanned != 1 {
			t.Fatal(st, err)
		}
	}
}
