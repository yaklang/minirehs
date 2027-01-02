package ragel

import "testing"

func TestRecordStatsBelongToCurrentActionColumn(t *testing.T) {
	p := runLanguageFixture(t)
	plan := &FlowActionPlan{languages: p, intervals: &partitionActionsPlan{}, max: 64}
	var lane Scratch
	raw := []byte("YWJjeg==")
	for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
		var st flowActionReader
		st.lane = &lane
		fill := func() {
			st.start(plan, 0, nil, 0, 0)
			lane.normBuf = append(lane.normBuf[:0], raw...)
			lane.Stats.NormLen, lane.Stats.HasDecoded = len(raw), true
			st.raw = append(st.raw[:0], raw...)
			st.cursor = len(st.raw)
			st.openLanguagesDeferred()
		}
		a := FlowActions{&st}
		fill()
		if _, n, ok := a.RecordEvidence(track, 0, 0); !ok || n != 1 || a.RecordStats().Records != 1 {
			t.Fatalf("track %d did not produce fixture", track)
		}
		st.start(plan, 0, nil, 0, 0)
		if got := a.RecordStats(); got != (RecordStats{}) {
			t.Errorf("track %d before demand inherited %+v", track, got)
		}
		st.openLanguagesDeferred()
		if got := a.RecordStats(); got != (RecordStats{}) {
			t.Errorf("track %d inactive subscription inherited %+v", track, got)
		}
		fill()
		if _, n, ok := a.RecordEvidence(track, 0, 0); !ok || n != 1 || a.RecordStats().Records != 1 {
			t.Fatalf("track %d did not reopen", track)
		}
	}
}
