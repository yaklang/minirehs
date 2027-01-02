package ragel

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"testing"
)

// The outer alphabet, spelling, callback phase and whitespace cap are all
// part of the subscription. A same-length alternate view is not a proof.
func TestDocumentExtentAtEOF(t *testing.T) {
	_, p, o, _ := newActionProbe(t, 4096)
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	o.MaxDecodeBytes = 97
	rng := rand.New(rand.NewPCG(19, 94))
	for _, alpha := range []string{" \t\n\v\f\r", " \n"} {
		trim := BuildByteSetMask(alpha)
		line := CompileLineSchema(LineSchemaSpec{
			MinBytes: 2, MaxBytes: 128, PendingSpaceCap: 4, LineCap: 16, MaxLines: 7,
			EnableEscapeShadow: true, EscapeShadowMaxBytes: 61, TrimWS: trim, LineTrimWS: trim,
			HardRejectBytes: BuildByteSetMask("\x00"), RejectBytes: BuildByteSetMask("~"), RejectLeadBytes: BuildByteSetMask("^"),
			GlobalAC: []LiteralBit{{Text: "omit", Bit: 0}}, GlobalRejectMask: 1,
			ScoreTiers:    []LineScoreTier{{MinActive: 1, Score: 7}},
			ShadowEscChar: '\\', ShadowMarkEsc: []byte("n"), ShadowEmitMap: [][2]byte{{'n', '\n'}}, ShadowMinSkipRaw: 10,
		})
		var sh EscapeShadowSpec
		sh.Enabled, sh.TriggerByte, sh.EvalIfPrimaryBelow = true, '\\', 80
		sh.MapTo['n'] = '\n'
		sh.MarkChanged = BuildByteSetMask("n")
		doc := CompileMultiFormDocSchema(MultiFormDocSpec{MinBytes: 2, MaxBytes: 32, MaxTrimOverflow: 3, MaxInternalWSRun: 4, TrimWS: trim, RejectNUL: true, ValidateUTF8: true, Shadow: sh})
		if line.trackTrim != (trim == trackWhitespace) || doc.trackTrim != line.trackTrim {
			t.Fatal("wrong trim subscription")
		}
		seeds := []string{"  ", "     a    b  ", "a     b", "    a     z     ", "     a    z    ", "A+%42%0aZ", "a%20%20%20%20%20x", "ab\\nc", "x~\\n", "\t^a\v\f\r", "\x00a", "茶と雪", "x\xffx", "omIT here", "Ymx1ZSBhbmQgZ3JlZW4gdGVh"}
		saw := uint8(0)
		for i := 0; i < 600; i++ {
			src := []byte(seeds[i%len(seeds)])
			if i >= len(seeds) {
				src = bytes.Repeat(src, 1+rng.IntN(12))
				for k := 0; k < 3; k++ {
					src[rng.IntN(len(src))] = byte(rng.Uint32())
				}
			}
			if _, err := p.ScanStream(src, 0, o, sc); err != nil {
				t.Fatal(err)
			}
			for tr, v := range [][]byte{src, sc.NormBytes(), sc.B64Bytes()} {
				n := len(v)
				if n == 0 {
					continue
				}
				c := ActionCtx{trackKind: TrackKind(tr), sc: sc, trackBuf: v, raw: src, mFrom: n, mTo: n}
				if stat, _, _ := c.documentExtent(); stat != nil {
					if c.trackKind == TrackBase64 {
						t.Fatal("borrowed a different spelling")
					}
					saw |= 1 << uint(tr)
				}
				if got, want := line.EvalTrack(&c), line.EvalBytes(v); got != want {
					t.Fatalf("line %d track %d %+v vs %+v", i, tr, got, want)
				}
				// EvalTrack historically prioritizes committed NUL over UTF-8,
				// whereas EvalBytes stops at the first invalid source byte.
				// A non-EOF call keeps the former checks and runs the general
				// document validator on the same bytes and track.
				ref := c
				ref.mFrom--
				if got, want := doc.EvalTrack(&c), doc.EvalTrack(&ref); !reflect.DeepEqual(got, want) {
					t.Fatalf("doc %d track %d %+v vs %+v", i, tr, got, want)
				}
				c.mFrom--
				if stat, _, _ := c.documentExtent(); stat != nil {
					t.Fatal("match treated as EOF")
				}
			}
		}
		if saw != 3 {
			t.Fatalf("tracks observed %b", saw)
		}
	}
}
