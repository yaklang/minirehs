package ragel

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestStreamDecodeLaneBudget(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("end"), b.LitI("end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var lanes []*Scratch
	for i := 0; i < 3; i++ {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		lanes = append(lanes, sc)
	}
	opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 128 << 10}
	short := []byte("short%20entry")
	long := []byte(strings.Repeat("a", 9000) + "%C0%C1%65nd")
	for _, in := range [][][]byte{
		{short, nil, short}, {short, long, short}, {short, short, short},
	} {
		if err := p.ScanStreamBatch(in, 0, opts, lanes); err != nil {
			t.Fatal(err)
		}
		for i, s := range lanes {
			if i != 1 && cap(s.normBuf) != DefaultMaxDecodeBytes {
				t.Fatalf("grew small lane %d", i)
			}
			if len(in[i]) > DefaultMaxDecodeBytes {
				if cap(s.normBuf) != 16384 || s.Stats.NormOverlongLeads != 2 || s.Stats.NormValidUTF8 ||
					!bytes.HasSuffix(s.NormBytes(), []byte("end")) {
					t.Fatalf("bad long lane %d, leads %d", cap(s.normBuf), s.Stats.NormOverlongLeads)
				}
				if a, z := s.NormRawRange(9002, 9003); a != 9006 || z != 9009 {
					t.Fatalf("decoded offset %d..%d", a, z)
				}
			} else if s.Stats.NormOverlongLeads != 0 || len(in[i]) > 0 && string(s.NormBytes()) != "short entry" {
				t.Fatal("state carried across lanes or batches")
			}
		}
	}
	opts.MaxDecodeBytes = 9003
	if _, err := p.ScanStream(long, 0, opts, lanes[1]); err != nil {
		t.Fatal(err)
	}
	if lanes[1].Stats.NormOverlongLeads != 1 || len(lanes[1].NormBytes()) != 9001 {
		t.Fatal("explicit decode limit lost after growth")
	}
}

func TestPeekTokenAlphabetAndPrintability(t *testing.T) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawURLEncoding, base64.RawStdEncoding} {
		for _, raw := range []string{"aa?aa> Hello World!", "a token with spaces", "with spaces<>", strings.Repeat("b", 490) + " !"} {
			encoded := []byte(encoding.EncodeToString([]byte(raw)))
			classes := tokenClasses(encoded)
			var st StreamStats
			var dst [512]byte
			n := appendDecodedB64TokenInto(encoded, &dst, 0, false, classes, &st)
			if string(dst[:n]) != strings.ToLower(raw) || n != st.B64Len {
				t.Fatalf("alphabet=%d len=%d wanted %d", classes, n, len(raw))
			}
		}
	}
	for _, tc := range []struct {
		n             int
		plain, accept bool
	}{{18, false, true}, {17, false, false}, {22, true, true}, {21, true, false}} {
		s := " " + strings.Repeat("x", tc.n-1) + strings.Repeat("\x01", 25-tc.n)
		b := []byte(base64.StdEncoding.EncodeToString([]byte(s)))
		var dst [512]byte
		var st StreamStats
		if got := appendDecodedB64TokenInto(b, &dst, 0, tc.plain, tokenClasses(b), &st); (got > 0) != tc.accept {
			t.Errorf("printability %+v: %d", tc, got)
		}
	}
}

func TestBase64QuartetBounds(t *testing.T) {
	check := func(enc *base64.Encoding, src []byte, want int) {
		t.Helper()
		raw := []byte(enc.EncodeToString(src))
		var bt b64Tracker
		bt.reset()
		for i, b := range raw {
			bt.step(b, i, true)
		}
		var dst [512]byte
		var st StreamStats
		fenced := bt.finish(raw, len(raw), &dst, &st, false)
		if st.B64Len != want || fenced != (want > 0) {
			t.Fatalf("source length %d, token length %d: decoded %d fenced=%t, want %d", len(src), len(raw), st.B64Len, fenced, want)
		}
	}
	// With and without punctuation, exactly 7 or 3 binary bytes per
	// 25 are permitted. Tabs and line breaks count as printable.
	for _, n := range []int{25, 50, 75, 500} {
		for _, limit := range []int{3, 7} {
			for _, extra := range []int{0, 1} {
				k := limit*n/25 + extra
				b := bytes.Repeat([]byte("A"), n)
				enc, binary := base64.RawStdEncoding, byte(0x80)
				if limit == 7 {
					enc, binary = base64.StdEncoding, 0xff
				}
				for j := 0; j < k; j++ {
					b[j] = binary
				}
				copy(b[k:], " \t\r\n")
				want := n
				if extra != 0 {
					want = 0
				}
				check(enc, b, want)
			}
		}
	}
	// A binary object with the magic prefix is eligible independently
	// of its printable ratio, including at the 680-symbol cap.
	b := bytes.Repeat([]byte{0xff}, 511)
	b[0], b[1] = 0xac, 0xed
	check(base64.URLEncoding, b, 510)
}

func TestRegionScannerReusesLongLanesInSubmissionOrder(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("end"), b.LitI("end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 128 << 10}
	long := []byte(strings.Repeat("a", 9000) + "%65nd")
	longest := []byte(strings.Repeat("b", 20000) + "%65nd")
	for pos := 0; pos < 8; pos++ {
		var batch [8][]byte
		for i := range batch {
			batch[i] = []byte{byte('a' + i), '%', '2', '0'}
		}
		batch[pos], batch[(pos+3)%8] = longest, long
		seen := 0
		if err := s.Begin(0, opts, RegionLimits{}, func(id int, data []byte, sc *Scratch) {
			if id != seen || !bytes.Equal(data, batch[seen]) {
				t.Fatalf("callback %d, want %d", id, seen)
			}
			seen++
			switch len(data) {
			case len(longest), len(long):
				lane := 0
				if len(data) == len(long) {
					lane = 1
				}
				if sc != s.lanes[lane] || len(sc.NormBytes()) != len(data)-2 || !bytes.HasSuffix(sc.NormBytes(), []byte("end")) {
					t.Fatalf("unexpected decode for position %d lane %d", id, lane)
				}
			default:
				if !bytes.Equal([]byte{data[0], ' '}, sc.NormBytes()) {
					t.Fatalf("stale result %d", id)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		for i, v := range batch {
			if ok, err := s.Push(i, v); !ok || err != nil {
				t.Fatal(i, err)
			}
		}
		if stats, err := s.Finish(); err != nil || stats.Scanned != len(batch) || seen != len(batch) {
			t.Fatal(stats, err, seen)
		}
		for i, sc := range s.lanes {
			want := regionDecodeMin
			if i == 0 {
				want = 32768
			} else if i == 1 {
				want = 16384
			}
			if cap(sc.normBuf) != want {
				t.Fatalf("lane %d grew to %d, want %d", i, cap(sc.normBuf), want)
			}
		}
	}
}

// Region storage may be smaller than NewScratch. Both paths must nevertheless
// return the same canonical bytes, source endpoints, and per-track observations.
func TestRegionDecodeCapacityBoundaries(t *testing.T) {
	b := NewBuilder()
	flag := b.Flag("end")
	b.RuleFlag(flag, b.LitI("end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	want, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close()
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	for _, limit := range []int{-1, 0, 1, 249, 511, 8192, 128 << 10, 0} {
		opts := StreamOptions{EnableInlineDecode: limit >= 0, MaxDecodeBytes: limit, EnableBase64Peek: true, EnableSketch12: true, CollectMorphology: true, CompactLargeOffsets: true}
		n := 0
		if err := scanner.Begin(0, opts, RegionLimits{}, func(id int, data []byte, got *Scratch) {
			if id != n {
				t.Fatalf("index %d want %d", id, n)
			}
			n++
			if _, err := p.ScanStream(data, 0, opts, want); err != nil {
				t.Fatal(err)
			}
			if got.Stats != want.Stats || !bytes.Equal(got.NormBytes(), want.NormBytes()) || got.HasFlag(flag) != want.HasFlag(flag) {
				t.Fatalf("limit %d length %d: stats or decoded bytes differ", limit, len(data))
			}
			for i := range got.NormBytes() {
				gf, gt := got.NormRawRange(i, i+1)
				wf, wt := want.NormRawRange(i, i+1)
				if gf != wf || gt != wt {
					t.Fatalf("limit %d length %d offset=%d: [%d,%d) want [%d,%d)", limit, len(data), i, gf, gt, wf, wt)
				}
			}
			if limit >= 0 {
				for j, q := range []*decodeStageBuf{&got.sd.q1, &got.sd.q2} {
					need := decodeStageCapacity(cap(got.normBuf))
					if len(q.data) != need || len(q.rawFrom) != need || len(q.rawTo) != need || q.tail > need {
						t.Fatalf("stage %d input %d capacity %d, queue %d/%d/%d, tail %d", j, len(data), need, len(q.data), len(q.rawFrom), len(q.rawTo), q.tail)
					}
				}
			}
			if limit == -1 && (got.normSpan != nil || got.normBuf != nil || got.sd.q1.data != nil || got.sd.q2.data != nil) {
				t.Fatal("disabled lane reserved normalized storage")
			}
		}); err != nil {
			t.Fatal(err)
		}
		sizes := []int{0, 4, 256, 257, 255, 511, 512, 513, 1079, 1080, 2047, 2048, 2049, 8191, 8192, 8193, 32769, 4, 255, 256, 257, 7}
		for i, size := range sizes {
			src := bytes.Repeat([]byte("A%42%2520Z"), size/10+1)[:size]
			if size >= 5 {
				copy(src[size-5:], "%65nd")
			}
			if ok, err := scanner.Push(i, src); err != nil || !ok {
				t.Fatal(i, ok, err)
			}
		}
		if st, err := scanner.Finish(); err != nil || st.Scanned != len(sizes) || n != len(sizes) {
			t.Fatal(st, err, n)
		}
	}
}
