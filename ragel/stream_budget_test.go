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
			want := DefaultMaxDecodeBytes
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
