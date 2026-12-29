package ragel

import (
	"encoding/binary"
	"testing"
)

func TestBinaryEnvelopePlan(t *testing.T) {
	p, err := CompileBinaryEnvelopePlan(BinaryEnvelopeSpec{
		Rules: []BinaryEnvelopeRule{
			{
				ID:     1,
				MinLen: 16,
				Prefix: []byte("\x89PNG\r\n\x1a\n"),
				Suffix: []byte("IEND"),
			},
			{
				ID:                2,
				MinLen:            16,
				Prefix:            []byte("RIFF"),
				HasLEUint32Len:    true,
				LEUint32LenOffset: 4,
				LEUint32LenDelta:  8,
				OffsetChecks: []OffsetCheck{
					{Offset: 8, Bytes: []byte("WEBP")},
					{Offset: 12, Bytes: []byte("VP8")},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	png := append([]byte("\x89PNG\r\n\x1a\n12345678"), []byte("IEND")...)
	if id, ok := p.Match(png); !ok || id != 1 {
		t.Fatalf("png match = (%d, %v), want (1, true)", id, ok)
	}

	webp := make([]byte, 20)
	copy(webp[0:4], "RIFF")
	binary.LittleEndian.PutUint32(webp[4:8], uint32(len(webp)-8))
	copy(webp[8:12], "WEBP")
	copy(webp[12:15], "VP8")
	if id, ok := p.Match(webp); !ok || id != 2 {
		t.Fatalf("webp match = (%d, %v), want (2, true)", id, ok)
	}
	webp[4] = 99
	if _, ok := p.Match(webp); ok {
		t.Fatal("corrupted RIFF length matched")
	}
}

func TestWireBannerPlan(t *testing.T) {
	p, err := CompileWireBannerPlan(WireBannerSpec{
		Prefixes: []BytePattern{
			{ID: 0, Text: "SSH-2.0-"},
			{ID: 1, Text: "connect ", FoldASCII: true},
		},
		Markers: []BytePattern{
			{ID: 0, Text: "transfer-encoding: chunked", FoldASCII: true},
			{ID: 1, Bytes: []byte{0xff, 'S', 'M', 'B'}},
		},
		Suffixes: []BytePattern{
			{ID: 0, Text: ":80"},
			{ID: 1, Text: ":443"},
		},
		CountedFrames: []BytePattern{
			{ID: 0, Text: "\r\n1\r\n"},
			{ID: 1, Text: "\r\n2\r\n"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	f := p.Evaluate([]byte("CONNECT host:443\r\nTransfer-Encoding: Chunked\r\n1\r\na\r\n2\r\nbc:443"), 512)
	if f.PrefixMask != 1<<1 || f.MarkerMask != 1<<0 || f.SuffixMask != 1<<1 || f.FrameCount != 2 {
		t.Fatalf("Evaluate = %+v", f)
	}
}
