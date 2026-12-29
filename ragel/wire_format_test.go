package ragel

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"testing"
)

func TestWireFormatDeclarativeContainers(t *testing.T) {
	m0, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "marker-payload"}})
	if err != nil {
		t.Fatal(err)
	}
	jwsKid, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "k1"}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileWireFormatPlan(WireFormatSpec{
		Masks:          [WireFormatMaxMasks]*LiteralMask{0: m0},
		MaskFormatGate: [WireFormatMaxMasks]WireFormatBits{0: WireFmtSlot0 | WireFmtSlot1 | WireFmtSlot2},
		JWSKeyIDMask:   jwsKid,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Without declarative container rules, custom binary headers do not match any slot.
	d, sc := new(regionDelivery), new(Scratch)
	rawBin := []byte{0xca, 0xfe, 0x00, 0x01, 'm', 'a', 'r', 'k', 'e', 'r', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'}
	o := bindViewTracks(d, sc, string(rawBin), "")
	wf, ok := o.RescanViews().EvalWireFormat(TrackRaw, base, false)
	if !ok || wf.Formats != 0 || wf.MaskHits[0][0] != 0 {
		t.Fatalf("unconfigured plan should not match custom binary format: ok=%v wf=%+v", ok, wf)
	}

	// Attach declarative container rules immutably via WithContainers.
	plan := base.WithContainers(WireContainerSpec{
		BinaryRules: []WireBinaryRule{
			{Format: WireFmtSlot0, MinLen: 4, Prefix: []byte{0xca, 0xfe, 0x00, 0x01}},
			{Format: WireFmtSlot1, MinLen: 4, Prefix: []byte{0x90}, ByteAt: 1, ByteMin: 0x02, ByteMax: 0x05},
			{Format: WireFmtSlot4, MinLen: 4, LeadSet: BuildByteSetMask("AB"), PrefixOff: 1, Prefix: []byte{0x02, 0x00}, ByteAt: 3, ByteSet: BuildByteSetMask("xy")},
		},
		HexRules: []WireHexRule{
			{Format: WireFmtSlot0, MinLen: 8, LeadSet: BuildByteSetMask(`cC\`), DecodedPrefix: []byte{0xca, 0xfe, 0x00, 0x01}},
		},
		TextRules: []WireTextRule{
			{Kind: WireTextColonLenQuoted, Format: WireFmtSlot2, CheckUnpacked: true, AllowPlus: true, LeadSet: BuildByteSetMask("Tt")},
			{Kind: WireTextColonLenBraced, Format: WireFmtSlot3, SkipIfFormats: WireFmtSlot2, CheckUnpacked: true, LeadSet: BuildByteSetMask("l")},
			{Kind: WireTextAngleMarkup, Format: WireFmtSlot5, FoldPrefixes: []string{"<?doc"}},
			{Kind: WireTextMarkerSet, Format: WireFmtSlot6, NeedByte: '!', Markers: []string{"!!tag"}},
			{Kind: WireTextLeadWithByte, Format: WireFmtSlot7, LeadSet: BuildByteSetMask("p"), NeedByte: '\n'},
		},
		EncodedPrefixes:       []string{base64.StdEncoding.EncodeToString(rawBin[:4])[:4], "H4sI"},
		SkipPureBase64Formats: WireFmtSlot5 | WireFmtSlot6 | WireFmtCompactJWS,
		EnableCompactJWS:      true,
	})

	// 1. Direct binary prefix + gated mask hit.
	o = bindViewTracks(d, sc, string(rawBin), "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if !ok || wf.Formats&WireFmtSlot0 == 0 || wf.MaskHits[0][0]&1 == 0 {
		t.Fatalf("binary prefix failed: ok=%v wf=%+v", ok, wf)
	}

	// 2. Byte-range binary rule + lead-set + byte-set binary rule.
	o = bindViewTracks(d, sc, string([]byte{0x90, 0x04, 'm', 'a', 'r', 'k', 'e', 'r', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'}), "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if !ok || wf.Formats&WireFmtSlot1 == 0 || wf.MaskHits[0][0]&1 == 0 {
		t.Fatalf("byte-range rule failed: ok=%v wf=%+v", ok, wf)
	}
	o = bindViewTracks(d, sc, string([]byte{'B', 0x02, 0x00, 'y', 'z'}), "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if !ok || wf.Formats&WireFmtSlot4 == 0 {
		t.Fatalf("lead-set + byte-set rule failed: ok=%v wf=%+v", ok, wf)
	}

	// 3. Spaced hex and escaped hex decoding.
	for _, hexIn := range []string{"ca fe 00 01 6d 61 72 6b 65 72 2d 70 61 79 6c 6f 61 64", `\xca\xfe\x00\x01\x6d\x61\x72\x6b\x65\x72\x2d\x70\x61\x79\x6c\x6f\x61\x64`} {
		o = bindViewTracks(d, sc, hexIn, "")
		wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
		if !ok || wf.Formats&(WireFmtHexWrapped|WireFmtSlot0) != (WireFmtHexWrapped|WireFmtSlot0) || wf.MaskHits[0][0]&1 == 0 {
			t.Fatalf("hex rule %q failed: ok=%v wf=%+v", hexIn, ok, wf)
		}
	}

	// 4. Gzip + Base64 layered envelope unpacking.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(rawBin)
	_ = gw.Close()
	b64Gz := "prefix=" + base64.StdEncoding.EncodeToString(gzBuf.Bytes())
	o = bindViewTracks(d, sc, b64Gz, "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if !ok || wf.Formats&(WireFmtBase64Wrapped|WireFmtCompressed|WireFmtSlot0) != (WireFmtBase64Wrapped|WireFmtCompressed|WireFmtSlot0) || wf.MaskHits[0][0]&1 == 0 {
		t.Fatalf("b64+gzip unpack failed: ok=%v wf=%+v", ok, wf)
	}

	// 5. Text rules (length-prefixed quoted, braced, angle markup, marker, lead+byte).
	for _, tc := range []struct {
		in   string
		want WireFormatBits
	}{
		{`T:4:"demo":0:{}`, WireFmtSlot2},
		{`l:1:{i:0;}`, WireFmtSlot3},
		{`<?doc version="1"?>`, WireFmtSlot5},
		{`key: !!tag val`, WireFmtSlot6},
		{"p\nrest", WireFmtSlot7},
	} {
		o = bindViewTracks(d, sc, tc.in, "")
		wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
		if !ok || wf.Formats&tc.want == 0 {
			t.Fatalf("text rule %q failed: ok=%v formats=%#x want=%#x", tc.in, ok, wf.Formats, tc.want)
		}
	}

	// 6. RFC 7515 Compact JWS structural detection.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))
	o = bindViewTracks(d, sc, hdr+"."+pay+".", "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if !ok || wf.Formats&WireFmtCompactJWS == 0 || !wf.JWS.ValidStructure || !wf.JWS.AlgIsNone || !wf.JWS.EmptySignature || wf.JWS.KeyIDMaskBits&1 == 0 {
		t.Fatalf("compact JWS failed: ok=%v wf=%+v", ok, wf)
	}

	// 7. Zero steady-state heap allocations on repeated evaluations.
	b64Direct := base64.StdEncoding.EncodeToString(rawBin)
	o = bindViewTracks(d, sc, b64Direct, "")
	_, _ = o.RescanViews().EvalWireFormat(TrackRaw, plan, false)
	if allocs := testing.AllocsPerRun(200, func() {
		d.views.wire.reset()
		if got, ok := o.RescanViews().EvalWireFormat(TrackRaw, plan, false); !ok || got.Formats&(WireFmtBase64Wrapped|WireFmtSlot0) != (WireFmtBase64Wrapped|WireFmtSlot0) {
			panic("unexpected wire format result")
		}
	}); allocs != 0 {
		t.Fatalf("EvalWireFormat allocated %g times per run", allocs)
	}
}
