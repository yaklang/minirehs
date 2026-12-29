package ragel

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

// Independent byte readers are oracles only. The projection is requested
// after both the physical and decoded input have been made unavailable.
func TestReferenceSubscription(t *testing.T) {
	ref := testReferences(t)
	b := NewBuilder()
	b.RuleFlag(0, b.LitI("sample"))
	lit := CompilePercentPlan(PercentOptions{RequireUTF8: true})
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "alpha", Bit: 0}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveJSONMasks(2048, terms); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(form, 6144, terms); err != nil {
		t.Fatal(err)
	}
	if e := b.ObserveReference(ref); e != nil {
		t.Fatal(e)
	}
	if e := b.ObserveReference(ref); e != nil {
		t.Fatal(e)
	}
	if e := b.ObserveReference(testReferences(t)); e == nil {
		t.Fatal("conflicting reference")
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	s, e := p.NewRegionScanner()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	wire, e := CompileWireFormatPlan(WireFormatSpec{Reference: ref, MaxBytes: 16384})
	if e != nil {
		t.Fatal(e)
	}
	var inputs = []string{"h%74tps://exAmple.org/x", "h\\u0074tpS://example.org", "https://a%40host.example/x", "https://x%2fexample.org", "https://ex\\u0061mple.org", "http://a@v.example+path", "%ff", "https://n.example/%4", "ic%20c", "ex%29", "http://127.0.0.1\\/q?p", "http://.127.0.0.1/", "ftp:./x", "http:.localhost/"}
	for _, address := range []string{"", "t", "z", "a:", "a.b", "example.org", "ftp://files.example:21/store", "//user@host.example/a?q=12", "https://127.0.0.1", "https://[::1]:1200", "HTTP://a@example.org:80?q=xy#z", "http://a/b%20c", "http://x:y@host.example/", " https://example.org/%3f", "https%3A%2F%2Fexample.org", "httP%3a//example.org", "https://x%2Fy/A", "https://sample.example/a?x=1&b=marker", "ftp://☀️.example/#a", "//x@x@y.example", "https:／／sample.example", "http:  ", "//sample.example/\t", "//x@host.example" + strings.Repeat("x", 408), "https://" + strings.Repeat("z", 380) + ".com"} {
		for _, pad := range []string{"", " ", "\t ", "\n", " \r\n\t", "\f", "\v"} {
			for _, tail := range []string{"", " a", "\t", "\n ", "  \r\t"} {
				inputs = append(inputs, pad+address+tail)
			}
		}
	}
	g := rand.New(rand.NewSource(8349))
	alphabet := []byte("ABCdef/\\///:.:#9@77?\t\v \r\n%!&10002=")
	for i := 0; i < 500; i++ {
		s := []byte([]string{"https://", "ftp:/", "//", "//x", "h", "%", "a", " ", "1"}[i%9])
		for j := i % 103; j > 0; j-- {
			s = append(s, alphabet[g.Intn(len(alphabet))])
		}
		inputs = append(inputs, string(s))
	}
	for _, n := range []int{63, 64, 65, 128, 512, 1023, 1093, 2037, 4093, 12345, 16382, 16384, 16385, 44123} {
		inputs = append(inputs, "https://user@sample.example/path?x="+strings.Repeat("abc20", n/5)+"%20tail",
			"https://sample.example/path?q="+strings.Repeat("abc%20", n/6)+"MARKER", strings.Repeat("q", n-2)+"%4")
	}
	for _, decode := range []bool{true, false} {
		opts := StreamOptions{CollectMorphology: true, EnableInlineDecode: decode, MaxDecodeBytes: 32768}
		count := 0
		e = s.BeginOptionsOutputs(0, opts, RegionLimits{}, func(out RegionOutput) {
			count++
			raw := []byte(inputs[out.index])
			if len(raw) != 0 {
				for _, v := range []ViewSpec{{Kind: ViewPercent, Percent: form, MaxBytes: 6144}, {Kind: ViewJSON, MaxBytes: 2048}, {Kind: ViewJSON, MaxBytes: 2048, JSONStrict: true}} {
					var buf [6144]byte
					var data []byte
					valid := len(raw) <= v.MaxBytes
					if valid {
						if v.Kind == ViewPercent {
							data, valid = form.Decode(buf[:0], raw, nil)
						} else {
							data, _, valid = decodeJSONStringBody(raw, buf[:0], v.JSONStrict)
						}
					}
					q, ok := ref.ViewProjection(out, v)
					if v.Kind == ViewPercent {
						l := v
						l.Percent = lit
						w, wo := ref.ViewProjection(out, l)
						if strings.Contains(inputs[out.index], "+") {
							if wo {
								t.Fatal("literal plus aliased a changed view", out.index)
							}
						} else if wo != ok || w != q {
							t.Fatal("did not share equivalent output", out.index)
						}
					}
					if valid != ok || valid && ref.Read(data) != q.Facts {
						t.Fatalf("derived view %+v index=%d valid=%t got=%t n=%d", v, out.index, valid, ok, len(data))
					}
				}
			}
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
				spec := ViewSpec{Kind: ViewRaw}
				if tr == TrackDecoded {
					spec.Kind = ViewDecoded
				}
				data, _, _, _, ok := out.resolveView(spec)
				if !ok || len(data) == 0 {
					continue
				}
				old := ref.Read(data)
				auth, aok := expectedAuthority(ref, data, wire.spec.MaxBytes)
				var ip IPAuthorityFacts
				if old.Start >= 0 && old.Start < old.End && old.End <= len(data) {
					ip = classifyIPAuthorityBytes(data[max(old.At+1, old.Start):old.End])
				}
				ctx := out.delivery.activeData
				buf := out.lane.normBuf
				out.delivery.activeData = nil
				out.lane.normBuf = nil
				point, ready := ref.Projection(out, tr)
				d, valid := wire.Authority(out, tr)
				out.delivery.activeData = ctx
				out.lane.normBuf = buf
				if !ready || point.Facts != old || point.HostIP != ip {
					t.Fatalf("decode=%t index=%d track=%d n=%d ready=%t readerEqual=%t ip=%+v want=%+v", decode, out.index, tr, len(data), ready, point.Facts == old, point.HostIP, ip)
				}
				if valid != aok || d != auth {
					t.Fatalf("decode=%t index=%d track=%d n=%d auth=%+v/%v want=%+v/%v", decode, out.index, tr, len(data), d, valid, auth, aok)
				}
			}
		})
		if e != nil {
			t.Fatal(e)
		}
		for i, x := range inputs {
			if i%3 == 0 {
				_, e = s.PushLiteralPlus(i, []byte(x))
			} else {
				_, e = s.Push(i, []byte(x))
			}
			if e != nil {
				t.Fatal(e)
			}
		}
		if _, e = s.Finish(); e != nil || count != len(inputs) {
			t.Fatal(e, count)
		}
	}
}

func TestReferenceSubscriptionLiteral(t *testing.T) {
	ref := testReferences(t)
	b := NewBuilder()
	b.RuleFlag(0, b.LitI("sample"))
	lit := CompilePercentPlan(PercentOptions{RequireUTF8: true})
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	if b.ObserveLiteralReference(lit) == nil {
		t.Fatal("missing base")
	}
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "alpha"}})
	if err != nil || b.ObserveReference(ref) != nil || b.ObservePercentMasks(form, 512, terms) != nil {
		t.Fatal("declare")
	}
	if b.ObserveLiteralReference(form) == nil || b.ObserveLiteralReference(CompilePercentPlan(PercentOptions{})) == nil {
		t.Fatal("different decoding accepted")
	}
	if err = b.ObserveLiteralReference(lit); err != nil {
		t.Fatal(err)
	}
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
	var inputs []string
	for _, pre := range []string{"https://", "h%74tps://", "//", "%2f/", "abc=", "+", "http+", ""} {
		for _, host := range []string{"s+ample", "a%2bb", "+%40a", "x:%2B@x", "abc", "a%zz+x", "%ff+x", "s%20+le", "%2B", "%2+"} {
			for _, suf := range []string{".example/1+2", ".example?q=%2B%20", "/", "/q?", "+/", "%", "%d", "%ff", strings.Repeat("+", 513)} {
				inputs = append(inputs, pre+host+suf)
			}
		}
	}
	count := 0
	if err = s.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 4096}, RegionLimits{}, func(out RegionOutput) {
		count++
		raw := []byte(inputs[out.index])
		for _, plan := range []*PercentPlan{lit, form} {
			var dst [1024]byte
			view, ok := plan.Decode(dst[:0], raw, nil)
			ok = ok && len(raw) <= 512
			spec := ViewSpec{Kind: ViewPercent, Percent: plan, MaxBytes: 512}
			source := out.delivery.activeData
			out.delivery.activeData = nil
			q, ready := ref.ViewProjection(out, spec)
			col, n := ref.viewColumn(out, spec)
			out.delivery.activeData = source
			if ready != ok || ok && (col == nil || n != len(view) || ref.Read(view) != q.Facts) {
				t.Fatalf("index %d len=%d/%d literal=%t ready=%t/%t", out.index, n, len(view), plan == lit, ready, ok)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	for i, in := range inputs {
		if _, err = s.Push(i, []byte(in)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.Finish(); err != nil || count != len(inputs) {
		t.Fatal(count, err)
	}
}

// Independent whole-input oracle, solely for checking the streaming
// boundary recognizer. Never consume subscription output as its own oracle.
func expectedAuthority(ref *ReferencePlan, data []byte, limit int) (x AuthorityDiffFacts, ok bool) {
	if len(data) < 4 || len(data) > limit {
		return x, false
	}
	b := trimASCIISpace(data)
	if len(b) < 4 || bytes.IndexByte(b, ':') < 2 {
		return x, true
	}
	q := ref.Read(b)
	if q.Status != 0 || q.Dirty || q.Start < 0 || q.End <= q.Start || q.End > len(b) {
		return x, true
	}
	i := q.Start
	if q.At >= i && q.At < q.End {
		i = q.At + 1
		x.HasMultiAuthority = true
	}
	ip := classifyIPAuthorityBytes(b[i:q.End])
	if ip.Valid {
		x.HostIPScope = ip.Scope
		x.HostObfuscated = ip.Obfuscated
	}
	return x, true
}
