package ragel

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func buildTestHTTPPlan(t testing.TB, response bool) (*HTTPPlan, *CookieGrammar, *HeaderColumnPlan) {
	t.Helper()
	const (
		roleHost Role = 1 + iota
		roleUA
		roleAccept
		roleAcceptEnc
		roleAcceptLang
		roleConn
		roleCookie
		roleCT
		roleCL
		roleTE
		roleTEHeader
		roleReferer
		roleOrigin
		roleSetCookie
		roleLocation
		roleDisposition
	)
	const (
		markHost uint16 = 1 << iota
		markVal
		markParam
	)
	keys := []HeaderKey{
		{Name: "host", Role: roleHost, Class: 1},
		{Name: "user-agent", Role: roleUA, Class: 2},
		{Name: "accept", Role: roleAccept, Class: 4},
		{Name: "accept-encoding", Role: roleAcceptEnc, Class: 8},
		{Name: "accept-language", Role: roleAcceptLang, Class: 16},
		{Name: "connection", Role: roleConn, Class: 32},
		{Name: "cookie", Role: roleCookie, Class: 64},
		{Name: "content-type", Role: roleCT, Class: 128},
		{Name: "content-length", Role: roleCL, Class: 256},
		{Name: "transfer-encoding", Role: roleTE, Class: 512},
		{Name: "te", Role: roleTEHeader, Class: 1024},
		{Name: "referer", Role: roleReferer, Class: 2048},
		{Name: "origin", Role: roleOrigin, Class: 4096},
		{Name: "set-cookie", Role: roleSetCookie, Class: 8192},
		{Name: "location", Role: roleLocation, Class: 16384},
		{Name: "content-disposition", Role: roleDisposition, Class: 32768},
	}
	hp, err := CompileHeaderPlan(HeaderSpec{
		Keys:       keys,
		HashPrefix: "H:",
		Marks: []HeaderMark{
			{Mask: markHost, Roles: []Role{roleHost}, Bytes: "'\"${}<>;/\\@"},
			{Mask: markVal, Roles: []Role{roleAcceptLang, roleTE}, Bytes: "<>'\"`${}();|\\"},
			{Mask: markParam, Roles: []Role{roleAccept, roleAcceptEnc, roleConn}, Bytes: "<>'\"`${}();|\\=%@"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sp, err := CompileStartPlan(StartSpec{
		Methods: []string{"GET", "POST", "PUT", "DELETE", "HEAD"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mp := exampleMedia(t)
	teMask, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "chunked"}, {Bit: 1, Text: "trailers"}})
	if err != nil {
		t.Fatal(err)
	}
	locMask, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "login"}, {Bit: 1, Text: "auth"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := HTTPSpec{
		Start:       sp,
		Headers:     hp,
		Response:    response,
		Length:      roleCL,
		Transfer:    roleTE,
		ContentType: roleCT,
		Media:       mp,
		LineWindow:  16384,
	}
	if response {
		sc, err := CompileSetCookiePlan(SetCookieSpec{})
		if err != nil {
			t.Fatal(err)
		}
		spec.SetCookie = roleSetCookie
		spec.Attributes = sc
		spec.Terms = map[Role]*LiteralMask{roleLocation: locMask}
	} else {
		spec.Cookie = roleCookie
		spec.Terms = map[Role]*LiteralMask{roleTEHeader: teMask}
	}
	plan, err := CompileHTTPPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !response {
		encExact, err := CompileExactWords([]string{"gzip, deflate, br", "gzip, deflate", "gzip"})
		if err != nil {
			t.Fatal(err)
		}
		accExact, err := CompileExactWords([]string{"*/*", "application/json", "text/html"})
		if err != nil {
			t.Fatal(err)
		}
		langExact, err := CompileExactWords([]string{"en-US,en;q=0.9", "zh-CN,zh;q=0.9"})
		if err != nil {
			t.Fatal(err)
		}
		hv, err := hp.CompileValues(map[string]*ExactWords{
			"accept-encoding": encExact,
			"accept":          accExact,
			"accept-language": langExact,
		})
		if err != nil {
			t.Fatal(err)
		}
		plan, err = plan.WithValues(hv)
		if err != nil {
			t.Fatal(err)
		}
	}

	var cg *CookieGrammar
	var colPlan *HeaderColumnPlan
	if !response {
		forms, err := CompileASCIIClassifier([]string{"[0-9]+", "[a-fA-F0-9]{16,64}", "[A-Za-z0-9_-]{8,}"}, 256)
		if err != nil {
			t.Fatal(err)
		}
		names, err := CompileTextPlan(TextSpec{
			Words: []Word{{ID: 1, Text: "session", Match: WordContains, Class: 1, FoldASCII: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		cg, err = CompileCookieNames(CookieSchema{
			Fields: CookieSpec{
				NameContains:  []string{"admin"},
				NameExact:     []string{"__proto__"},
				NameSpecial:   "<>\"'",
				Forms:         forms,
				MaxValueBytes: 512,
				MaxFormBytes:  512,
			},
		}, names)
		if err != nil {
			t.Fatal(err)
		}
		prefixForm, err := CompileASCIIClassifier([]string{"http://", "https://"}, 64)
		if err != nil {
			t.Fatal(err)
		}
		colPlan, err = plan.CompileHeaderColumns(
			HeaderSelection{Role: roleReferer, Prefix: prefixForm},
			HeaderSelection{Role: roleOrigin, Prefix: prefixForm},
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	return plan, cg, colPlan
}

type capturedHeader struct {
	line    []byte
	restNil bool
	restLen int
	lower   []byte
	field   HeaderLine
	control HTTPControl
	cookies []CookieEvent
	colRes  HeaderResult
	hasCol  bool
}

func runRefHeaders(plan *HTTPPlan, cg *CookieGrammar, colPlan *HeaderColumnPlan, raw []byte, hash bool) (HTTPHead, []capturedHeader) {
	var start StartLine
	var head HTTPHead
	_, rem := head.SplitStart(plan, raw, &start)
	var cols HeaderColumns
	if colPlan != nil {
		cols.Reset(colPlan)
		_ = head.UseColumns(&cols)
	}
	var cb CookieBatch
	if cg != nil {
		cb.ResetCookieHeaders(cg)
	}
	var names CookieNames
	var scratch [48]byte
	var out []capturedHeader

	for len(rem) > 0 {
		block := rem
		var f HeaderLine
		var c HTTPControl
		var cptr *CookieBatch
		if cg != nil {
			cptr = &cb
		}
		ln, next, low := head.OpenHeader(rem, scratch[:], hash, &f, &c, cptr)
		var cevs []CookieEvent
		if cptr != nil && cptr.InHeader() {
			var ce CookieEvent
			for cptr.Next(&ce, &names, false) {
				cevs = append(cevs, ce)
			}
			ln, next = head.CloseCookie(block, &f, cptr)
		}
		var colRes HeaderResult
		var hasCol bool
		if colPlan != nil {
			colRes, hasCol = cols.Result()
		}
		var lowCopy []byte
		if low != nil {
			lowCopy = append([]byte(nil), low...)
		}
		out = append(out, capturedHeader{
			line:    ln,
			restNil: next == nil,
			restLen: len(next),
			lower:   lowCopy,
			field:   f,
			control: c,
			cookies: cevs,
			colRes:  colRes,
			hasCol:  hasCol,
		})
		rem = next
		if len(ln) == 0 {
			break
		}
	}
	return head, out
}

func runBatchHeaders(plan *HTTPPlan, cg *CookieGrammar, colPlan *HeaderColumnPlan, raw []byte, hash bool, cookieLimit int) (HTTPHead, []capturedHeader) {
	var start StartLine
	var head HTTPHead
	_, rem := head.SplitStart(plan, raw, &start)
	var cols HeaderColumns
	if colPlan != nil {
		cols.Reset(colPlan)
		_ = head.UseColumns(&cols)
	}
	var cb CookieBatch
	var cptr *CookieBatch
	if cg != nil {
		cb.ResetCookieHeaders(cg)
		cptr = &cb
	}
	var batch HTTPHeadBatch
	head.UseBatch(&batch, rem, cookieLimit)
	defer batch.Release()
	var names CookieNames
	var scratch [48]byte
	var out []capturedHeader
	var f HeaderLine
	var c HTTPControl

	for len(rem) > 0 {
		block := rem
		ln, next, low := head.OpenHeader(rem, scratch[:], hash, &f, &c, cptr)
		var cevs []CookieEvent
		if cptr != nil && cptr.InHeader() {
			var ce CookieEvent
			for cptr.Next(&ce, &names, false) {
				cevs = append(cevs, ce)
			}
			ln, next = head.CloseCookie(block, &f, cptr)
		}
		var colRes HeaderResult
		var hasCol bool
		if colPlan != nil {
			colRes, hasCol = cols.Result()
		}
		var lowCopy []byte
		if low != nil {
			lowCopy = append([]byte(nil), low...)
		}
		out = append(out, capturedHeader{
			line:    ln,
			restNil: next == nil,
			restLen: len(next),
			lower:   lowCopy,
			field:   f,
			control: c,
			cookies: cevs,
			colRes:  colRes,
			hasCol:  hasCol,
		})
		rem = next
		if len(ln) == 0 {
			break
		}
	}
	return head, out
}

func assertHTTPParity(t *testing.T, label string, refHead HTTPHead, ref []capturedHeader, gotHead HTTPHead, got []capturedHeader) {
	t.Helper()
	refHead.columns, refHead.batch, refHead.plan = nil, nil, nil
	gotHead.columns, gotHead.batch, gotHead.plan = nil, nil, nil
	if refHead != gotHead {
		t.Fatalf("%s: HTTPHead mismatch:\n  ref=%+v\n  got=%+v", label, refHead, gotHead)
	}
	if len(ref) != len(got) {
		t.Fatalf("%s: header count mismatch: ref=%d got=%d", label, len(ref), len(got))
	}
	for i := range ref {
		r, g := ref[i], got[i]
		if !bytes.Equal(r.line, g.line) || r.restNil != g.restNil || r.restLen != g.restLen {
			t.Fatalf("%s[%d]: line/rest mismatch:\n  ref=(%q, nil=%v, len=%d)\n  got=(%q, nil=%v, len=%d)",
				label, i, r.line, r.restNil, r.restLen, g.line, g.restNil, g.restLen)
		}
		if (r.lower == nil) != (g.lower == nil) || !bytes.Equal(r.lower, g.lower) {
			t.Fatalf("%s[%d]: lower mismatch: ref=%q(nil=%v) got=%q(nil=%v)", label, i, r.lower, r.lower == nil, g.lower, g.lower == nil)
		}
		if r.field != g.field {
			t.Fatalf("%s[%d]: HeaderLine mismatch:\n  ref=%+v\n  got=%+v", label, i, r.field, g.field)
		}
		if r.control != g.control {
			t.Fatalf("%s[%d]: HTTPControl mismatch:\n  ref=%+v\n  got=%+v", label, i, r.control, g.control)
		}
		if r.hasCol != g.hasCol || r.colRes != g.colRes {
			t.Fatalf("%s[%d]: HeaderColumn mismatch:\n  ref=(%v,%+v)\n  got=(%v,%+v)", label, i, r.hasCol, r.colRes, g.hasCol, g.colRes)
		}
		if len(r.cookies) != len(g.cookies) {
			t.Fatalf("%s[%d]: cookie count mismatch: ref=%d got=%d", label, i, len(r.cookies), len(g.cookies))
		}
		for j := range r.cookies {
			if r.cookies[j] != g.cookies[j] {
				t.Fatalf("%s[%d] cookie[%d] mismatch:\n  ref=%+v\n  got=%+v", label, i, j, r.cookies[j], g.cookies[j])
			}
		}
	}
}

func TestHTTPHeadBatchParity(t *testing.T) {
	reqPlan, cg, colPlan := buildTestHTTPPlan(t, false)
	respPlan, _, _ := buildTestHTTPPlan(t, true)

	var manyHdrs strings.Builder
	manyHdrs.WriteString("GET /big HTTP/1.1\r\nHost: example.com\r\n")
	for i := 0; i < 80; i++ {
		fmt.Fprintf(&manyHdrs, "X-Custom-%02d: val-%02d-abcdef0123456789\r\n", i, i)
	}
	manyHdrs.WriteString("Cookie: ")
	for i := 0; i < 140; i++ {
		if i > 0 {
			manyHdrs.WriteString("; ")
		}
		fmt.Fprintf(&manyHdrs, "k%d=v%d", i, i)
	}
	manyHdrs.WriteString("\r\n\r\n")

	reqCases := []struct {
		name string
		raw  string
	}{
		{
			name: "browser_get_with_cookies_and_columns",
			raw: "GET /api/v1/items?id=42 HTTP/1.1\r\n" +
				"Host: shop.example.com\r\n" +
				"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0\r\n" +
				"Accept: application/json\r\n" +
				"Accept-Encoding: gzip, deflate, br\r\n" +
				"Accept-Language: en-US,en;q=0.9\r\n" +
				"Referer: https://shop.example.com/home\r\n" +
				"Origin: https://shop.example.com\r\n" +
				"Connection: keep-alive\r\n" +
				"Cookie: session_id=deadbeefcafebabe1234; theme=dark; admin_flag=1; session_id=dupval; __proto__=x\r\n" +
				"X-Request-Id: req-9876543210\r\n" +
				"\r\n",
		},
		{
			name: "post_json_cl_te_literals",
			raw: "POST /submit HTTP/1.1\r\n" +
				"Host: api.example.com:8443\r\n" +
				"Content-Type: application/json; charset=utf-8\r\n" +
				"Content-Length: 17\r\n" +
				"TE: trailers, chunked\r\n" +
				"Accept: text/html,application/xhtml+xml;q=0.9\r\n" +
				"Accept-Encoding: gzip, deflate, br   \r\n" +
				"Accept-Language: fr-FR;q=0.8<tag>\r\n" +
				"\r\n" +
				`{"hello":"world"}`,
		},
		{
			name: "cl_edge_cases_and_transfer_encoding",
			raw: "POST /sm HTTP/1.1\r\n" +
				"Content-Length: 00042\r\n" +
				"Content-Length: 99999999999999999999999999999\r\n" +
				"Content-Length: 12 34\r\n" +
				"Content-Length: \r\n" +
				"Transfer-Encoding:  chunked \r\n" +
				"Transfer-Encoding: identity\r\n" +
				"Transfer-Encoding: \r\n" +
				"Transfer-Encoding: \x0bchunked\r\n" +
				"\r\n",
		},
		{
			name: "cookie_fallback_and_multi_cookie_dups",
			raw: "GET /c HTTP/1.1\r\n" +
				"Cookie: a=1; b=2\r\n" +
				"Cookie: barefrag; a=3; c=4\r\n" +
				"Cookie:    \r\n" +
				"Cookie: d=5; b=6\r\n" +
				"\r\n",
		},
		{
			name: "malformed_nul_bare_lf_oversized_unknown",
			raw: "GET /m HTTP/1.1\n" +
				"Host: ok.com\r\n" +
				"Bad Name: v\r\n" +
				":pseudo: v\r\n" +
				"NoColonHere\r\n" +
				"X-With-Nul: abc\x00def\r\n" +
				"Accept-Encoding: gzip\x00deflate\r\n" +
				"X-" + strings.Repeat("a", 60) + ": longkey\r\n" +
				"X-Exactly48BytesLongHeaderNameForBoundaryTesting: ok\r\n" +
				"Host: a\r\rb\r\n" +
				"Accept-Encoding: gzip\r \r\n" +
				"\r\r\nbody",
		},
		{
			name: "truncated_eof_no_newline",
			raw:  "GET /eof HTTP/1.1\r\nHost: example.com\r\nX-Last: partial",
		},
		{
			name: "truncated_empty_cr_only",
			raw:  "GET /eof2 HTTP/1.1\r\nHost: example.com\r\n\r\r",
		},
		{
			name: "many_headers_and_many_cookies_overflow",
			raw:  manyHdrs.String(),
		},
	}

	for _, tc := range reqCases {
		for _, hash := range []bool{false, true} {
			for _, cLimit := range []int{-1, 24, 0} {
				for _, withCols := range []bool{false, true} {
					var cp *HeaderColumnPlan
					if withCols {
						cp = colPlan
					}
					label := fmt.Sprintf("%s/hash=%v/climit=%d/cols=%v", tc.name, hash, cLimit, withCols)
					refH, refEvs := runRefHeaders(reqPlan, cg, cp, []byte(tc.raw), hash)
					gotH, gotEvs := runBatchHeaders(reqPlan, cg, cp, []byte(tc.raw), hash, cLimit)
					assertHTTPParity(t, label, refH, refEvs, gotH, gotEvs)
				}
			}
		}
	}

	respRaw := []byte("HTTP/1.1 200 OK\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 128\r\n" +
		"Location: https://example.com/login?next=/\r\n" +
		"Set-Cookie: sid=abc; HttpOnly; Secure\r\n" +
		"X-Trace-Id: trace-00112233445566778899\r\n" +
		"Connection: keep-alive\r\n" +
		"\r\n" +
		`{"ok":true}`)
	refH, refEvs := runRefHeaders(respPlan, nil, nil, respRaw, true)
	gotH, gotEvs := runBatchHeaders(respPlan, nil, nil, respRaw, true, 0)
	assertHTTPParity(t, "response", refH, refEvs, gotH, gotEvs)
}

func BenchmarkHTTPHeadBatch(b *testing.B) {
	reqPlan, cg, _ := buildTestHTTPPlan(b, false)
	raw := []byte("GET /api/v1/items?id=42 HTTP/1.1\r\n" +
		"Host: shop.example.com\r\n" +
		"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n" +
		"Accept-Encoding: gzip, deflate, br\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Connection: keep-alive\r\n" +
		"Cookie: sid=deadbeefcafebabe1234567890abcdef; theme=dark; lang=en_US; cart=918273; tz=UTC; pref=compact; ab=v2; consent=yes\r\n" +
		"X-Request-Id: req-9876543210abcdef\r\n" +
		"X-Forwarded-For: 203.0.113.42\r\n" +
		"\r\n")

	var baseStart StartLine
	var baseHead HTTPHead
	_, remOnly := baseHead.SplitStart(reqPlan, raw, &baseStart)

	b.Run("HeadersOnly_BatchNative", func(b *testing.B) {
		var head HTTPHead
		var cb CookieBatch
		var batch HTTPHeadBatch
		var names CookieNames
		var scratch [48]byte
		var f HeaderLine
		var c HTTPControl
		var ce CookieEvent
		head = baseHead
		cb.ResetCookieHeaders(cg)
		head.UseBatch(&batch, remOnly, -1)
		head.OpenHeader(remOnly, scratch[:], false, &f, &c, &cb)
		batch.Release()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			head = baseHead
			rem := remOnly
			cb.ResetCookieHeaders(cg)
			head.UseBatch(&batch, rem, -1)
			for len(rem) > 0 {
				block := rem
				ln, next, _ := head.OpenHeader(rem, scratch[:], false, &f, &c, &cb)
				if cb.InHeader() {
					for cb.Next(&ce, &names, false) {
					}
					ln, next = head.CloseCookie(block, &f, &cb)
				}
				rem = next
				if len(ln) == 0 {
					break
				}
			}
			batch.Release()
			names.Reset()
		}
	})

	b.Run("HeadersOnly_OpenHeaderRef", func(b *testing.B) {
		var head HTTPHead
		var cb CookieBatch
		var names CookieNames
		var scratch [48]byte
		var f HeaderLine
		var c HTTPControl
		var ce CookieEvent
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			head = baseHead
			rem := remOnly
			cb.ResetCookieHeaders(cg)
			for len(rem) > 0 {
				block := rem
				ln, next, _ := head.OpenHeader(rem, scratch[:], false, &f, &c, &cb)
				if cb.InHeader() {
					for cb.Next(&ce, &names, false) {
					}
					ln, next = head.CloseCookie(block, &f, &cb)
				}
				rem = next
				if len(ln) == 0 {
					break
				}
			}
			names.Reset()
		}
	})
}
