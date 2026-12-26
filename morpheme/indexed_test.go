package morpheme

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestIndexedWrites(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		prefix, pair, suffix string
		slot                 int
	}{
		{"", "color[]=blue&color[0]=red", "", 0},
		{"?", "color[]=blue&color[0]=red", "", 0},
		{"?label=blue&", "n[2]=3&n[2]=4", "", 2},
		{"color=blue&", "color[]=red&color[0]=rose", "", 0},
		{"", "n[12]=21&n[12]=22", "", 12},
		{"", "row[left][]=1&row[left][0]=2", "", 0},
		{"", "row[][7]=1&row[0][7]=2", "", 7},
		{"", "item[]=1&item[0]=2", "&p[k]=blue&p[k][]=new", 0},
		{"a[0][2]=1&b[0][4]=2&", "a[0][]=2&a[0][3]=5", "", 3},
		{"filter=n&list[]=river&", "list[]=stone&list[1]=road", "&n=2", 1},
		{"mark[5]=oak&", "mark[]=tree&mark[6]=elm", "", 6},
		{"a[]=1&", "b[]=9&a[]=2&b[0]=4", "&c=3", 0},
		{"", "fav_tag[]=v1_3&fav_tag[]=v1_6&fav_tag[0]=v2_0", "", 0},
	} {
		for _, mode := range []InputMode{ModePayload, ModeForm, ModeQuery, ModeJSON, ModeHTTPField} {
			cfg := DefaultConfig()
			cfg.Mode = mode
			cfg.DeclaredOnly = mode != ModePayload
			encode := func(s string) string {
				switch mode {
				case ModeForm, ModeQuery:
					return url.QueryEscape(s)
				case ModeJSON:
					b, _ := json.Marshal(s)
					return string(b[1 : len(b)-1])
				}
				return s
			}
			pre, pair, post := encode(tc.prefix), encode(tc.pair), encode(tc.suffix)
			raw := []byte(pre + pair + post)
			for i := 0; i <= len(raw); i++ {
				w.Reset(cfg)
				w.FeedChunk(raw[:i])
				w.FeedChunk(raw[i:])
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				x, ok := w.IndexedRewrite()
				if !ok || int(x.Slot) != tc.slot || int(x.RawStart) != len(pre) || int(x.RawEnd) != len(pre)+len(pair) || x.RawStart >= x.ReplacementStart || x.ReplacementStart >= x.RawEnd {
					t.Errorf("mode=%d pair=%s split=%d ok=%v result=%+v status=%d", mode, tc.pair, i, ok, x, w.Status)
					break
				}
			}
		}
	}
}

func TestIndexedWriteRequiresCompleteIdentity(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{
		"color[]=blue&color[]=red", "color[]=blue&color[1]=red", "color[]=blue&color[0]=blue",
		"a[left][0]=1&a[right][0]=2", "a[left][]=1&a[left][0]=1", "a[2][0]=1&a[1][0]=2",
		"a[][0]=1&a[][0]=2", "a[3][1]=x&a[3][2]=y", "a[0][1]=a&a[0]=b",
		"a[0]=1&a[0]=2&a[0][]=3", "a[b][c]=1&a[b][C]=2", "a[1][2]=1&a[1][02]=2",
		"a[b][2]=1&a[b][2]=3&y[m][=1", "a[b][2]=1&a[b][2]=3&z" + strings.Repeat("[n]", MaxExprStackDepth+1) + "=x",
		"color[0]=blue&color[]=red", "color[]=blue&shade[0]=red", "color[]=blue&Color[0]=red",
		"color[]=blue&color[00]=red", "color[]=blue&color[-1]=red", "color[]=blue&color[+0]=red",
		"??color[]=blue&color[0]=red", "a?color[]=blue&color[0]=red", "color[]=blue&?color[0]=red", "color[]=blue&color[0]=red&", "color[]=blue&color[0]=red more", "color[]=blue& color[0]=red",
		"color[]=blue&color[0]==red", "color[]=blue&color[0]=", "color[]=blue&color[0]=red\n",
		"color[]=blue&color[0]=red&color=green", "color=blue&color[]=red&color[1]=rose", "option[shade]=blue&option[Shade]=red", "option[shade]=blue&option[shade]=blue", "option[01]=a&option[01]=b", "option[a]=b&option[1]=c",
		"color[]=blue&color[0]=red" + strings.Repeat("&a=1", MaxRetainedAtoms),
		strings.Repeat("x", MaxVerifySpanBytes+1) + "[]=blue&" + strings.Repeat("x", MaxVerifySpanBytes+1) + "[0]=red",
		"color[]=blue&color[0]=red&z[]=1&outside",
		"color[]=blue&color[0]=red%00", "color[]=blue&color[0]=red" + strings.Repeat("&a[]=1", MaxRetainedAtoms),
	} {
		w.Scan([]byte(v), DefaultConfig())
		if _, ok := w.IndexedRewrite(); ok {
			t.Errorf("unexpected pair for %.75q", v)
		}
	}
	for _, pair := range [][2]string{{"color[]=blue&", "color[0]=red"}, {"color[]=blue&color[0]=red", "x=9"}, {"", "color[]=blue&color[0]=red"}} {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(pair[0]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(pair[1]))
		w.Finish()
		if _, ok := w.IndexedRewrite(); ok {
			t.Fatal("binding across fields")
		}
	}
}

func TestIndexOrderBoundsAndIdentity(t *testing.T) {
	var order IndexOrder
	for i, v := range []struct {
		owner uint8
		kind  IndexKind
		index uint32
		old   int
		valid bool
	}{
		{0, IndexScalar, 0, -1, false}, {1, IndexMember, 0, -1, false}, {MaxSymbolSlots + 1, IndexExplicit, 0, -1, false}, {1, IndexExplicit, 1 << 31, -1, false},
		{1, IndexMember, 1, -1, true}, {1, IndexExplicit, 1, -1, true}, {2, IndexMember, 1, -1, true},
		{1, IndexMember, 1, 4, true}, {1, IndexExplicit, 1, 5, true}, {2, IndexMember, 1, 6, true},
		{1, IndexAppend, 0, -1, true}, {1, IndexExplicit, 2, 10, true}, {1, IndexScalar, 0, -1, false},
	} {
		if prev, ok := order.Record(v.owner, v.kind, v.index, i); ok != v.valid || prev != v.old {
			t.Errorf("step %d prev=%d valid=%t", i, prev, ok)
		}
	}
}

func TestScalarRebindingsRemainFieldLocal(t *testing.T) {
	w := NewWorkspace()
	const field = "lang=fr&color=red&page=4&color=blue&item=1&item=0"
	for _, mode := range []InputMode{ModePayload, ModeForm, ModeQuery, ModeJSON} {
		cfg := DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != ModePayload
		wire := field
		if mode == ModeQuery || mode == ModeForm {
			wire = url.QueryEscape(field)
		}
		for j := 0; j <= len(wire); j++ {
			w.Reset(cfg)
			w.FeedChunk([]byte(wire[:j]))
			w.FeedChunk([]byte(wire[j:]))
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			got := w.AssignmentRewrites()
			if got.ScalarCount() != 2 || got.Indexed.RawEnd != 0 {
				t.Fatalf("mode=%d split=%d count=%d", mode, j, got.ScalarCount())
			}
			for i, want := range [][3]string{{"color", "red", "blue"}, {"item", "1", "0"}} {
				key, older, newer := got.Scalar(i)
				for q, a := range []Atom{key, older, newer} {
					b, n := w.AssignmentValue(a)
					if string(b[:n]) != want[q] {
						t.Fatalf("value %d/%d mode=%d", i, q, mode)
					}
				}
			}
		}
	}
	for _, s := range []string{"x=1&x=1", "x=1&X=2", "x=1&x=2&x[]=z", "x=1&x=2&open", "x=1&x=2&&y=7", "x=01&x=1", "x=1&x=2&", "x=1&x=2%00"} {
		w.Scan([]byte(s), DefaultConfig())
		list := w.AssignmentRewrites()
		if list.ScalarCount() != 0 {
			t.Errorf("invalid pair from %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("x=one&"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("x=two"))
	w.Finish()
	list := w.AssignmentRewrites()
	if list.ScalarCount() != 0 {
		t.Error("scalar evidence spanned two fields")
	}
}

func TestIndexOrderPathOwnership(t *testing.T) {
	var order IndexOrder
	member := IndexStep{Kind: IndexMember, Slot: 2}
	num := IndexStep{Kind: IndexExplicit, Slot: 2}
	appendStep := IndexStep{Kind: IndexAppend}
	zero := IndexStep{Kind: IndexExplicit}
	for i, tc := range []struct {
		owner uint8
		path  []IndexStep
		first int
	}{
		{1, []IndexStep{member, appendStep}, -1},
		{1, []IndexStep{num, appendStep}, -1},
		{2, []IndexStep{member, appendStep}, -1},
		{2, []IndexStep{member, zero}, 2},
		{1, []IndexStep{num, zero}, 1},
		{1, []IndexStep{member, zero}, 0},
	} {
		first, ok := order.RecordPath(tc.owner, tc.path, i)
		if !ok || first != tc.first {
			t.Fatalf("item=%d first=%d valid=%t", i, first, ok)
		}
	}
	if _, ok := order.RecordPath(1, []IndexStep{num, zero, member}, 8); ok {
		t.Error("accepted a child of a rewritten scalar")
	}
	for _, path := range [][]IndexStep{
		{{Kind: IndexScalar}}, {{Kind: IndexMember}}, {{Kind: IndexExplicit, Slot: 1 << 31}},
		{{Kind: IndexExplicit, Slot: (1 << 31) - 1}, {Kind: IndexMember, Slot: MaxSymbolSlots + 1}},
	} {
		var scratch IndexOrder
		if _, ok := scratch.RecordPath(1, path, 0); ok {
			t.Errorf("admitted incomplete address %+v", path)
		}
	}
	var limit IndexOrder
	for i := 0; i <= maxIndexNodes; i++ {
		_, ok := limit.Record(1, IndexExplicit, uint32(i), i)
		if ok != (i < maxIndexNodes) {
			t.Fatal("address limit", i)
		}
	}
}

func TestIsolatedAssignmentSiblings(t *testing.T) {
	w := NewWorkspace()
	const pair = "mode=alpha&mode=beta"
	for _, tc := range []struct {
		prefix, suffix string
		ok             bool
	}{
		{"?", "", true}, {"?link=/&", "&request-id=key", true},
		{"left-tag=x&", "&folder=/notes", true}, {"", "&folder=/notes/one", true},
		{"?doc-type=book&", "&path=/", true},
		{"??", "", false}, {"?&", "", false}, {"&", "", false},
		{"link=/&", "&link=home", false}, {"link=home&", "&link=/", false},
		{"link=/&", "&link[0]=item", false}, {"link[0]=x&", "&link=/home", false},
		{"mode=/&", "", false}, {"", "&mode=/", false},
		{"item-=a&", "", false}, {"item--key=a&", "", false}, {"item-name=&", "", false},
		{"", "&item-name[1]=a", false}, {"", "&next=//", false}, {"", "&link=/home?filter=x", false},
		{"", "&link=/&", false}, {"", "&link=/bad path", false}, {"", "&link=/../file", false},
		{"", "&note=/a?b", false}, {"", "&broken", false},
	} {
		raw := []byte(tc.prefix + pair + tc.suffix)
		for i := 0; i <= len(raw); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			list := w.AssignmentRewrites()
			if (list.ScalarCount() != 0) != tc.ok {
				t.Fatalf("raw=%q split=%d count=%d", raw, i, list.ScalarCount())
			}
			if tc.ok {
				k, x, y := list.Scalar(0)
				if !w.IdentifierIs(k, "mode") || !w.IdentifierIs(x, "alpha") || !w.IdentifierIs(y, "beta") || int(k.RawStart) != len(tc.prefix) || int(y.RawEnd) != len(tc.prefix)+len(pair) {
					t.Fatalf("sibling joined proof in %q at %d", raw, i)
				}
			}
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("?mode=alpha&"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("mode=beta"))
	w.Finish()
	if p := w.AssignmentRewrites(); p.ScalarCount() != 0 {
		t.Fatal("crossed field boundary")
	}
}
