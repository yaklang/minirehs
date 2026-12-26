package morpheme

import (
	"strings"
	"testing"
)

func TestElementLayout(t *testing.T) {
	w := NewWorkspace()
	parse := func(s string) Elements {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		return w.CompleteLayout().ElementTree(0)
	}
	const doc = " <Book>\n <v.Chapter><part label = \"Intro\"/></v.Chapter><last />\n</Book>\n"
	tree := parse(doc)
	n := tree.Nodes()
	if len(n) != 4 || !tree.Is(1, "v.Chapter") || tree.Is(1, "v") || tree.Is(4, "") || n[1].Parent != 0 || n[2].Parent != 1 ||
		n[0].Parent != -1 || n[3].Parent != 0 || n[2].Attributes() != 1 || doc[n[1].RawStart:n[1].RawEnd] != "<v.Chapter><part label = \"Intro\"/></v.Chapter>" {
		t.Fatalf("tree %+v", n)
	}
	key, val := n[2].Attribute(0)
	if !tree.r.Is(key, "label") || !tree.r.QuotedWord(val, "") {
		t.Fatal("attribute ownership")
	}
	for _, s := range []string{"<Book><p/></book>", "<n><a></n></a>", "<n name=word/>", "<a/><b/>", "<a>x</a>", "<x>", "<a.B></a.b>", "<a .B/>", "<a><b></b>", "</x>", "<x/>\n?", strings.Repeat("<q>", MaxExprStackDepth+1) + strings.Repeat("</q>", MaxExprStackDepth+1)} {
		v := parse(s)
		if len(v.Nodes()) != 0 {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestQualifiedElementLayout(t *testing.T) {
	w := NewWorkspace()
	read := func(s string) FieldLayout {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		for i := range s {
			w.FeedChunk([]byte{s[i]})
		}
		w.Finish()
		return w.CompleteLayout()
	}
	doc := "<a:Book id='1' b:a='two' type='T' c:k=\"Z\"><a:Page/></a:Book>"
	r := read(doc)
	tree, legacy := r.QualifiedTree(0), r.ElementTree(0)
	nodes := tree.Nodes()
	p, l := tree.Name(0)
	q, b := tree.Name(1)
	if len(legacy.Nodes()) != 0 || len(nodes) != 2 || !r.SameWord(p, q) || !r.Is(l, "Book") || !r.Is(b, "Page") || nodes[1].Parent != 0 || nodes[0].Attributes() != 4 {
		t.Fatalf("legacy=%v nodes=%v", legacy.Nodes(), nodes)
	}
	for i, key := range []string{"id", "b", "type", "c"} {
		k, v := nodes[0].Attribute(i)
		if !r.Is(k, key) || v-k != 2+2*(i%2) || string(r.QuotedToken(v)) != []string{"1", "two", "T", "Z"}[i] {
			t.Errorf("attribute %d => %d %d", i, k, v)
		}
	}
	for _, s := range []string{"<a:B></b:B>", "<a :B/>", "<a: B/>", "<a:B k :p='q'/>", "<a:B k: p='q'/>", "<a:B k:p:q='v'/>", "<a:B k:p='v'z='1'/>", "<a:B k:p='v'", "<a:B k:p='v'></a:b>"} {
		tree := read(s).QualifiedTree(0)
		if len(tree.Nodes()) != 0 {
			t.Errorf("accepted %q", s)
		}
	}
}
