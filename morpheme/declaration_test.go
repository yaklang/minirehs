package morpheme

import "testing"

func TestNamedDeclaration(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"<!OWNER note 'hi'>", "<!OWNER note GROUP \"value\">", "<!OWNER % note LABEL 'a' 'b'>"} {
		raw := []byte(s)
		for cut := 0; cut <= len(raw); cut++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(raw[:cut])
			w.FeedChunk(raw[cut:])
			w.InsertTransportBoundary()
			w.Finish()
			d, ok := w.DeclarationAt(0)
			if !ok || d.RawEnd != uint32(len(raw)) || !w.IdentifierIsFold(d.Head, "owner") {
				t.Fatalf("%q at %d, reduction=%t, terms=%+v", s, cut, ok, w.PrimaryAtoms())
			}
		}
	}
	for _, s := range []string{"<!OWNER note>", "<OWNER note='x'>", "<!OWNER note 'x'", "< !OWNER note 'x'>", "<!OWNER/* */a 'b'>", "<!OWNER a GROUP 'x\" >", "<!OWNER b'hello'>", "<!OWNER b 'x' />"} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.DeclarationAt(0); ok {
			t.Error("accepted", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("<!OWNER item "))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("'v'>"))
	w.Finish()
	if _, ok := w.DeclarationAt(0); ok {
		t.Error("crossed fields")
	}
}
