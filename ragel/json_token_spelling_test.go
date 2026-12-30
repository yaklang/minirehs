package ragel

import "testing"

func TestJSONTokenSpelling(t *testing.T) {
	atoms, err := CompileASCIIClassifier([]string{"(?i:page)", "[0-9]+", "[0-9]{4,}", "true|null|false", ""}, 64)
	if err != nil {
		t.Fatal(err)
	}
	text, err := CompileTextPlan(TextSpec{Forms: atoms})
	if err != nil {
		t.Fatal(err)
	}
	project, err := CompileSpelling("name/", text)
	if err != nil {
		t.Fatal(err)
	}
	for _, loose := range []bool{false, true} {
		plan, err := CompileJSONContainer(JSONContainerSpec{TokenSpelling: project, Loose: loose, SingleQuotes: true, BoundariesOnly: true, Paths: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{
			"{\"pAge\":1234,\"list\":[\"12\",\"\",null,\"true\",false,true,\"a\\\"b\"]}",
			"{\"key\\u0031\":\"\\u0032\",\"a\":-2.5,\"t\":\"北\",\"s\":12}",
			"{'Page':'0023', '10': 12}",
			"{\"p\":3,\"t\":\"incompl",
		} {
			src := []byte(v)
			check := func(r *JSONContainerReader, e JSONEvent) {
				a := r.TokenSpelling()
				switch e.Kind {
				case JSONKey, JSONStringValue, JSONScalarValue:
					start, end := e.Start, e.End
					if e.Kind != JSONScalarValue {
						x := r.Text()
						start, end = x.Start, x.End
					}
					if want := project.ReadString(v[start:end]); want != a {
						t.Fatalf("loose=%t token %d [%d,%d) got %+v want %+v", loose, e.Kind, start, end, a, want)
					}
				default:
					if a.Present {
						t.Fatal("punctuation retained previous token")
					}
				}
			}
			c := plan.Read(src, 0)
			var e JSONEvent
			count := 0
			for c.Next(&e) {
				check(&c.JSONContainerReader, e)
				count++
			}
			if count < 3 {
				t.Fatal("missing events")
			}
			for cut := 0; cut <= len(src); cut++ {
				var r JSONContainerReader
				if err = r.Reset(plan, 0); err != nil {
					t.Fatal(err)
				}
				n := 0
				for j, b := range [][]byte{src[:cut], src[cut:]} {
					for {
						k, ok, err := r.Next(b, j == 1, &e)
						if err != nil || k > len(b) {
							t.Fatalf("consume %d: %v", k, err)
						}
						b = b[k:]
						if !ok {
							if len(b) != 0 {
								t.Fatal("stalled")
							}
							break
						}
						check(&r, e)
						n++
					}
				}
				if n != count {
					t.Fatalf("cut %d length %d want %d", cut, n, count)
				}
			}
		}
	}
}

func TestJSONTokenSpellingLifecycle(t *testing.T) {
	v, err := CompileSpelling("key/", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileJSONContainer(JSONContainerSpec{TokenSpelling: v})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Read([]byte("\"title\""), 0)
	c.ProbeNext = true
	var e JSONEvent
	if !c.Next(&e) || e.Kind != JSONPrefix || c.TokenSpelling().Present {
		t.Fatal("published pending string")
	}
	if err = c.AdvancePrefix(e.End + 1); err != nil {
		t.Fatal(err)
	}
	if !c.Next(&e) || c.TokenSpelling().Present {
		t.Fatal("partial claim became exact")
	}
	raw := []byte("{\"word\":123,\"empty\":\"\"}")
	if n := testing.AllocsPerRun(30, func() {
		p.ReadInto(raw, 0, &c)
		count := 0
		for c.Next(&e) {
			if c.TokenSpelling().Present {
				count++
			}
		}
		if count != 4 {
			panic("token count")
		}
	}); n != 0 {
		t.Fatalf("%g allocations", n)
	}
	p, err = CompileJSONContainer(JSONContainerSpec{TokenSpelling: v, Limits: GrammarLimits{Events: 1}})
	if err != nil {
		t.Fatal(err)
	}
	p.ReadInto([]byte("{\"last\":"), 0, &c)
	for c.Next(&e) {
	}
	if c.TokenSpelling().Present || c.Summary().Dropped == 0 {
		t.Fatal("unpublished key escaped its budget")
	}
}
