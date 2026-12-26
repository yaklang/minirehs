package morpheme

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The producer may assign different roles to the same text (e.g. a word
// inside a quoted label). Only the active grammar decides what it consumes.
func projectLabels(p *IdentifierPlan, src []byte, base int, storage *ragel.LexemeBuffer, work *ragel.LexemeWork) IdentifierField {
	f := p.BeginField(src, base, ragel.RunIndex{}, storage, work)
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == ' ' || c == '\t':
			i += f.Horizontal(base + i)
		case c >= '0' && c <= '9':
			i += f.Decimal(base + i)
		case p.Lexemes().Accepts(c):
			n, _, _ := f.Word(base + i)
			i += n
		default:
			i++
		}
	}
	return f
}

func sameFieldProjection(a, b *Workspace) bool {
	return a.Status == b.Status && a.Ledger == b.Ledger &&
		slices.Equal(a.PrimaryAtoms(), b.PrimaryAtoms()) && slices.Equal(a.DerivedAtoms(), b.DerivedAtoms()) &&
		slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) && slices.Equal(a.DerivedBoundaries(), b.DerivedBoundaries()) &&
		slices.Equal(a.PrimaryComposites(), b.PrimaryComposites()) && slices.Equal(a.DerivedComposites(), b.DerivedComposites()) &&
		slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) && slices.Equal(a.EffectiveRelations(), b.EffectiveRelations()) &&
		a.EffectiveFragments() == b.EffectiveFragments() && a.EffectiveLanguages() == b.EffectiveLanguages() &&
		a.ProjectVector() == b.ProjectVector() && a.ProjectContentVector() == b.ProjectContentVector() &&
		a.ProjectCoreVector() == b.ProjectCoreVector() && a.ProjectContentCoreVector() == b.ProjectContentCoreVector()
}

func TestIdentifierFieldEverySplit(t *testing.T) {
	p, err := CompileIdentifierPlan([]string{"Item|Green"})
	if err != nil {
		t.Fatal(err)
	}
	var storage ragel.LexemeBuffer
	a, b := NewWorkspace(), NewWorkspace()
	rng := rand.New(rand.NewSource(361))
	for _, text := range []string{
		"Item=Green_2  12px\tCold Tea 12345678901234567890",
		"label=Paper%20Bag+Small 82mm, color=绿茶",
		"Label: \"Light Blue\" Box.尺寸 40.5cm",
		"Stock=Tea\\u0020Leaf \t 5e2g, weight: 0.25",
		"Book shelf: Ηello and Ｔｅａ 009", "SKU-A32+Z99 1.23E4 Units",
		"Title: \"unfinished Blue_2", "Store\tA %2 receipt\xffHead\x80",
		"Item=" + strings.Repeat("Green", 9) + " 1.25",
	} {
		src := []byte(text)
		var work ragel.LexemeWork
		field := projectLabels(p, src, 0, &storage, &work)
		for _, mode := range []InputMode{ModeJSON, ModeQuery, ModePayload} {
			cfg := DefaultConfig()
			cfg.Mode = mode
			cfg.DeclaredOnly = mode != ModePayload
			check := func(cuts []int) {
				a.Reset(cfg)
				b.Reset(cfg)
				offset := 0
				for _, end := range cuts {
					a.FeedChunk(src[offset:end])
					b.FeedProjected(src[offset:end], &field)
					offset = end
				}
				if cfg.DeclaredOnly {
					a.InsertTransportBoundary()
					b.InsertTransportBoundary()
				}
				a.Finish()
				b.Finish()
				if !sameFieldProjection(a, b) {
					t.Fatalf("mode=%d cuts=%v text=%q", mode, cuts, text)
				}
			}
			for i := 0; i <= len(src); i++ {
				check([]int{i, len(src)})
			}
			for trial := 0; trial < 6; trial++ {
				cuts := []int{}
				for i := 1 + rng.Intn(6); i < len(src); i += 1 + rng.Intn(6) {
					cuts = append(cuts, i)
				}
				check(append(cuts, len(src)))
			}
		}
		if work.UsedWords == 0 {
			t.Fatalf("no word spans used for %q", text)
		}
	}
}

func TestIdentifierFieldBudgetsAndIsolation(t *testing.T) {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		t.Fatal(err)
	}
	var storage ragel.LexemeBuffer
	var work ragel.LexemeWork
	a, b := NewWorkspace(), NewWorkspace()
	src := []byte("Receipt_1=Annual%20Report " + strings.Repeat("Item 42  ", 60))
	field := projectLabels(p, src, 0, &storage, &work)
	if work.Overflow == 0 {
		t.Fatal("expected bounded retention")
	}
	for _, limit := range []uint32{1, 3, 9, 11, 26, 38, 772} {
		cfg := DefaultConfig()
		cfg.Mode = ModeForm
		cfg.Budget.MaxInputBytes = limit
		cfg.Budget.MaxDecodeBytes = limit - 1
		cfg.StopOnOverflow = true
		a.Reset(cfg)
		b.Reset(cfg)
		a.ObserveLayout()
		b.ObserveLayout()
		a.FeedChunk(src)
		b.FeedProjected(src, &field)
		a.Finish()
		b.Finish()
		if !sameFieldProjection(a, b) {
			t.Fatalf("limits %d", limit)
		}
	}
	a.Reset(DefaultConfig())
	b.Reset(DefaultConfig())
	at := 0
	for _, text := range []string{"Book", "Green Leaf", "Tea 42"} {
		src := []byte(text)
		f := projectLabels(p, src, at, &storage, &work)
		a.FeedChunk(src)
		b.FeedProjected(src, &f)
		a.InsertTransportBoundary()
		b.InsertTransportBoundary()
		at += len(src)
	}
	a.Finish()
	b.Finish()
	if !sameFieldProjection(a, b) || work.Rejected != 0 || work.Limited == 0 {
		t.Fatalf("transport spans %+v", work)
	}
}

func TestIdentifierFieldIndependentConsumers(t *testing.T) {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		t.Fatal(err)
	}
	var spans ragel.LexemeBuffer
	w := NewWorkspace()
	for _, mode := range []InputMode{ModeQuery, ModeJSON, ModeHTTPField} {
		for _, text := range []string{"Tea and Coffee or Green Leaves", "Kitchen-wear and Shelf Labels", "Receipt 401 Size 23mm",
			"Delivery%20Address+Postcode", "Recipe\\u0020Book Volume 2", "Fresh 色彩 Label"} {
			src := []byte(text)
			var work ragel.LexemeWork
			f := projectLabels(p, src, 0, &spans, &work)
			st := ragel.StreamStats{BytesTotal: len(src)}
			for _, b := range src {
				st.RawByteMask[b>>6] |= 1 << (b & 63)
			}
			want := DeclaredFieldCannotOverflowASCII(src, mode)
			if got := f.ProveLimits(src, mode, &st); got != want {
				t.Fatalf("limit proof changed for %d %q", mode, text)
			}
			checked := work.UsedWords
			cfg := DefaultConfig()
			cfg.DeclaredOnly = true
			cfg.Mode = mode
			w.Reset(cfg)
			w.FeedProjected(src, &f)
			w.InsertTransportBoundary()
			w.Finish()
			if text == "Tea and Coffee or Green Leaves" && (checked != 6 || work.UsedWords-checked != 6) {
				t.Fatalf("lost spans between consumers %+v", work)
			}
		}
	}
}

func TestDeclaredFieldProjectedLimits(t *testing.T) {
	p, err := CompileIdentifierPlan([]string{"Label|Stock"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewWorkspace(), NewWorkspace()
	var storage ragel.LexemeBuffer
	var work ragel.LexemeWork
	for _, mode := range []InputMode{ModeForm, ModeQuery, ModeJSON, ModeHTTPField} {
		for _, prefix := range []string{"Entry ", "%20Entry+", "%2B", "\\n", "界"} {
			for _, depth := range []int{0, 3, MaxExprStackDepth - 1, MaxExprStackDepth, MaxExprStackDepth + 1} {
				raw := []byte(prefix + "Stock 12 " + strings.Repeat("(", depth) + "Label 42" + strings.Repeat(")", depth))
				f := projectLabels(p, raw, 0, &storage, &work)
				for _, single := range []bool{false, true} {
					before := a.DeclaredFieldOverflowsSinglePrechecked(raw, mode, single)
					after := b.DeclaredFieldOverflowsProjected(raw, mode, single, &f)
					if before != after || a.Status != b.Status || a.Ledger != b.Ledger {
						t.Fatalf("mode %v depth %d single %v: %v vs %v", mode, depth, single, a.Status, b.Status)
					}
				}
			}
		}
	}
	if work.UsedWords == 0 || work.Rejected != 0 {
		t.Fatalf("projection reuse %+v", work)
	}
}
