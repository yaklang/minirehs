package morpheme

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The named argument compacts before overflow is checked. Its following
// operand really does exceed the budget. Exercise both the configured
// limit within the array and the last physical slot.
func TestTerminalShiftAtCapacity(t *testing.T) {
	w := NewWorkspace()
	for depth := 2; depth <= MaxExprStackDepth; depth++ {
		cfg := DefaultConfig()
		cfg.Budget.MaxStackDepth = uint8(depth)
		cfg.ActiveGrammars = GrammarCustom | GrammarShiftReduce | GrammarASTCalls
		prefix := []byte(strings.Repeat("(", depth-1) + "qty:=")
		for cut := 0; cut <= len(prefix); cut++ {
			w.Reset(cfg)
			w.FeedChunk(prefix[:cut])
			w.FeedChunk(prefix[cut:])
			s := &w.lanes[0].sr
			op := &s.stack[depth-1]
			if w.Status.HasOverflow() || int(s.depth) != depth || !op.member || op.op != OpAssign ||
				op.itemKind != stkOperator || op.keyStart != uint32(depth-1) || op.val.Kind != absSymbol {
				t.Fatalf("missing compacted assignment at depth %d cut %d", depth, cut)
			}
			w.FeedChunk([]byte("7 "))
			top := &s.stack[depth-1]
			if w.Status&StatusOverflowDepth == 0 || w.Ledger.StackOverflows != 1 || int(s.depth) != depth ||
				top.itemKind != stkOperand || top.member || top.op != OpNone || top.val.Kind != absNumber ||
				top.val.IntVal != 7 || top.rawStart != uint32(len(prefix)) || top.rawEnd != uint32(len(prefix)+1) {
				t.Fatalf("wrong overflow or operand at depth %d cut %d", depth, cut)
			}
		}
	}
}

func TestTerminalShiftReuse(t *testing.T) {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		t.Fatal(err)
	}
	reused := NewWorkspace()
	var storage ragel.LexemeBuffer
	for _, gram := range []uint32{0, GrammarCustom | GrammarShiftReduce | GrammarASTCalls, GrammarCustom | GrammarStringsOnly, GrammarCustom | GrammarShiftReduce} {
		for _, text := range []string{"cost(price:=5, count:=9) + 3", "one two three", "蓝色+note%20book", "list[2].title", "line = (3.5 + "} {
			raw := []byte(text)
			words := projectLabels(p, raw, 0, &storage, nil)
			for cut := len(raw); cut >= 0; cut-- {
				cfg := DefaultConfig()
				cfg.Mode, cfg.DeclaredOnly, cfg.ActiveGrammars = ModeForm, true, gram
				fresh := NewWorkspace()
				fresh.Reset(cfg)
				reused.Reset(cfg)
				for _, part := range [][]byte{raw[:cut], raw[cut:]} {
					fresh.FeedChunk(part)
					reused.FeedProjected(part, &words)
				}
				for _, w := range []*Workspace{fresh, reused} {
					w.InsertTransportBoundary()
					w.FeedChunk([]byte("total=42"))
					w.Finish()
				}
				if !sameQuotedReduction(fresh, reused) {
					t.Fatalf("different reduction after reset for mask %x cut %d", gram, cut)
				}
			}
		}
	}
}
