package ragel

import (
	"errors"
	"fmt"
	"math/bits"
)

// WordID and FactID are separate namespaces. IDs run from 1 to 64.
// Class is a caller-defined bit set. Role is an opaque field type.
type WordID uint8
type FactID uint8
type Class uint64
type Role uint16

type WordMatch uint8

const (
	WordExact WordMatch = iota // whole field
	WordPrefix
	WordSuffix
	WordContains
	WordBoundary // delimited by non-identifier bytes on both sides
)

// A Word is a byte spelling, not a regular expression. FoldASCII affects
// letters A-Z only. Identifier bytes are ASCII letters, digits, underscore
// and all non-ASCII bytes. A spelling can be up to 64 bytes long.
type Word struct {
	ID        WordID
	Text      string
	Match     WordMatch
	Class     Class
	FoldASCII bool
}

// Schema owns the declarations used to build one immutable GrammarPlan.
// A plan can be shared by independent streams. No input buffers are retained.
// TerminalSpec subscribes to one whole-word recognizer, an anchored
// classifier and a bounded aggregate. All three share the grammar view.
type TerminalSpec struct {
	Forms  *ASCIIClassifier
	Word   *WordPlan
	Rollup *RollupPlan
	// RetireOnDead allows the scanner to stop updating forms and whole-word
	// projections once the bounded rollup has exited its alphabet or width.
	RetireOnDead bool
}

type Schema struct {
	Terminal   *TerminalSpec
	Media      *MediaPlan // optional message-level content selector
	Words      []Word
	Islands    *IslandSpec
	Surface    *SurfaceSpec
	Expression *ExpressionSpec
	Grammar    Grammar
	Limits     GrammarLimits
}

// Grammar is a finite graph. A trigger selects work at field start.
// A production computes a result at commit, after word boundaries close.
type Grammar struct {
	Rules    []Production
	Triggers []Trigger
}

// GrammarLimits bound per-message event delivery and derived bytes, and
// per-view nesting. Zero selects 256 events, 128 KiB and 16 levels.
type GrammarLimits struct{ Events, DerivedBytes, Depth int }

type Projection uint8

const (
	ProjectPercent    Projection = 1 << iota
	ProjectForm                  // percent escapes and raw '+' as a space
	ProjectGroups                // bounded quote-aware group and call nodes
	ProjectJSON                  // JSON string content excluding its delimiters
	ProjectIslands               // activate declared local structures
	ProjectExpression            // activate declared expression without island groups
)

const grammarDecoders = ProjectPercent | ProjectForm | ProjectJSON
const projectStruct = ProjectGroups | ProjectIslands | ProjectExpression

// Trigger conditions may use the current role and previous message facts.
// A trigger cannot depend on evidence which has yet to be observed.
type Trigger struct {
	When   Condition
	Enable Projection
}

// Production declares one field fact. Export makes a positive result
// visible to subsequent fields until the message is reset. Results that
// depend on an unavailable projection remain unknown.
type Production struct {
	ID     FactID
	Test   Condition
	Export bool
}

func When(id FactID, test Condition) Production { return Production{ID: id, Test: test} }

// Condition is a closed expression. Constructors build it once at setup.
// The zero value means false.
type Condition struct{ node *conditionExpr }
type conditionExpr struct {
	op            conditionOp
	arg           uint64
	cond, yes, no Condition
}
type conditionOp uint8

const (
	condFalse conditionOp = iota
	condTrue
	condRole
	condRef
	condPrior
	condMedia
	condWord
	condClass
	condDerivedWord
	condDerivedClass
	condBound
	condDerivedBound
	condChoice
)

func operand(op conditionOp, arg uint64) Condition {
	return Condition{&conditionExpr{op: op, arg: arg}}
}
func Always() Condition         { return operand(condTrue, 0) }
func InRole(r Role) Condition   { return operand(condRole, uint64(r)) }
func Ref(id FactID) Condition   { return operand(condRef, uint64(id)) }
func Prior(id FactID) Condition { return operand(condPrior, uint64(id)) }

// HasMedia is evaluated against a committed control field, before any
// body bytes. An absent field is a non-match. Repeated or malformed
// declarations make the answer unknown and cannot activate a decoder.
func HasMedia(c Class) Condition            { return operand(condMedia, uint64(c)) }
func HasWord(id WordID) Condition           { return operand(condWord, uint64(id)) }
func HasClass(c Class) Condition            { return operand(condClass, uint64(c)) }
func DecodedWord(id WordID) Condition       { return operand(condDerivedWord, uint64(id)) }
func DecodedClass(c Class) Condition        { return operand(condDerivedClass, uint64(c)) }
func HasBoundary(mask uint32) Condition     { return operand(condBound, uint64(mask)) }
func DecodedBoundary(mask uint32) Condition { return operand(condDerivedBound, uint64(mask)) }

// Branch is one ordered case of Select. Unknown conditions do not
// silently activate the default case.
type Branch struct{ test, value Condition }

func If(test, value Condition) Branch { return Branch{test, value} }
func (b Branch) Else(fallback Condition) Condition {
	return Condition{&conditionExpr{op: condChoice, cond: b.test, yes: b.value, no: fallback}}
}
func Select(cases ...Branch) Condition {
	var rest Condition
	for i := len(cases) - 1; i >= 0; i-- {
		rest = cases[i].Else(rest)
	}
	return rest
}
func Not(x Condition) Condition { return If(x, Condition{}).Else(Always()) }
func AllOf(xs ...Condition) Condition {
	c := Always()
	for i := len(xs) - 1; i >= 0; i-- {
		c = If(xs[i], c).Else(Condition{})
	}
	return c
}
func AnyOf(xs ...Condition) Condition {
	var c Condition
	for i := len(xs) - 1; i >= 0; i-- {
		c = If(xs[i], Always()).Else(c)
	}
	return c
}

const (
	maxGrammarNodes = 256
	maxGrammarDepth = 32
)

type grammarOp struct {
	op            conditionOp
	arg           uint64
	cond, yes, no uint8
}
type grammarResult struct {
	bit  uint64
	node uint8
}
type grammarActivation struct {
	node   uint8
	enable Projection
}

// GrammarPlan is immutable. Each distinct condition is evaluated at most
// once per field and only one branch of a choice is visited.
type GrammarPlan struct {
	framing       bool
	terminal      *flowRoute
	selection     *terminalSelection
	media         *MediaPlan
	lex           grammarLexicon
	islands       *islandProgram
	surface       *surfaceTable
	surfaceNative *surfacePlanNative
	expr          *expressionPlan
	limits        GrammarLimits
	nodes         []grammarOp
	rules         []grammarResult
	triggers      []grammarActivation
	start         grammarStart
	exports       uint64
	laneOps       [256]laneByteOp
}

type grammarLexicon struct {
	combined  *jointLex
	ac        [2]*LiteralMask
	size      [64]uint8
	reqByte   [64]uint8
	reqFold   [64]uint8
	exactFold [64]bool
	exactText [64]string
	classes   [64]Class
	modes     [5]uint64
	ids       uint64
	classSet  Class
}

func (l *grammarLexicon) declare(words []Word) error {
	if len(words) > 64 {
		return errors.New("ragel: more than 64 word IDs")
	}
	for i, w := range words {
		if w.ID == 0 || w.ID > 64 || w.Match > WordBoundary || len(w.Text) == 0 || len(w.Text) > 64 {
			return fmt.Errorf("ragel: invalid word at index %d", i)
		}
		k := w.ID - 1
		bit := uint64(1) << k
		if l.ids&bit != 0 {
			return fmt.Errorf("ragel: duplicate word ID %d", w.ID)
		}
		l.ids |= bit
		l.size[k] = uint8(len(w.Text))
		rb := w.Text[0]
		for j := 0; j < len(w.Text); j++ {
			c := w.Text[j]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				rb = c
				break
			}
		}
		l.reqByte[k] = rb
		if w.FoldASCII && ((rb >= 'A' && rb <= 'Z') || (rb >= 'a' && rb <= 'z')) {
			l.reqFold[k] = 1
		}
		l.classes[k] = w.Class
		l.classSet |= w.Class
		l.modes[w.Match] |= bit
		if w.Match == WordExact {
			l.exactText[k] = w.Text
			l.exactFold[k] = w.FoldASCII
		}
	}
	return nil
}

func (l *grammarLexicon) compile(words []Word) error {
	if err := l.declare(words); err != nil {
		return err
	}
	l.build(words)
	return nil
}

func (l *grammarLexicon) build(words []Word) {
	var items [2][]acItem
	for _, w := range words {
		k := w.ID - 1
		group := 0
		if w.FoldASCII {
			group = 1
		}
		items[group] = append(items[group], acItem{keyBytes: []byte(w.Text), entry: acOutEntry{targetIdx: uint16(k)}})
	}
	for i, set := range items {
		if len(set) == 0 {
			continue
		}
		var alpha [256]byte
		var width, n int
		if i == 1 {
			alpha, width, n = acAlphabet(set)
		} else {
			var used [256]bool
			for _, v := range set {
				n += len(v.keyBytes)
				for _, ch := range v.keyBytes {
					used[ch] = true
				}
			}
			// Reserve class zero for bytes outside the alphabet. All
			// 256 classes are usable when every possible byte occurs.
			for c, on := range used {
				if on {
					width++
					alpha[c] = byte(width)
				}
			}
			if width < 256 {
				width++
			}
		}
		m := new(LiteralMask)
		m.buildTransitions(set, alpha, width, n)
		l.ac[i] = m
	}
	l.combined = joinLex(l.ac)
}

type grammarCompiler struct {
	plan                         *GrammarPlan
	definitions                  [64]Condition
	declared, visiting, compiled uint64
	roots                        [64]uint8
	intern                       map[grammarOp]uint8
	memo                         map[*conditionExpr]uint8
	early                        [maxGrammarNodes]bool
	height                       [maxGrammarNodes]int
}

// CompileSchema validates forward references, rejects cycles and shares
// common subexpressions. No callback or decoder is run at compile time.
func CompileSchema(s Schema) (*GrammarPlan, error) {
	p, err := compileSchemaGraph(s)
	if err != nil {
		return nil, err
	}
	p.specialize()
	return p, nil
}

// Validate the entire declaration before folding unreachable expressions.
// Protocol compilers can also enforce their view restrictions on this graph.
func compileSchemaGraph(s Schema) (*GrammarPlan, error) {
	p := &GrammarPlan{limits: s.Limits, media: s.Media}
	if t := s.Terminal; t != nil {
		if t.Word == nil || len(t.Word.out) == 0 || t.Rollup == nil || t.Rollup.limit == 0 || t.Forms == nil || len(t.Forms.next) < 2 {
			return nil, errors.New("ragel: incomplete terminal projection")
		}
		p.terminal = &flowRoute{forms: t.Forms, word: t.Word, rollup: t.Rollup, retireDead: t.RetireOnDead}
	}
	if p.limits.Depth < 0 || p.limits.Depth > maxGrammarDepth || p.limits.DerivedBytes < 0 || p.limits.Events < 0 {
		return nil, errors.New("ragel: invalid grammar limits")
	}
	if p.limits.Depth == 0 {
		p.limits.Depth = 16
	}
	if p.limits.Events == 0 {
		p.limits.Events = 256
	}
	if p.limits.DerivedBytes == 0 {
		p.limits.DerivedBytes = 128 << 10
	}
	if err := p.lex.compile(s.Words); err != nil {
		return nil, err
	}
	islands, err := compileIslands(s.Islands, &p.lex)
	if err != nil {
		return nil, err
	}
	p.islands = islands
	if p.terminal != nil {
		s.Surface, err = p.terminal.rollup.population.bind(s.Surface)
		if err != nil {
			return nil, err
		}
	}
	p.surface, err = compileSurface(s.Surface, &p.lex)
	if err != nil {
		return nil, err
	}
	p.expr, err = compileExpression(s.Expression, p.limits)
	if err != nil {
		return nil, err
	}
	if p.expr != nil && (p.surface == nil || (!p.expr.overflowOnly && (p.islands == nil || p.islands.groups[p.expr.open] == nil))) {
		return nil, errors.New("ragel: expression requires a group and lexical surface")
	}
	if len(s.Grammar.Rules) > 64 || len(s.Grammar.Triggers) > 64 {
		return nil, errors.New("ragel: too many productions or triggers")
	}
	c := grammarCompiler{plan: p, intern: make(map[grammarOp]uint8), memo: make(map[*conditionExpr]uint8)}
	p.nodes = append(p.nodes, grammarOp{op: condFalse})
	c.early[0] = true
	for _, r := range s.Grammar.Rules {
		bit := idBit(uint64(r.ID))
		if bit == 0 || c.declared&bit != 0 {
			return nil, fmt.Errorf("ragel: invalid or duplicate fact %d", r.ID)
		}
		c.declared |= bit
		c.definitions[r.ID-1] = r.Test
		if r.Export {
			p.exports |= bit
		}
	}
	for _, r := range s.Grammar.Rules {
		root, e := c.resolve(uint64(r.ID), 0)
		if e != nil {
			return nil, e
		}
		p.rules = append(p.rules, grammarResult{idBit(uint64(r.ID)), root})
	}
	var enabled Projection
	for i, t := range s.Grammar.Triggers {
		root, e := c.emit(t.When, 0)
		if e != nil {
			return nil, e
		}
		if !c.early[root] || t.Enable == 0 || t.Enable&^(grammarDecoders|projectStruct) != 0 || t.Enable&ProjectIslands != 0 && p.islands == nil || t.Enable&ProjectExpression != 0 && p.expr == nil {
			return nil, fmt.Errorf("ragel: invalid or late activation %d", i)
		}
		enabled |= t.Enable
		p.triggers = append(p.triggers, grammarActivation{root, t.Enable})
	}
	if enabled&grammarDecoders == 0 {
		for _, op := range p.nodes {
			if op.op == condDerivedWord || op.op == condDerivedClass || op.op == condDerivedBound {
				return nil, errors.New("ragel: decoded fact without a decode trigger")
			}
		}
	}
	p.compileLaneOps()
	return p, nil
}

func idBit(id uint64) uint64 {
	if id < 1 || id > 64 {
		return 0
	}
	return uint64(1) << (id - 1)
}

func (c *grammarCompiler) resolve(id uint64, depth int) (uint8, error) {
	b := idBit(id)
	if c.declared&b == 0 {
		return 0, fmt.Errorf("ragel: unknown fact %d", id)
	}
	if c.visiting&b != 0 {
		return 0, fmt.Errorf("ragel: cyclic reference to fact %d", id)
	}
	if c.compiled&b != 0 {
		return c.roots[id-1], nil
	}
	c.visiting |= b
	r, err := c.emit(c.definitions[id-1], depth)
	if err != nil {
		return 0, err
	}
	c.visiting &^= b
	c.compiled |= b
	c.roots[id-1] = r
	return r, nil
}

func (c *grammarCompiler) emit(test Condition, depth int) (uint8, error) {
	x := test.node
	if x == nil {
		return 0, nil
	}
	if depth > maxGrammarNodes {
		return 0, errors.New("ragel: condition nesting exceeds limit")
	}
	if id, ok := c.memo[x]; ok {
		return id, nil
	}
	op := grammarOp{op: x.op, arg: x.arg}
	p := c.plan
	early := false
	height := 1
	switch x.op {
	case condRef:
		return c.resolve(x.arg, depth+1)
	case condPrior:
		op.arg = idBit(x.arg)
		if p.exports&op.arg == 0 {
			return 0, fmt.Errorf("ragel: fact %d is not exported", x.arg)
		}
		early = true
	case condMedia:
		if p.media == nil || x.arg == 0 || Class(x.arg)&^p.media.lex.classSet != 0 {
			return 0, fmt.Errorf("ragel: undeclared media class %d", x.arg)
		}
		early = true
	case condTrue, condRole:
		early = true
	case condWord, condDerivedWord:
		op.arg = idBit(x.arg)
		if p.lex.ids&op.arg == 0 {
			return 0, fmt.Errorf("ragel: unknown word %d", x.arg)
		}
	case condClass, condDerivedClass:
		if x.arg == 0 || Class(x.arg)&^p.lex.classSet != 0 {
			return 0, fmt.Errorf("ragel: undeclared word class %d", x.arg)
		}
	case condBound, condDerivedBound:
		if x.arg == 0 {
			return 0, errors.New("ragel: empty boundary mask")
		}
	case condChoice:
		var err error
		if op.cond, err = c.emit(x.cond, depth+1); err != nil {
			return 0, err
		}
		if op.yes, err = c.emit(x.yes, depth+1); err != nil {
			return 0, err
		}
		if op.no, err = c.emit(x.no, depth+1); err != nil {
			return 0, err
		}
		early = c.early[op.cond] && c.early[op.yes] && c.early[op.no]
		height += max(c.height[op.cond], c.height[op.yes], c.height[op.no])
	default:
		return 0, errors.New("ragel: invalid condition")
	}
	if id, ok := c.intern[op]; ok {
		c.memo[x] = id
		return id, nil
	}
	if len(p.nodes) >= maxGrammarNodes || height > 64 {
		return 0, errors.New("ragel: expression exceeds grammar budget")
	}
	id := uint8(len(p.nodes))
	c.early[id] = early
	c.height[id] = height
	c.intern[op] = id
	c.memo[x] = id
	p.nodes = append(p.nodes, op)
	return id, nil
}

func (l *grammarLexicon) classify(mask uint64) (classes Class) {
	for mask != 0 {
		classes |= l.classes[bits.TrailingZeros64(mask)]
		mask &= mask - 1
	}
	return
}
