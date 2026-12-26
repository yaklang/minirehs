package morpheme

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// The lexer emits the same roles for every reducer configuration. Grammar
// activation controls consumers, not the meaning of the retained atoms.
type identifierClass struct {
	words      string
	roles      RoleMask
	op         OperatorCode
	precedence uint16
}

var identifierClasses = [...]identifierClass{
	{"or", RoleLogicalOp, OpOr, ovPrec20},
	{"and", RoleLogicalOp, OpAnd, ovPrec25},
	{"xor", RoleLogicalOp, OpXor, ovPrec22},
	{"not", RoleLogicalOp | RolePrefixOp, OpNot, 0},
	{"in", RoleCmpOp, OpIn, ovPrec40},
	{"is", RoleCmpOp, OpIs, ovPrec40},
	{"like|ilike|rlike|regexp", RoleCmpOp, OpLike, ovPrec40},
	{"between", RoleCmpOp, OpBetween, ovPrec40},
	{"div", RoleArithOp, OpDiv, ovPrec60},
	{"mod", RoleArithOp, OpMod, ovPrec60},
	{"end", RoleEnd, OpNone, 0},
	{"null", RoleNullLiteral, OpNone, 0},
	{"true|false", RoleBoolLiteral, OpNone, 0},
	{"from", RoleSourceClause, OpNone, 0},
	{"case", RoleChoice, OpNone, 0},
	{"when", RoleGuard, OpNone, 0},
	{"then", RoleConsequent, OpNone, 0},
	{"else", RoleAlternative, OpNone, 0},
	{"union", RoleSetConnector, OpNone, 0},
	{"where|having", RoleFilterClause, OpNone, ovPrec16},
	{"select", RoleProjection, OpNone, 0},
	{"if|as|do|for|var|let|new|set|join|into|exec|eval|with|drop|cast|order|group|limit|alter|while|async|await|const|class|insert|update|delete|create|return|import|typeof|export|declare|execute|default|function|distinct|database|truncate", 0, OpNone, 0},
}

const (
	unitClass          uint64 = 1 << len(identifierClasses)
	keywordClasses            = unitClass - 1
	identifierAlphabet        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
)

// IdentifierPlan keeps the structural vocabulary fixed across consumers.
type IdentifierPlan struct {
	words      *ragel.LexemePlan
	projection *ragel.LexemeProjection
}

// Lexemes exposes the immutable word grammar to the first consumer.
func (p *IdentifierPlan) Lexemes() *ragel.LexemePlan { return p.words }

// CompileIdentifierPlan appends a consumer's whole-word classes to the
// structural dictionary. The result is immutable. Use AdditionalClasses
// to select the consumer's bits without altering their order or case.
func CompileIdentifierPlan(additional []string) (*IdentifierPlan, error) {
	exprs := make([]string, 0, len(identifierClasses)+1+len(additional))
	for _, entry := range identifierClasses {
		exprs = append(exprs, "(?i:"+entry.words+")")
	}
	exprs = append(exprs, "(?i:px|ms|gb|mb|kb|em|vh|vw|cm|mm|hz|db)")
	exprs = append(exprs, additional...)
	cls, err := ragel.CompileASCIIClassifier(exprs, 1024)
	if err != nil {
		return nil, err
	}
	words, err := ragel.CompileLexemePlan(identifierAlphabet, cls)
	if err != nil {
		return nil, err
	}
	projection, err := ragel.CompileLexemeProjection(words, topDigits)
	if err != nil {
		return nil, err
	}
	return &IdentifierPlan{words: words, projection: projection}, nil
}

// AdditionalClasses returns the consumer's class mask for this spelling.
func AdditionalClasses(classes uint64) uint64 { return classes >> (len(identifierClasses) + 1) }

var identifierWords = func() *ragel.LexemePlan {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		panic(err)
	}
	return p.Lexemes()
}()

func structuralClass(mask uint64) *identifierClass {
	if mask&keywordClasses == 0 {
		return nil
	}
	return &identifierClasses[bits.TrailingZeros64(mask&keywordClasses)]
}

func (l *laneLexer) structuralWord() (RoleMask, OperatorCode, bool) {
	spec := structuralClass(l.ident.Match.Classes())
	if spec == nil && l.mixedLetterScripts() {
		spec = structuralClass(l.comparison.Classes())
	}
	if spec == nil {
		return 0, OpNone, false
	}
	return RoleKeyword | spec.roles, spec.op, true
}
