package morpheme

import "math"

// AtomKind classifies a language-agnostic Layer-1 lexical morpheme (Section 4).
type AtomKind uint8

const (
	AtomNone AtomKind = iota

	// 4.1 Numeric morphemes
	AtomInteger
	AtomDecimal
	AtomSignedNumberCandidate
	AtomHexNumberCandidate
	AtomScientificNumberCandidate
	AtomNumberSequence // Multi-segment numbers: versions (1.2.3), dates (2026-12-23), IPs
	AtomNumericPrefix  // 0x, 0b, 0o when detached or truncated
	AtomNumericSuffix  // Unit/type suffix adjacent to number (px, ms, u64, GB)
	AtomNumericOverflow
	AtomNonCanonicalNumber // Leading zeros (007), leading/trailing dot (.5, 5.), hex with underscores

	// 4.2 Identifier morphemes
	AtomIdentifier
	AtomWord                  // Pure natural-language prose word (ASCII or CJK/multilingual)
	AtomKeywordCandidate      // Structural keyword candidate across >=1 formal language
	AtomPropertyNameCandidate // Followed by ':' / '=' in KV or object/attribute position
	AtomVariableCandidate     // Sigil-prefixed ($x, @x, :param) or local variable slot
	AtomTypeNameCandidate     // PascalCase / type-position identifier
	AtomFunctionNameCandidate // Identifier followed by '(' across allowed boundary
	AtomNamespaceCandidate    // Identifier followed by '::', '.', or '\' namespace separator
	AtomMixedIdentifier       // Hyphen/underscore/digit mixed identifier (user-id, img_001)

	// 4.3 Symbol & structural punctuation morphemes (disambiguated via RoleMask)
	AtomArithmeticOp
	AtomComparisonOp
	AtomAssignmentOp
	AtomLogicalOp
	AtomBitwiseOpCandidate
	AtomMemberAccessOp
	AtomSeparator
	AtomDelimiter
	AtomPrefixOp
	AtomSuffixOp
	AtomQuote
	AtomEscape
	AtomBracketOpen
	AtomBracketClose
	AtomTagOpenCandidate
	AtomTagCloseCandidate
	AtomColon
	AtomComma
	AtomStatementBoundary
	AtomCommentBoundary

	// 4.4 Text & encoding morphemes
	AtomPlainText
	AtomStringLiteralCandidate
	AtomQuotedSpan
	AtomEscapeSequence
	AtomEntityReferenceCandidate
	AtomEncodedSpanCandidate
	AtomUnicodeCharClass
	AtomControlCharacter
	AtomBinarySpan
	AtomInvalidEncoding
	AtomLineBreak
	AtomWhitespaceRun
	AtomMixedScript

	NumAtomKinds
)

// AtomFamily groups AtomKinds into broad structural classes for sequence/transition features.
type AtomFamily uint8

const (
	FamilyNone AtomFamily = iota
	FamilyNumeric
	FamilyIdentifier
	FamilyOperator
	FamilyDelimiter
	FamilyQuoteString
	FamilyTagMarkup
	FamilyTextEncoding
	FamilyControlInvalid
	NumAtomFamilies
)

// Family returns the coarse family of an AtomKind.
func (k AtomKind) Family() AtomFamily { return atomFamilies[k] }

var atomFamilies = func() [256]AtomFamily {
	var classes [256]AtomFamily
	for i := range classes {
		classes[i] = atomFamily(AtomKind(i))
	}
	return classes
}()

func atomFamily(k AtomKind) AtomFamily {
	switch {
	case k >= AtomInteger && k <= AtomNonCanonicalNumber:
		return FamilyNumeric
	case k >= AtomIdentifier && k <= AtomMixedIdentifier:
		return FamilyIdentifier
	case k == AtomArithmeticOp || k == AtomComparisonOp || k == AtomAssignmentOp ||
		k == AtomLogicalOp || k == AtomBitwiseOpCandidate || k == AtomMemberAccessOp ||
		k == AtomPrefixOp || k == AtomSuffixOp:
		return FamilyOperator
	case k == AtomQuote || k == AtomStringLiteralCandidate || k == AtomQuotedSpan:
		return FamilyQuoteString
	case k == AtomTagOpenCandidate || k == AtomTagCloseCandidate:
		return FamilyTagMarkup
	case k == AtomSeparator || k == AtomDelimiter || k == AtomBracketOpen ||
		k == AtomBracketClose || k == AtomColon || k == AtomComma ||
		k == AtomStatementBoundary || k == AtomCommentBoundary:
		return FamilyDelimiter
	case k == AtomControlCharacter || k == AtomBinarySpan || k == AtomInvalidEncoding:
		return FamilyControlInvalid
	case k != AtomNone:
		return FamilyTextEncoding
	default:
		return FamilyNone
	}
}

// RoleMask encodes simultaneous candidate syntactic roles for deferred disambiguation (Section 4.3).
// A single character like '-', '<', '/', '=', '|', '.' can hold multiple candidate roles until
// neighbor atoms and boundaries disambiguate it in Layer 3.
type RoleMask uint64

const (
	RoleNone              RoleMask = 0
	RoleNumericValue      RoleMask = 1 << 0
	RoleIdentifier        RoleMask = 1 << 1
	RoleNaturalWord       RoleMask = 1 << 2
	RoleKeyword           RoleMask = 1 << 3
	RoleStringLiteral     RoleMask = 1 << 4
	RoleArithOp           RoleMask = 1 << 5
	RoleCmpOp             RoleMask = 1 << 6
	RoleAssignOp          RoleMask = 1 << 7
	RoleLogicalOp         RoleMask = 1 << 8
	RoleBitwiseOp         RoleMask = 1 << 9
	RoleMemberAccess      RoleMask = 1 << 10
	RoleSeparator         RoleMask = 1 << 11
	RoleDelimiter         RoleMask = 1 << 12
	RolePrefixOp          RoleMask = 1 << 13
	RoleSuffixOp          RoleMask = 1 << 14
	RoleQuoteSingle       RoleMask = 1 << 15
	RoleQuoteDouble       RoleMask = 1 << 16
	RoleQuoteBacktick     RoleMask = 1 << 17
	RoleEscape            RoleMask = 1 << 18
	RoleParenOpen         RoleMask = 1 << 19
	RoleParenClose        RoleMask = 1 << 20
	RoleBraceOpen         RoleMask = 1 << 21
	RoleBraceClose        RoleMask = 1 << 22
	RoleSquareOpen        RoleMask = 1 << 23
	RoleSquareClose       RoleMask = 1 << 24
	RoleTagOpen           RoleMask = 1 << 25
	RoleTagClose          RoleMask = 1 << 26
	RoleColon             RoleMask = 1 << 27
	RoleComma             RoleMask = 1 << 28
	RoleStmtBoundary      RoleMask = 1 << 29
	RoleCommentBoundary   RoleMask = 1 << 30
	RolePipeOrAlternation RoleMask = 1 << 31
	RolePathSlash         RoleMask = 1 << 32
	RoleIdentJoiner       RoleMask = 1 << 33 // '-', '_'
	RoleRedirectOp        RoleMask = 1 << 34 // '>', '>>', '<', '>&'
	RoleVarSigil          RoleMask = 1 << 35 // '$', '@', '%'`
	RoleTemplateDelim     RoleMask = 1 << 36 // '{{', '}}', '${', '<%'
	RoleWildcard          RoleMask = 1 << 37 // '*', '?'
	RoleNullLiteral       RoleMask = 1 << 38
	RoleBoolLiteral       RoleMask = 1 << 39
	RoleCallableCand      RoleMask = 1 << 40
	RolePropertyCand      RoleMask = 1 << 41
	RoleNamespaceCand     RoleMask = 1 << 42
	RoleControlOrZeroW    RoleMask = 1 << 43
	RoleRegexMeta         RoleMask = 1 << 44 // '^', '$', '+', '?'
	RoleSetConnector      RoleMask = 1 << 45 // binary combination of collections
	RoleProjection        RoleMask = 1 << 46 // start of a projection
	RoleSourceClause      RoleMask = 1 << 47 // binding to an input relation
	RoleFilterClause      RoleMask = 1 << 48 // predicate qualifier
	RoleDollarSigil       RoleMask = 1 << 49 // Retain the actual sigil of a variable token
	RoleChoice            RoleMask = 1 << 50
	RoleGuard             RoleMask = 1 << 51
	RoleConsequent        RoleMask = 1 << 52
	RoleAlternative       RoleMask = 1 << 53
	RoleEnd               RoleMask = 1 << 54
)

// AtomFlags stores compact boolean attributes on an Atom.
type AtomFlags uint32

const (
	AtomFlagComplete          AtomFlags = 1 << 0 // Closed/complete lexical unit
	AtomFlagMappingExact      AtomFlags = 1 << 1 // [RawStart, RawEnd) maps exactly to raw input
	AtomFlagFromDecoded       AtomFlags = 1 << 2 // Produced via URL/JSON/HTML/Unicode transform
	AtomFlagSignedPos         AtomFlags = 1 << 3 // Explicit '+' sign
	AtomFlagSignedNeg         AtomFlags = 1 << 4 // Explicit '-' sign
	AtomFlagLeadingZero       AtomFlags = 1 << 5 // Non-canonical leading zero (e.g. 007)
	AtomFlagFiniteExact       AtomFlags = 1 << 6 // Fits lossless in IntVal / FloatVal
	AtomFlagNumericOverflow   AtomFlags = 1 << 7 // Exceeds 64-bit integer; MagKey remains valid
	AtomFlagHasUpper          AtomFlags = 1 << 8
	AtomFlagHasLower          AtomFlags = 1 << 9
	AtomFlagMixedCase         AtomFlags = 1 << 10 // e.g. SeLeCt or camelCase
	AtomFlagNonASCII          AtomFlags = 1 << 11 // Contains legitimate or compatibility non-ASCII
	AtomFlagCJKOrIntlWord     AtomFlags = 1 << 12 // Legitimate CJK / international natural language script
	AtomFlagMixedScriptToken  AtomFlags = 1 << 13 // Multiple disjoint scripts inside ONE identifier token (confusable script mix)
	AtomFlagFullwidthFolded   AtomFlags = 1 << 14 // Originated from fullwidth/math compatibility codepoint
	AtomFlagUnclosedQuote     AtomFlags = 1 << 15 // Quoted span reached EOF/boundary without closing quote
	AtomFlagContainsEscape    AtomFlags = 1 << 16 // Quoted span or identifier contains escape sequences
	AtomFlagRepeatedLocalSym  AtomFlags = 1 << 17 // Matches an earlier symbol in the local symbol table
	AtomFlagExactByteVerified AtomFlags = 1 << 18 // Repeat identity verified against exact raw/decoded bytes
	AtomFlagExternalClose     AtomFlags = 1 << 19 // No visible opener in this field
	AtomFlagHexOctets         AtomFlags = 1 << 20 // A closed, escape-free literal of complete printable octets
	AtomFlagOctetTuple        AtomFlags = 1 << 21 // Exactly four canonical decimal octets separated by dots
	AtomFlagAlphaNumeric      AtomFlags = 1 << 22 // ASCII letters and digits only, no sigil or joiner
	AtomFlagDottedPrefix      AtomFlags = 1 << 23 // Two or more canonical decimal octets with a terminal dot
	AtomFlagEmbeddedControl   AtomFlags = 1 << 24 // A literal contains a C0 byte in this view
)

// ScriptMask tracks Unicode script families observed within an Atom (Section 4.4).
type ScriptMask uint16

const (
	ScriptASCII      ScriptMask = 1 << 0
	ScriptLatinExt   ScriptMask = 1 << 1
	ScriptHanCJK     ScriptMask = 1 << 2
	ScriptKanaHangul ScriptMask = 1 << 3
	ScriptCyrillic   ScriptMask = 1 << 4
	ScriptGreek      ScriptMask = 1 << 5
	ScriptArabicHeb  ScriptMask = 1 << 6
	ScriptFullwidth  ScriptMask = 1 << 7
	ScriptMathCompat ScriptMask = 1 << 8
	ScriptOtherIntl  ScriptMask = 1 << 9
)

// OperatorCode provides a normalized operator enum for Layer-3/4/5 expression evaluation.
type OperatorCode uint8

const (
	OpNone OperatorCode = iota
	// Arithmetic
	OpAdd
	OpSub
	OpMul
	OpDiv
	OpMod
	// Comparison
	OpEq      // =, ==, ===
	OpNeq     // !=, <>, !==
	OpLt      // <
	OpLte     // <=
	OpGt      // >
	OpGte     // >=
	OpIs      // IS
	OpIsNot   // IS NOT
	OpLike    // LIKE, ILIKE, RLIKE, REGEXP
	OpIn      // IN
	OpBetween // BETWEEN
	// Logical
	OpAnd // AND, &&
	OpOr  // OR, ||
	OpXor // XOR, ^ (context-dependent)
	OpNot // NOT, !
	// Assignment & KV
	OpAssign  // =, :=, +=, -=
	OpColonKV // :
	// Structural / Pipeline / Access
	OpDot       // .
	OpNamespace // ::
	OpArrow     // ->, =>
	OpPipe      // |
	OpSemi      // ;
	OpComma     // ,
	OpRedirect  // >, >>, <, >&
	OpBitAnd    // &
	OpBitShift  // <<, >>
	OpConcat    // || or + on strings
	OpFilter    // leading filter on an external relation
)

// Atom is a compact, fixed-width, pointer-free Layer-1 lexical morpheme.
// Zero heap pointers -> zero GC scanning overhead inside Workspace arrays.
type Atom struct {
	Kind      AtomKind
	Op        OperatorCode
	View      ViewKind
	Transform TransformMask
	Flags     AtomFlags
	Roles     RoleMask

	// Provenance spans:
	// [RawStart, RawEnd) always refers to byte offsets in the enclosing raw input/field.
	// [ViewStart, ViewEnd) refers to offsets in the active view stream.
	RawStart  uint32
	RawEnd    uint32
	ViewStart uint32
	ViewEnd   uint32

	// Numeric & Identifier summaries:
	// - For numeric atoms: IntVal holds signed int64 (when AtomFlagFiniteExact),
	//   FloatBits holds IEEE-754 float64 bits, DigitLen holds significant digit count,
	//   and MagKey holds an order-preserving magnitude summary that remains comparable
	//   even when AtomFlagNumericOverflow is set!
	// - Decimal and scientific atoms use RawHash and FoldHash for the exact
	//   coefficient and tagged scale accessed via DecimalIdentity.
	// - For identifier/string atoms: RawHash holds exact case-sensitive FNV-1a 64-bit hash,
	//   FoldHash holds case-insensitive/compatibility-folded FNV-1a 64-bit hash,
	//   SymSlot (1-based; 0 = unassigned) links to Workspace's collision-checked local symbol table.
	IntVal    int64
	FloatBits uint64
	MagKey    uint64
	RawHash   uint64
	FoldHash  uint64

	DigitLen uint16
	ByteLen  uint16
	Scripts  ScriptMask
	FieldID  uint16
	ScopeID  uint8
	SymSlot  uint8
}

// FloatVal returns the decoded float64 value of a numeric atom.
func (a *Atom) FloatVal() float64 {
	return math.Float64frombits(a.FloatBits)
}

// IsNumeric returns true if the atom carries a numeric morpheme or numeric candidate role.
func (a *Atom) IsNumeric() bool {
	return a.Kind.Family() == FamilyNumeric || a.Roles&RoleNumericValue != 0
}

// IsIdentifierLike returns true if the atom is an identifier, word, keyword, or variable.
func (a *Atom) IsIdentifierLike() bool {
	return a.Kind.Family() == FamilyIdentifier
}

// BuildOrderPreservingMagKey encodes (sign, significant base-10 digit count, top 15 base-10 digits)
// into a uint64 whose unsigned integer order strictly matches mathematical numeric order for
// arbitrary-length integers (even hundreds of digits long without big.Int allocation).
//
// Layout of uint64 MagKey:
//   - Bit 63:      1 for >= 0, 0 for < 0
//   - Bits 48..62: 15-bit exponent (significant digit count, 0..32767); inverted when negative
//   - Bits 0..47:  48-bit top-14 base-10 mantissa (0 .. 99_999_999_999_999 < 2^47); inverted when negative
func BuildOrderPreservingMagKey(neg bool, sigDigits uint16, top14Mantissa uint64) uint64 {
	if sigDigits == 0 {
		// Canonical zero: -0 == +0
		return uint64(1) << 63
	}
	if sigDigits > 0x7fff {
		sigDigits = 0x7fff
	}
	if top14Mantissa > 99_999_999_999_999 {
		top14Mantissa = 99_999_999_999_999
	}
	mag := (uint64(sigDigits) << 48) | (top14Mantissa & 0x0000ffffffffffff)
	if neg {
		// Invert magnitude so larger negative magnitude compares smaller!
		return (^mag) & 0x7fffffffffffffff
	}
	return (uint64(1) << 63) | mag
}
