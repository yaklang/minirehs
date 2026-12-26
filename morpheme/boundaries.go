package morpheme

// BoundaryMask encodes the set of simultaneously observed boundary evidence kinds
// separating AtomA -> BoundaryEvidence -> AtomB (Section 5: all 24 boundary classes).
type BoundaryMask uint64

const (
	BoundNone             BoundaryMask = 0
	BoundWhitespace       BoundaryMask = 1 << 0  // Single ASCII space or tab
	BoundWhitespaceRun    BoundaryMask = 1 << 1  // Run of >=2 horizontal spaces/tabs
	BoundLineBreak        BoundaryMask = 1 << 2  // \n, \r\n, \r
	BoundCommentCandidate BoundaryMask = 1 << 3  // /*...*/, --..., #..., //...
	BoundString           BoundaryMask = 1 << 4  // Transition into/out of string literal content
	BoundQuote            BoundaryMask = 1 << 5  // Explicit quote character boundary (', ", `)
	BoundIntraWord        BoundaryMask = 1 << 6  // Sub-word joiner/camelCase transition
	BoundNumIdent         BoundaryMask = 1 << 7  // Zero-gap number<->identifier transition (1e0UNION, 100px)
	BoundOperator         BoundaryMask = 1 << 8  // Direct operator adjacency (1=1, a+b)
	BoundBracket          BoundaryMask = 1 << 9  // Parenthesis/bracket/brace transition (fn(x), (1))
	BoundTag              BoundaryMask = 1 << 10 // Markup tag boundary (<tag, /onload=, >)
	BoundControlChar      BoundaryMask = 1 << 11 // C0 (\x00-\x1f excl \t\r\n), DEL, C1 (U+0080-U+009F), ZWSP/Bidi
	BoundUnicodeSeparator BoundaryMask = 1 << 12 // NBSP, Ideographic space U+3000, En/Em space, LS/PS
	BoundEncodingEscape   BoundaryMask = 1 << 13 // Boundary produced by %XX, \uXXXX, \t, &Tab;, &#x09;
	BoundDecodeLayerDelta BoundaryMask = 1 << 14 // Boundary differs between raw view and decoded view!
	BoundTypeChange       BoundaryMask = 1 << 15 // Character class change (Digit<->Alpha, ASCII<->CJK, etc.)
	BoundParameter        BoundaryMask = 1 << 16 // Query/form '&' or '?' parameter separator
	BoundHTTPField        BoundaryMask = 1 << 17 // Hard isolation boundary between distinct HTTP fields
	BoundJSONContainer    BoundaryMask = 1 << 18 // JSON '{', '}', '[', ']', ',', ':' structural boundary
	BoundDocRegion        BoundaryMask = 1 << 19 // Markdown code fence (```), frontmatter, block boundary
	BoundPhysicalChunk    BoundaryMask = 1 << 20 // Network/stream chunk boundary (transparent to semantics!)
	BoundEOF              BoundaryMask = 1 << 21 // End of input stream
	BoundTruncation       BoundaryMask = 1 << 22 // Incomplete escape/UTF-8/budget cut at end of stream
	BoundUnparseable      BoundaryMask = 1 << 23 // Invalid UTF-8 or malformed encoding boundary
)

// BoundaryStrength defines the 5-level semantic permeability hierarchy (Section 5).
type BoundaryStrength uint8

const (
	// StrengthPhysicalChunk is a purely physical stream chunk split.
	// It MUST NEVER alter atomization, composite reduction, partial AST, or feature vectors.
	StrengthPhysicalChunk BoundaryStrength = iota

	// StrengthLexical separates or adjoins tokens within the same expression
	// (whitespace, inline comment, operator/bracket adjacency, num-ident adjacency).
	StrengthLexical

	// StrengthSemantic separates clauses or statements (';', unescaped newline in
	// line-oriented contexts) or introduces ambiguity that lowers reduction confidence.
	StrengthSemantic

	// StrengthStructural separates container elements or document regions
	// (JSON object/array boundary, Markdown code-fence toggle, query parameter '&').
	StrengthStructural

	// StrengthTransport is an impassable barrier between independent protocol fields
	// (e.g. HTTP Header A vs Header B, Query Param 1 vs Query Param 2, Body vs Cookie).
	// Composite reduction and local AST MUST NEVER cross StrengthTransport.
	StrengthTransport
)

// BoundaryFlags encodes continuity, explicitness, provenance, and combinability properties.
type BoundaryFlags uint16

const (
	BoundFlagComplete         BoundaryFlags = 1 << 0 // Boundary itself is complete (e.g. closed /*...*/)
	BoundFlagContinuous       BoundaryFlags = 1 << 1 // Zero-byte gap (adjacent tokens, e.g. 1=1 or 1e0UNION)
	BoundFlagExplicit         BoundaryFlags = 1 << 2 // Backed by >=1 explicit separator byte/rune
	BoundFlagDecoded          BoundaryFlags = 1 << 3 // Produced or altered by URL/JSON/HTML/Unicode decoding
	BoundFlagInferred         BoundaryFlags = 1 << 4 // Inferred from character-class/type transition
	BoundFlagAmbiguous        BoundaryFlags = 1 << 5 // Multiple syntactic interpretations (e.g. unclosed /* or /)
	BoundFlagAllowsCombine    BoundaryFlags = 1 << 6 // Adjoining atoms may reduce into a CompositeAtom
	BoundFlagHardBarrier      BoundaryFlags = 1 << 7 // Impassable semantic/transport barrier (blocks reduction)
	BoundFlagLowersConfidence BoundaryFlags = 1 << 8 // Anomalous separator (C0/C1/comment/ZWSP) between tokens
	BoundFlagCrossedChunk     BoundaryFlags = 1 << 9 // Spanned across >=2 FeedChunk calls (telemetry only)
)

// BoundaryEvidence is the first-class Layer-2 morpheme recorded before, between,
// and after every Layer-1 Atom: Atom[i-1] -> Boundary[i] -> Atom[i].
// Pointer-free fixed-width struct (32 bytes).
type BoundaryEvidence struct {
	KindMask  BoundaryMask
	RawStart  uint32
	RawEnd    uint32
	ViewStart uint32
	ViewEnd   uint32
	Flags     BoundaryFlags
	Strength  BoundaryStrength
	View      ViewKind
	Transform TransformMask
	FieldID   uint16
}

// RawSpanLen returns the byte width of this boundary in the raw input.
func (b *BoundaryEvidence) RawSpanLen() uint32 {
	if b.RawEnd >= b.RawStart {
		return b.RawEnd - b.RawStart
	}
	return 0
}

// BlocksReduction returns true if adjacent atoms MUST NOT be syntactically combined across b.
func (b *BoundaryEvidence) BlocksReduction() bool {
	return b.Strength >= StrengthTransport || b.Flags&BoundFlagHardBarrier != 0
}

// EffectiveKindMask strips purely physical chunk telemetry bits so semantic comparisons
// and feature projections remain 100% invariant to arbitrary network chunking.
func (b *BoundaryEvidence) EffectiveKindMask() BoundaryMask {
	return b.KindMask &^ BoundPhysicalChunk
}
