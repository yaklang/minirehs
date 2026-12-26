package morpheme

import "math"

// Version identifies the standalone sidecar morpheme vector schema.
// No coordinate of SecVec's existing PVec (64d), PVec2x (128d), or PVec4x (256d) is modified.
const Version = "secvec.morpheme.v1"

const (
	DimSemantic32  = 32
	DimSemantic64  = 64
	DimSemantic128 = 128

	// Key named coordinate indices in Semantic128
	DimControlInvalidFrac    = 11
	DimCJKProseRatio         = 13
	DimMixedScriptToken      = 14
	DimFullwidthCompat       = 15
	DimBoundCommentRate      = 18
	DimBoundNumIdentZeroGap  = 20
	DimBoundTagRate          = 23
	DimBoundControlZWSP      = 24
	DimBoundDecodeLayerDelta = 27
	DimCompNumericComparison = 32
	DimCompBinaryComparison  = 33
	DimCompArithmeticExpr    = 34
	DimCompFunctionCall      = 36
	DimCompMemberAccess      = 38
	DimCompPredicateFragment = 40
	DimCompElementStart      = 42
	DimCompPipelineChain     = 44
	DimCompSubshellTemplate  = 45
	DimFragDetachedAttribute = 52
	DimTruthConstantTrue     = 56
	DimVerifiedSameIdentity  = 59
	DimIslandMaxSalience     = 60
	DimIslandTop3Mean        = 61
	DimStatusIncomplete      = 63
	DimLangSQL               = 64
	DimLangJS                = 65
	DimLangHTML              = 66
	DimLangShell             = 67
	DimLangJSON              = 68
	DimLangXML               = 69
	DimLangTemplate          = 70
	DimLangURLKV             = 71
	DimLangLDAP              = 72
	DimLangConfig            = 73
	DimLangProseDoc          = 74
	DimLangAmbiguity         = 75
	DimLangConflict          = 76
	DimLangEmbeddedTrans     = 77
	DimDocMarkdownFence      = 78
	DimIslandVsProseContrast = 79
)

// Semantic32 is the 32-dimensional core structural morpheme prefix ([0..31]).
type Semantic32 [DimSemantic32]float32

// Semantic64 is the 64-dimensional morpheme + boundary + partial-AST + island prefix ([0..63]).
type Semantic64 [DimSemantic64]float32

// Semantic128 is the full 128-dimensional multi-layer morpheme feature vector ([0..127]):
//   - [0..15]   Layer-1 Basic Atom Distribution, Entropy, Diversity & Script Balance (10.1)
//   - [16..31]  Layer-2 Boundary Evidence, Raw/Decoded Delta & Structural Interruption (10.3)
//   - [32..47]  Layer-3 Composite Atom Distribution & Cascaded Depth (10.2)
//   - [48..63]  Layer-4/5 Partial AST, 6-State Truth, Collision-Safe Identity & Top-K Island Pooling (10.5, 10.6)
//   - [64..79]  Layer-6 Multi-Language Affinity, Ambiguity, Conflict, Embedding & Doc Context (Section 9, 10.6)
//   - [80..103] Layer-7 Role-Family Transition Matrix (24 key structural Markov transitions, 10.4 & 10.7D)
//   - [104..127] Layer-7 Signed Count-Sketch of Composite & Token Bigrams (24 buckets, 10.4 & 10.7C)
type Semantic128 [DimSemantic128]float32

// To32 returns the exact 32-dimensional Matryoshka prefix.
func (v Semantic128) To32() Semantic32 {
	var out Semantic32
	copy(out[:], v[:DimSemantic32])
	return out
}

// To64 returns the exact 64-dimensional Matryoshka prefix.
func (v Semantic128) To64() Semantic64 {
	var out Semantic64
	copy(out[:], v[:DimSemantic64])
	return out
}

// FeatureNames128 returns human-readable explainable names for all 128 coordinates.
func FeatureNames128() [DimSemantic128]string {
	return [DimSemantic128]string{
		// [0..15] Layer 1: Lexical Atoms (Section 10.1)
		"atom_density", "atom_entropy", "atom_type_diversity", "family_change_rate",
		"numeric_fraction", "identifier_fraction", "prose_word_fraction", "keyword_fraction",
		"operator_fraction", "quote_string_fraction", "tag_markup_fraction", "control_invalid_fraction",
		"num_to_ident_ratio", "non_ascii_cjk_prose_ratio", "mixed_script_token_signal", "fullwidth_compat_signal",

		// [16..31] Layer 2: First-Class Boundary Evidence (Section 10.3)
		"bound_whitespace_rate", "bound_linebreak_rate", "bound_comment_rate", "bound_quote_string_rate",
		"bound_num_ident_zero_gap", "bound_operator_rate", "bound_bracket_rate", "bound_tag_rate",
		"bound_control_zwsp_rate", "bound_unicode_sep_rate", "bound_encoding_escape_rate", "bound_decode_layer_delta",
		"bound_low_confidence_rate", "max_quote_depth", "max_bracket_depth", "raw_vs_derived_atom_delta",

		// [32..47] Layer 3: Composite Atoms (Section 10.2)
		"comp_numeric_comparison", "comp_binary_comparison", "comp_arithmetic_expr", "comp_assignment_expr",
		"comp_function_call", "comp_group_expr", "comp_member_access", "comp_logical_expr",
		"comp_predicate_fragment", "comp_key_value_pair", "comp_element_start", "comp_closed_element",
		"comp_pipeline_chain", "comp_subshell_template", "comp_complete_ratio", "comp_cascaded_nested_ratio",

		// [48..63] Layer 4 & 5: Partial AST, Semantic Relations & Anti-Dilution Top-K Islands (10.5, 10.6)
		"frag_left_open_breakout", "frag_right_open_tail", "frag_isolated_predicate", "frag_incomplete_call",
		"frag_detached_attribute", "frag_unmatched_delimiter", "frag_missing_terminator", "frag_embedded_language",
		"rel_truth_constant_true", "rel_truth_constant_false", "rel_truth_null_or_coercion", "rel_verified_same_identity",
		"island_max_salience", "island_top3_mean_salience", "island_count_norm", "status_incomplete_or_overflow",

		// [64..79] Layer 6: Multi-Language Affinity & Global Context Disambiguation (Section 9, 10.6)
		"lang_sql_affinity", "lang_js_affinity", "lang_html_affinity", "lang_shell_affinity",
		"lang_json_affinity", "lang_xml_affinity", "lang_template_affinity", "lang_url_kv_affinity",
		"lang_ldap_affinity", "lang_config_affinity", "lang_prose_doc_affinity", "lang_ambiguity",
		"lang_conflict", "lang_embedded_transitions", "doc_markdown_fence_context", "local_island_vs_prose_contrast",

		// [80..103] Layer 7D: Normalized Role-Family Markov Transitions (Section 10.4 & 10.7D)
		"tr_num_to_op", "tr_num_to_id", "tr_id_to_op", "tr_id_to_delim",
		"tr_id_to_quote", "tr_op_to_num", "tr_op_to_id", "tr_op_to_quote",
		"tr_op_to_op", "tr_op_to_delim", "tr_quote_to_op", "tr_quote_to_id",
		"tr_quote_to_delim", "tr_delim_to_id", "tr_delim_to_num", "tr_delim_to_op",
		"tr_delim_to_tag", "tr_tag_to_id", "tr_tag_to_quote", "tr_tag_to_op",
		"tr_ctrl_to_id", "tr_id_to_ctrl", "tr_id_to_id", "tr_num_to_delim",

		// [104..127] Layer 7C: Bounded Count-Sketch of Structural Composite & Role Bigrams (10.7C)
		"sketch_00", "sketch_01", "sketch_02", "sketch_03", "sketch_04", "sketch_05",
		"sketch_06", "sketch_07", "sketch_08", "sketch_09", "sketch_10", "sketch_11",
		"sketch_12", "sketch_13", "sketch_14", "sketch_15", "sketch_16", "sketch_17",
		"sketch_18", "sketch_19", "sketch_20", "sketch_21", "sketch_22", "sketch_23",
	}
}

func clampUnit(x float64) float32 {
	if x <= 0 || math.IsNaN(x) {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func sat32(count uint32, half float64) float32 {
	if count == 0 {
		return 0
	}
	x := float64(count)
	return clampUnit(x / (x + half))
}

// ProjectVector computes the 128-dimensional Semantic128 feature vector from a finished Workspace
// in O(1) time (zero input rescan, zero heap allocations).
func (w *Workspace) ProjectVector() Semantic128 {
	return w.projectVector(false, true)
}

// ProjectContentVector is the effective syntax projection. Use this
// for comparing the same expression across declared input formats.
// ProjectVector retains all original transport and evidence channels.
func (w *Workspace) ProjectContentVector() Semantic128 {
	return w.projectVector(true, true)
}

// ProjectCoreVector matches ProjectVector through coordinate 103. The
// unused sketch coordinates [104:128] remain zero for island inference.
func (w *Workspace) ProjectCoreVector() Semantic128 {
	return w.projectVector(false, false)
}

// ProjectContentCoreVector is the same restriction of ProjectContentVector.
// It preserves the content view's treatment of transport and evidence.
func (w *Workspace) ProjectContentCoreVector() Semantic128 {
	return w.projectVector(true, false)
}

func (w *Workspace) projectVector(contentOnly, withSketch bool) Semantic128 {
	var v Semantic128
	if !w.finished {
		w.Finish()
	}

	rawLn := &w.lanes[0]
	effLn := rawLn
	if w.DerivedChanged() {
		effLn = &w.lanes[1]
	}

	bytesN := float64(maxU32(w.Ledger.BytesScanned, 1))
	if contentOnly {
		rawLn = effLn
		bytesN = float64(maxU32(effLn.lexer.viewPos, 1))
	}
	atomsN := float64(maxU32(effLn.totalAtoms, 1))
	boundsN := float64(maxU32(effLn.totalBounds, 1))
	if contentOnly {
		// Exactly one boundary per atom plus EOF. A transport flush
		// isolates readers but is not part of the expression's density.
		boundsN = float64(effLn.totalAtoms) + 1
	}

	// ---- [0..15] Layer 1: Basic Atom Distribution & Entropy ----
	if effLn.totalAtoms > 0 {
		v[0] = clampUnit(float64(effLn.totalAtoms) / bytesN * 2.0)

		var entropy float64
		var distinctKinds int
		for k := AtomKind(1); k < NumAtomKinds; k++ {
			c := effLn.atomHist[k]
			if c > 0 {
				distinctKinds++
				p := float64(c) / atomsN
				entropy -= p * math.Log2(p)
			}
		}
		v[1] = clampUnit(entropy / 4.5)
		v[2] = clampUnit(float64(distinctKinds) / 14.0)
		v[3] = clampUnit(float64(effLn.boundBitCounts[15]) / boundsN) // BoundTypeChange

		numC := effLn.famHist[FamilyNumeric]
		idC := effLn.famHist[FamilyIdentifier]
		proseC := effLn.atomHist[AtomWord]
		kwC := effLn.atomHist[AtomKeywordCandidate]
		opC := effLn.famHist[FamilyOperator]
		qtC := effLn.famHist[FamilyQuoteString]
		tagC := effLn.famHist[FamilyTagMarkup]
		ctrlC := effLn.famHist[FamilyControlInvalid]

		v[4] = clampUnit(float64(numC) / atomsN)
		v[5] = clampUnit(float64(idC) / atomsN)
		v[6] = clampUnit(float64(proseC) / atomsN)
		v[7] = clampUnit(float64(kwC) / atomsN)
		v[8] = clampUnit(float64(opC) / atomsN)
		v[9] = clampUnit(float64(qtC) / atomsN)
		v[10] = clampUnit(float64(tagC) / atomsN)
		v[11] = clampUnit(float64(ctrlC) / atomsN * 4.0)
		v[12] = clampUnit(float64(numC) / float64(maxU32(numC+idC, 1)))

		// Scan retained atoms for script & compatibility signals (O(1) bounded <= 128)
		var cjkCount, mixedScriptTok, fullwidthTok uint32
		for i := uint16(0); i < rawLn.retainedAtomN; i++ {
			fl := rawLn.retainedAtoms[i].Flags
			if fl&AtomFlagCJKOrIntlWord != 0 {
				cjkCount++
			}
			if fl&AtomFlagMixedScriptToken != 0 {
				mixedScriptTok++
			}
			if fl&AtomFlagFullwidthFolded != 0 {
				fullwidthTok++
			}
		}
		rawRetN := float64(maxU16(rawLn.retainedAtomN, 1))
		v[13] = clampUnit(float64(cjkCount) / rawRetN)
		v[14] = sat32(mixedScriptTok, 1.0)
		v[15] = sat32(fullwidthTok, 1.5)
	}

	// ---- [16..31] Layer 2: Boundary Evidence & Raw/Decoded Delta ----
	v[16] = clampUnit(float64(effLn.boundBitCounts[0]) / boundsN)         // BoundWhitespace
	v[17] = clampUnit(float64(effLn.boundBitCounts[2]) / boundsN * 2.0)   // BoundLineBreak
	v[18] = sat32(rawLn.boundBitCounts[3]+effLn.boundBitCounts[3], 1.5)   // BoundCommentCandidate
	v[19] = clampUnit(float64(effLn.boundBitCounts[5]) / boundsN * 2.0)   // BoundQuote
	v[20] = sat32(effLn.boundBitCounts[7], 1.0)                           // BoundNumIdent (1e0UNION!)
	v[21] = clampUnit(float64(effLn.boundBitCounts[8]) / boundsN * 1.5)   // BoundOperator
	v[22] = clampUnit(float64(effLn.boundBitCounts[9]) / boundsN * 2.0)   // BoundBracket
	v[23] = sat32(effLn.boundBitCounts[10], 1.5)                          // BoundTag
	v[24] = sat32(rawLn.boundBitCounts[11]+effLn.boundBitCounts[11], 1.0) // BoundControlChar (C0/C1/ZWSP/Bidi)
	v[25] = sat32(rawLn.boundBitCounts[12], 1.5)                          // BoundUnicodeSeparator
	if !contentOnly {
		v[26] = sat32(effLn.boundBitCounts[13], 2.0) // BoundEncodingEscape
		if w.DerivedChanged() {
			compDelta := absDiffU32(w.lanes[1].totalComps, w.lanes[0].totalComps)
			atomDelta := absDiffU32(w.lanes[1].totalAtoms, w.lanes[0].totalAtoms)
			v[27] = sat32(compDelta*2+effLn.decodedBounds, 2.0)
			v[31] = clampUnit(float64(atomDelta) / float64(maxU32(w.lanes[1].totalAtoms, 1)))
		}
	}
	v[28] = sat32(rawLn.lowConfBounds+effLn.lowConfBounds, 1.5)
	v[29] = clampUnit(float64(effLn.maxQuoteDepth) / 2.0)
	v[30] = clampUnit(float64(effLn.maxBracketDepth) / 6.0)

	// ---- [32..47] Layer 3: Composite Atoms ----
	v[32] = sat32(effLn.compHist[CompNumericComparison], 1.5)
	v[33] = sat32(effLn.compHist[CompBinaryComparison], 1.5)
	v[34] = sat32(effLn.compHist[CompArithmeticExpr], 2.0)
	v[35] = sat32(effLn.compHist[CompAssignmentExpr], 2.0)
	v[36] = sat32(effLn.compHist[CompFunctionCall], 1.5)
	v[37] = sat32(effLn.compHist[CompGroupExpr], 2.0)
	v[38] = sat32(effLn.compHist[CompMemberAccess], 2.0)
	v[39] = sat32(effLn.compHist[CompLogicalExpr], 1.5)
	v[40] = sat32(effLn.compHist[CompPredicateFragment], 1.0)
	v[41] = sat32(effLn.compHist[CompKeyValuePair], 3.0)
	v[42] = sat32(effLn.compHist[CompElementStart], 1.5)
	v[43] = sat32(effLn.compHist[CompClosedElement], 1.5)
	v[44] = sat32(effLn.compHist[CompPipelineChain], 1.0)
	v[45] = sat32(effLn.compHist[CompSubshellOrTemplate], 1.0)
	if effLn.totalComps > 0 {
		v[46] = clampUnit(float64(effLn.completeComps) / float64(effLn.totalComps))
		v[47] = clampUnit(float64(effLn.nestedComps) / float64(effLn.totalComps))
	}

	// ---- [48..63] Layer 4 & 5: Partial AST, Truth, Identity & Top-K Island Pooling ----
	fm := w.EffectiveFragments()
	v[48] = boolFloat(fm&fragBit(FragLeftOpenFragment) != 0)
	v[49] = boolFloat(fm&fragBit(FragRightOpenFragment) != 0)
	v[50] = boolFloat(fm&fragBit(FragIsolatedPredicate) != 0)
	v[51] = boolFloat(fm&fragBit(FragIncompleteCall) != 0)
	v[52] = boolFloat(fm&fragBit(FragDetachedAttribute) != 0)
	v[53] = boolFloat(fm&fragBit(FragUnmatchedDelimiter) != 0)
	v[54] = boolFloat(fm&fragBit(FragMissingTerminator) != 0)
	v[55] = boolFloat(fm&fragBit(FragEmbeddedLanguageFragment) != 0)

	v[56] = sat32(effLn.truthHist[TruthConstantTrue], 1.0)
	v[57] = sat32(effLn.truthHist[TruthConstantFalse], 1.0)
	v[58] = sat32(effLn.truthHist[TruthNull]+effLn.truthHist[TruthInvalid]+effLn.truthHist[TruthOverflow], 1.5)

	var sameIdentRels uint32
	for i := uint16(0); i < effLn.relationN; i++ {
		if effLn.relations[i].StructKind == StructSameIdentity && effLn.relations[i].Flags&RelFlagExactByteVerified != 0 {
			sameIdentRels++
		}
	}
	v[59] = sat32(sameIdentRels, 1.0)

	// Anti-dilution Top-K Grammar Island Max-Pooling (Section 10.6):
	// Even inside a 32 KB benign paragraph, top1/top3 island salience stays crisp without attenuation!
	islands := w.EffectiveIslands()
	var top1, top2, top3 float32
	for i := range islands {
		s := islands[i].Salience
		if contentOnly && islands[i].Head.Flags&CompFlagFromDecodedView != 0 {
			head := islands[i].Head
			head.Flags &^= CompFlagFromDecodedView
			s = computeCompositeSalience(&head)
		}
		if s > top1 {
			top3 = top2
			top2 = top1
			top1 = s
		} else if s > top2 {
			top3 = top2
			top2 = s
		} else if s > top3 {
			top3 = s
		}
	}
	v[60] = top1
	if len(islands) > 0 {
		denom := float32(minInt(len(islands), 3))
		v[61] = (top1 + top2 + top3) / denom
	}
	v[62] = sat32(uint32(len(islands)), 3.0)
	if w.Status.HasOverflow() || w.Status&(StatusTruncated|StatusInvalidEncoding) != 0 {
		v[63] = 1.0
	} else if w.Status&StatusPartial != 0 {
		v[63] = 0.5
	}

	// ---- [64..79] Layer 6: Multi-Language Affinity & Global Context ----
	ls := w.EffectiveLanguages()
	for i := LanguageID(0); i < NumLanguages; i++ {
		v[64+int(i)] = ls.Affinity[i]
	}
	v[75] = ls.Ambiguity
	v[76] = ls.Conflict
	v[77] = sat32(uint32(ls.EmbeddedCount+ls.TransitionCount), 2.0)
	v[78] = sat32(effLn.boundBitCounts[19], 1.0) // BoundDocRegion (Markdown ``` fence)
	// Local salient grammar island vs global prose contrast
	if top1 > 0 {
		v[79] = clampUnit(float64(top1) * (1.0 - 0.5*float64(v[78])))
	}

	// ---- [80..103] Layer 7D: Role-Family Markov Transitions (24 structural pairs) ----
	if effLn.totalAtoms > 1 {
		trDenom := float64(effLn.totalAtoms - 1)
		pairs := [24][2]AtomFamily{
			{FamilyNumeric, FamilyOperator},
			{FamilyNumeric, FamilyIdentifier},
			{FamilyIdentifier, FamilyOperator},
			{FamilyIdentifier, FamilyDelimiter},
			{FamilyIdentifier, FamilyQuoteString},
			{FamilyOperator, FamilyNumeric},
			{FamilyOperator, FamilyIdentifier},
			{FamilyOperator, FamilyQuoteString},
			{FamilyOperator, FamilyOperator},
			{FamilyOperator, FamilyDelimiter},
			{FamilyQuoteString, FamilyOperator},
			{FamilyQuoteString, FamilyIdentifier},
			{FamilyQuoteString, FamilyDelimiter},
			{FamilyDelimiter, FamilyIdentifier},
			{FamilyDelimiter, FamilyNumeric},
			{FamilyDelimiter, FamilyOperator},
			{FamilyDelimiter, FamilyTagMarkup},
			{FamilyTagMarkup, FamilyIdentifier},
			{FamilyTagMarkup, FamilyQuoteString},
			{FamilyTagMarkup, FamilyOperator},
			{FamilyControlInvalid, FamilyIdentifier},
			{FamilyIdentifier, FamilyControlInvalid},
			{FamilyIdentifier, FamilyIdentifier},
			{FamilyNumeric, FamilyDelimiter},
		}
		for idx, p := range pairs {
			v[80+idx] = clampUnit(float64(effLn.famTrans[p[0]][p[1]]) / trDenom * 3.0)
		}
	}

	if !withSketch {
		return v
	}

	// ---- [104..127] Layer 7C: Bounded Count-Sketch of Structural Composite & Atom-Kind Bigrams ----
	// Uses ONLY structural Kind/Op/Truth/Boundary classes (NEVER literal number values or identifier spellings!)
	// so isomorphic expressions (`123 = 123` vs `987654 = 987654`, `foo(a)` vs `bar(b)`) hash identically!
	var sketch [24]float64
	comps := w.EffectiveComposites()
	for i := range comps {
		c := &comps[i]
		key := uint64(c.Kind)*1315423911 ^ uint64(c.Op)*2654435761 ^ uint64(c.Truth)*97531 ^ uint64(c.Frag)*40503
		b1 := int(key % 24)
		s1 := 1.0
		if (key>>16)&1 != 0 {
			s1 = -1.0
		}
		sketch[b1] += s1
		if i > 0 {
			prev := &comps[i-1]
			biKey := (uint64(prev.Kind)<<8 | uint64(c.Kind)) * 11400714819323198485
			b2 := int((biKey >> 32) % 24)
			sketch[b2] += 0.75
		}
	}
	atoms := effLn.retainedAtoms[:effLn.retainedAtomN]
	bounds := effLn.retainedBounds[:effLn.retainedBoundN]
	for i := 1; i < len(atoms) && i < len(bounds); i++ {
		// Structural atom-family + boundary-class bigram (invariant to concrete numbers & variable names!)
		bclass := uint64(bounds[i].EffectiveKindMask() & (BoundCommentCandidate | BoundQuote | BoundNumIdent | BoundControlChar | BoundTag | BoundParameter))
		key := (uint64(atoms[i-1].Kind.Family())<<16 | (bclass&0xff)<<8 | uint64(atoms[i].Kind.Family())) * 14695981039346656037
		bucket := int((key >> 24) % 24)
		sketch[bucket] += 0.35
	}
	for i := 0; i < 24; i++ {
		// Map signed sketch value smoothly into [0, 1] centered at 0.5 (0 -> 0 where inactive)
		if sketch[i] != 0 {
			v[104+i] = clampUnit(0.5 + 0.5*math.Tanh(sketch[i]/3.0))
		}
	}

	return v
}

func boolFloat(b bool) float32 {
	if b {
		return 1.0
	}
	return 0.0
}

func maxU32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

func maxU16(a, b uint16) uint16 {
	if a > b {
		return a
	}
	return b
}

func absDiffU32(a, b uint32) uint32 {
	if a >= b {
		return a - b
	}
	return b - a
}
