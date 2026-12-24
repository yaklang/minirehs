// Command genmorpheme emits shared static lookup tables for both the C99
// (morpheme_tables.h) and PureGo (morpheme_tables.go) single-pass morpheme
// kernels in package ragel, guaranteeing 100% CGO=1 / CGO=0 bit parity.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

const (
	mkNone uint8 = iota
	mkDigit
	mkAlpha
	mkIdentJoiner // '_'
	mkWhitespace  // ' ', '\t', '\v', '\f'
	mkLineBreak   // '\n', '\r'
	mkControl     // C0 excluding \t\n\r\v\f, and 0x7f
	mkQuote       // '\'', '"', '`'
	mkEscape      // '\\'
	mkBracketOpen // '(', '[', '{'
	mkBracketClose
	mkTagOpen   // '<'
	mkTagClose  // '>'
	mkArithOp   // '+', '-', '*', '/', '%'
	mkCmpOp     // '='
	mkLogicalOp // '!'
	mkBitwiseOp // '&', '|', '^', '~'
	mkMemberOp  // '.'
	mkColon     // ':'
	mkComma     // ','
	mkStmtBound // ';'
	mkSigil     // '$', '@', '#', '?'
	mkNumKinds
)

const (
	mfNone uint8 = iota
	mfNumeric
	mfIdentifier
	mfOperator
	mfDelimiter
	mfQuoteString
	mfTagMarkup
	mfTextEncoding
	mfControlInvalid
)

const (
	moNone uint8 = iota
	moAdd
	moSub
	moMul
	moDiv
	moMod
	moEq
	moNeq
	moLt
	moLte
	moGt
	moGte
	moIs
	moLike
	moIn
	moBetween
	moAnd
	moOr
	moXor
	moNot
	moAssign
	moColonKV
	moDot
	moNamespace
	moArrow
	moPipe
	moSemi
	moComma
	moBitAnd
	moBitShift
	moNumOps
)

// First-class Layer-2 BoundaryMask bits (matching morpheme.BoundaryMask 0..23).
const (
	mbWhitespace       uint32 = 1 << 0
	mbWhitespaceRun    uint32 = 1 << 1
	mbLineBreak        uint32 = 1 << 2
	mbCommentCandidate uint32 = 1 << 3
	mbString           uint32 = 1 << 4
	mbQuote            uint32 = 1 << 5
	mbIntraWord        uint32 = 1 << 6
	mbNumIdent         uint32 = 1 << 7
	mbOperator         uint32 = 1 << 8
	mbBracket          uint32 = 1 << 9
	mbTag              uint32 = 1 << 10
	mbControlChar      uint32 = 1 << 11
	mbUnicodeSeparator uint32 = 1 << 12
	mbEncodingEscape   uint32 = 1 << 13
	mbDecodeLayerDelta uint32 = 1 << 14
	mbTypeChange       uint32 = 1 << 15
	mbParameter        uint32 = 1 << 16
	mbHTTPField        uint32 = 1 << 17
	mbJSONContainer    uint32 = 1 << 18
	mbDocRegion        uint32 = 1 << 19
	mbPhysicalChunk    uint32 = 1 << 20
	mbEOF              uint32 = 1 << 21
	mbTruncation       uint32 = 1 << 22
	mbUnparseable      uint32 = 1 << 23
)

func buildTables() (
	asciiKind [128]uint8,
	asciiOp [128]uint8,
	opPrec [moNumOps]uint8,
	asciiBound [128]uint32,
	kindFamily [mkNumKinds]uint8,
	smallFold [32]uint8,
) {
	for c := 0; c < 128; c++ {
		switch {
		case c >= '0' && c <= '9':
			asciiKind[c] = mkDigit
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			asciiKind[c] = mkAlpha
		case c == '_':
			asciiKind[c] = mkIdentJoiner
			asciiBound[c] = mbIntraWord
		case c == ' ' || c == '\t' || c == '\v' || c == '\f':
			asciiKind[c] = mkWhitespace
			asciiBound[c] = mbWhitespace
		case c == '\n' || c == '\r':
			asciiKind[c] = mkLineBreak
			asciiBound[c] = mbLineBreak
		case c < 0x20 || c == 0x7f:
			asciiKind[c] = mkControl
			asciiBound[c] = mbControlChar
		case c == '\'' || c == '"' || c == '`':
			asciiKind[c] = mkQuote
			asciiBound[c] = mbQuote | mbString
		case c == '\\':
			asciiKind[c] = mkEscape
			asciiBound[c] = mbEncodingEscape
		case c == '(' || c == '[' || c == '{':
			asciiKind[c] = mkBracketOpen
			asciiBound[c] = mbBracket
			if c == '[' || c == '{' {
				asciiBound[c] |= mbJSONContainer
			}
		case c == ')' || c == ']' || c == '}':
			asciiKind[c] = mkBracketClose
			asciiBound[c] = mbBracket
			if c == ']' || c == '}' {
				asciiBound[c] |= mbJSONContainer
			}
		case c == '<':
			asciiKind[c] = mkTagOpen
			asciiOp[c] = moLt
			asciiBound[c] = mbTag | mbOperator
		case c == '>':
			asciiKind[c] = mkTagClose
			asciiOp[c] = moGt
			asciiBound[c] = mbTag | mbOperator
		case c == '+':
			asciiKind[c] = mkArithOp
			asciiOp[c] = moAdd
			asciiBound[c] = mbOperator
		case c == '-':
			asciiKind[c] = mkArithOp
			asciiOp[c] = moSub
			asciiBound[c] = mbOperator | mbIntraWord
		case c == '*':
			asciiKind[c] = mkArithOp
			asciiOp[c] = moMul
			asciiBound[c] = mbOperator
		case c == '/':
			asciiKind[c] = mkArithOp
			asciiOp[c] = moDiv
			asciiBound[c] = mbOperator
		case c == '%':
			asciiKind[c] = mkArithOp
			asciiOp[c] = moMod
			asciiBound[c] = mbOperator | mbEncodingEscape
		case c == '=':
			asciiKind[c] = mkCmpOp
			asciiOp[c] = moEq
			asciiBound[c] = mbOperator | mbParameter
		case c == '!':
			asciiKind[c] = mkLogicalOp
			asciiOp[c] = moNot
			asciiBound[c] = mbOperator
		case c == '&':
			asciiKind[c] = mkBitwiseOp
			asciiOp[c] = moBitAnd
			asciiBound[c] = mbOperator | mbParameter
		case c == '|':
			asciiKind[c] = mkBitwiseOp
			asciiOp[c] = moPipe
			asciiBound[c] = mbOperator
		case c == '^':
			asciiKind[c] = mkBitwiseOp
			asciiOp[c] = moXor
			asciiBound[c] = mbOperator
		case c == '~':
			asciiKind[c] = mkBitwiseOp
			asciiBound[c] = mbOperator
		case c == '.':
			asciiKind[c] = mkMemberOp
			asciiOp[c] = moDot
			asciiBound[c] = mbOperator
		case c == ':':
			asciiKind[c] = mkColon
			asciiOp[c] = moColonKV
			asciiBound[c] = mbOperator | mbJSONContainer
		case c == ',':
			asciiKind[c] = mkComma
			asciiOp[c] = moComma
			asciiBound[c] = mbJSONContainer
		case c == ';':
			asciiKind[c] = mkStmtBound
			asciiOp[c] = moSemi
			asciiBound[c] = mbParameter
		case c == '?':
			asciiKind[c] = mkSigil
			asciiBound[c] = mbParameter
		case c == '#':
			asciiKind[c] = mkSigil
			asciiBound[c] = mbCommentCandidate
		default:
			asciiKind[c] = mkSigil
		}
	}

	opPrec = [moNumOps]uint8{
		moDot:       70,
		moNamespace: 70,
		moArrow:     70,
		moNot:       65,
		moMul:       60,
		moDiv:       60,
		moMod:       60,
		moAdd:       50,
		moSub:       50,
		moBitShift:  45,
		moEq:        40,
		moNeq:       40,
		moLt:        40,
		moLte:       40,
		moGt:        40,
		moGte:       40,
		moIs:        40,
		moLike:      40,
		moIn:        40,
		moBetween:   40,
		moBitAnd:    35,
		moAnd:       25,
		moXor:       22,
		moOr:        20,
		moAssign:    15,
		moColonKV:   15,
		moPipe:      10,
	}

	kindFamily = [mkNumKinds]uint8{
		mkNone:         mfNone,
		mkDigit:        mfNumeric,
		mkAlpha:        mfIdentifier,
		mkIdentJoiner:  mfIdentifier,
		mkWhitespace:   mfTextEncoding,
		mkLineBreak:    mfTextEncoding,
		mkControl:      mfControlInvalid,
		mkQuote:        mfQuoteString,
		mkEscape:       mfTextEncoding,
		mkBracketOpen:  mfDelimiter,
		mkBracketClose: mfDelimiter,
		mkTagOpen:      mfTagMarkup,
		mkTagClose:     mfTagMarkup,
		mkArithOp:      mfOperator,
		mkCmpOp:        mfOperator,
		mkLogicalOp:    mfOperator,
		mkBitwiseOp:    mfOperator,
		mkMemberOp:     mfOperator,
		mkColon:        mfDelimiter,
		mkComma:        mfDelimiter,
		mkStmtBound:    mfDelimiter,
		mkSigil:        mfOperator,
	}

	// U+FE50..U+FE6F Small Form Variants (matching morpheme.foldCompatibilityRune).
	smallMap := map[int]uint8{
		0x00: ',',  // U+FE50
		0x02: '.',  // U+FE52
		0x04: ';',  // U+FE54
		0x05: ':',  // U+FE55
		0x06: '?',  // U+FE56
		0x07: '!',  // U+FE57
		0x09: '(',  // U+FE59
		0x0A: ')',  // U+FE5A
		0x0B: '{',  // U+FE5B
		0x0C: '}',  // U+FE5C
		0x0F: '#',  // U+FE5F
		0x10: '&',  // U+FE60
		0x11: '*',  // U+FE61
		0x12: '+',  // U+FE62
		0x13: '-',  // U+FE63
		0x14: '<',  // U+FE64
		0x15: '>',  // U+FE65
		0x16: '=',  // U+FE66
		0x18: '\\', // U+FE68
		0x19: '$',  // U+FE69
		0x1A: '%',  // U+FE6A
		0x1B: '@',  // U+FE6B
	}
	for k, v := range smallMap {
		smallFold[k] = v
	}
	return
}

func main() {
	outDir := "."
	if len(os.Args) > 1 {
		outDir = os.Args[1]
	}
	asciiKind, asciiOp, opPrec, asciiBound, kindFamily, smallFold := buildTables()

	var ch bytes.Buffer
	ch.WriteString("// Code generated by internal/genmorpheme; DO NOT EDIT.\n")
	ch.WriteString("#ifndef MINIREHS_RAGEL_MORPHEME_TABLES_H\n")
	ch.WriteString("#define MINIREHS_RAGEL_MORPHEME_TABLES_H\n\n")
	ch.WriteString("#include <stdint.h>\n\n")
	writeCArrayU8(&ch, "ragel_morph_ascii_kind", asciiKind[:])
	writeCArrayU8(&ch, "ragel_morph_ascii_op", asciiOp[:])
	writeCArrayU8(&ch, "ragel_morph_op_prec", opPrec[:])
	writeCArrayU8(&ch, "ragel_morph_kind_family", kindFamily[:])
	writeCArrayU8(&ch, "ragel_morph_small_fold", smallFold[:])
	writeCArrayU32(&ch, "ragel_morph_ascii_bound", asciiBound[:])
	ch.WriteString("#endif\n")

	var gh bytes.Buffer
	gh.WriteString("// Code generated by internal/genmorpheme; DO NOT EDIT.\n\n")
	gh.WriteString("package ragel\n\n")
	writeGoArrayU8(&gh, "morphASCIIKind", asciiKind[:])
	writeGoArrayU8(&gh, "morphASCIIOp", asciiOp[:])
	writeGoArrayU8(&gh, "morphOpPrec", opPrec[:])
	writeGoArrayU8(&gh, "morphKindFamily", kindFamily[:])
	writeGoArrayU8(&gh, "morphSmallFold", smallFold[:])
	writeGoArrayU32(&gh, "morphASCIIBound", asciiBound[:])

	if err := os.WriteFile(filepath.Join(outDir, "morpheme_tables.h"), ch.Bytes(), 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "morpheme_tables.go"), gh.Bytes(), 0o644); err != nil {
		panic(err)
	}
}

func writeCArrayU8(b *bytes.Buffer, name string, vals []uint8) {
	fmt.Fprintf(b, "static const uint8_t %s[%d] = {\n", name, len(vals))
	for i, v := range vals {
		if i%16 == 0 {
			b.WriteString("    ")
		}
		fmt.Fprintf(b, "%3d", v)
		if i+1 < len(vals) {
			b.WriteByte(',')
		}
		if i%16 == 15 || i+1 == len(vals) {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	b.WriteString("};\n\n")
}

func writeCArrayU32(b *bytes.Buffer, name string, vals []uint32) {
	fmt.Fprintf(b, "static const uint32_t %s[%d] = {\n", name, len(vals))
	for i, v := range vals {
		if i%8 == 0 {
			b.WriteString("    ")
		}
		fmt.Fprintf(b, "0x%08xU", v)
		if i+1 < len(vals) {
			b.WriteByte(',')
		}
		if i%8 == 7 || i+1 == len(vals) {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	b.WriteString("};\n\n")
}

func writeGoArrayU8(b *bytes.Buffer, name string, vals []uint8) {
	fmt.Fprintf(b, "var %s = [%d]uint8{\n", name, len(vals))
	for i, v := range vals {
		if i%16 == 0 {
			b.WriteByte('\t')
		}
		fmt.Fprintf(b, "%d", v)
		b.WriteByte(',')
		if i%16 == 15 || i+1 == len(vals) {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	b.WriteString("}\n\n")
}

func writeGoArrayU32(b *bytes.Buffer, name string, vals []uint32) {
	fmt.Fprintf(b, "var %s = [%d]uint32{\n", name, len(vals))
	for i, v := range vals {
		if i%8 == 0 {
			b.WriteByte('\t')
		}
		fmt.Fprintf(b, "0x%08x", v)
		b.WriteByte(',')
		if i%8 == 7 || i+1 == len(vals) {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	b.WriteString("}\n\n")
}
