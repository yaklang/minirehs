package ragel

// SyntaxHint gives a small set of candidate grammars for an optional
// observer. It reads at most 12 supplied prefix bytes. A hint is neither a
// parse nor a safety decision. Zero means no strong opener was found. HTTP
// framing and any knowledge of the container belong to the caller.
func SyntaxHint(prefix []byte) SyntaxLanguage {
	b := prefix[:min(12, len(prefix))]
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	if len(b) < 2 {
		return 0
	}
	const web = SyntaxHTML | SyntaxJavaScript | SyntaxCSS | SyntaxJSON
	switch b[0] {
	case '<':
		if b[1] == '?' {
			return SyntaxXML
		}
		if b[1] == '!' || b[1] == '/' || (b[1]|32)-'a' < 26 {
			return web
		}
		return 0
	case '[', '{':
		return SyntaxJSON
	case 96:
		return SyntaxJavaScript
	case '.', '#':
		if (b[1]|32)-'a' < 26 {
			for _, ch := range b[2:] {
				if ch == '{' {
					return SyntaxCSS
				}
			}
		}
		return 0
	case '%':
		if len(b) >= 3 {
			if b[1] == '3' && b[2]|32 == 'c' {
				return web
			}
			if (b[1] == '5' || b[1] == '7') && b[2]|32 == 'b' {
				return SyntaxJSON
			}
		}
		return 0
	}
	key := uint64(1)
	for i, c := range b {
		if (c|32)-'a' < 26 {
			if i >= 10 {
				return 0
			}
			key = key<<6 | uint64((c^32)&63)
			continue
		}
		if i == 0 {
			return 0
		}
		if c == '{' {
			return SyntaxPromQL | SyntaxCSS
		}
		if c != ' ' && c != '(' && c != '%' && c != '\t' && c != '\n' && c != '\r' && c != '+' {
			return 0
		}
		t := syntaxToken{key: key | lexWord, to: uint32(i)}
		var out SyntaxLanguage
		if lookupKeyword(t.key).js != jsName {
			out |= SyntaxJavaScript
		}
		switch lookupKeyword(t.folded()).sql {
		case sqlSelect, sqlSource, sqlPredicate, sqlJoin, sqlList, sqlMutation, sqlCombine, sqlCast:
			out |= SyntaxSQL
		case sqlFunction:
			if c == '(' || c == '%' {
				out |= SyntaxSQL
			}
		}
		if metricFunction(t) != 0 {
			out |= SyntaxPromQL
		}
		if c == '(' && out == 0 {
			out = SyntaxJavaScript
		}
		return out
	}
	return 0
}
