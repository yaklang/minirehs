package ragel

const fixtureNames = "!#$%&'*+-.^_\x60|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func fixtureProperties(s PropertySpec) (*PropertyPlan, error) {
	s.Assign, s.End, s.Tail = ':', '\n', '\r'
	s.NameBytes, s.Trim = fixtureNames, " \t\r\n"
	return CompilePropertyPlan(s)
}

type fixtureRowSpec struct {
	Methods                 []string
	Target                  *LiteralMask
	TargetSkip, TargetLimit int
}

func fixtureRow(v fixtureRowSpec) (*RowPlan, error) {
	suffix, err := CompileASCIIClassifier([]string{"(?i:http/)[.0-9]+"}, 48)
	if err != nil {
		return nil, err
	}
	return CompileRow(RowSpec{End: '\n', Padding: '\r', Separator: ' ', Alternate: '\t', Labels: v.Methods, LabelBytes: fixtureNames, Match: RowMatch{MinWidth: 10, MinLabel: 3, Suffix: 1, RequireMarker: true}, Marker: "HTTP/", MaxSuffix: 9, Suffix: suffix,
		Locator: &LocatorSpec{Authorities: []string{"http", "https"}, Literals: v.Target, Skip: v.TargetSkip, Limit: v.TargetLimit}})
}
func fixtureNumberRow() *RowPlan {
	p, err := CompileRow(RowSpec{End: '\n', Padding: '\r', Separator: ' ', Alternate: ' ', DecimalWidth: 3})
	if err != nil {
		panic(err)
	}
	return p
}

var fixtureList = ListSyntax{Separator: ';', Assign: '=', Prefix: ':', Quote: '"', Trim: " \t\r\n", NameBytes: fixtureNames}

func fixtureQualified() QualifiedSyntax {
	return QualifiedSyntax{Names: fixtureNames, Trim: " \t\r\n\v\f", Padding: " \t", Invalid: "\x00\r\n",
		Qualifier: '/', Separator: ';', Assign: '=', Quote: '"', OtherQuote: '\'', Escape: '\\', Joined: ','}
}
func fixtureBlockSyntax() BlockSyntax {
	return BlockSyntax{Prefix: '\r', End: '\n', Separator: ';', Radix: 16,
		Padding: " \t", Leading: " \t\r\n", AdditionalPadding: "\v\f", NonASCII: '(', Suffix: fixtureBlockSuffix}
}

var fixtureBlockSuffix = func() *ASCIIClassifier {
	const wsp = "[ \\t]*"
	const token = "[!#$%&'*+.^_\x60|~0-9A-Za-z-]+"
	const quoted = "\"(?:[\\t\\x20-\\x21\\x23-\\x5b\\x5d-\\x7e]|\\\\[\\t\\x20-\\x7e])*\""
	const entry = wsp + token + "(?:" + wsp + "=" + wsp + "(?:" + token + "|" + quoted + "))?"
	p, err := CompileASCIIClassifier([]string{entry + "(?:" + wsp + ";" + entry + ")*"}, 128)
	if err != nil {
		panic(err)
	}
	return p
}()
