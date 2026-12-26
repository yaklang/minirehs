package ragel

import "testing"

func BenchmarkJSONProjection(b *testing.B) {
	key := projectedText(b)
	var plain JSONStringSpec
	plain.RawTags['.'] = 1
	plain.BeforeEscapedQuote = ".."
	value, err := CompileJSONStrings(plain)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct{ name, text string }{
		{"ASCII", `aLongDescriptiveMemberName"`},
		{"Escape", `ordinary\u0020words and spaces"`},
		{"UTF8", `菜单里的茶水和糕点"`},
	} {
		raw := []byte(tc.text)
		for _, mode := range []string{"Plain", "Split", "Key", "SplitKey"} {
			b.Run(tc.name+"/"+mode, func(b *testing.B) {
				var e JSONString
				var s JSONStringReader
				var v JSONSpelling
				var buf [128]byte
				width := len(raw)
				isKey := mode == "Key" || mode == "SplitKey"
				if mode == "SplitKey" || mode == "Split" {
					width = 7
				}
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					var path *uint64
					seed := uint64(17)
					if isKey {
						_ = s.ResetSpelling(key, 0, buf[:], &v)
						path = &seed
					} else {
						_ = s.Reset(value, 0, buf[:])
					}
					for pos := 0; pos < len(raw); {
						end := min(len(raw), pos+width)
						pos += s.consumeField(raw[pos:end], end == len(raw), nil, path)
					}
					e = s.facts
				}
				if !e.Closed || e.Status != 0 {
					b.Fatal(e)
				}
			})
		}
	}
}
