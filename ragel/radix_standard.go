package ragel

// StandardBase64 decodes a closed, canonically padded RFC 4648 field.
// The caller provides the output budget. A nonzero status invalidates all
// output, including a prefix written before a bad final quartet.
func StandardBase64(src, dst []byte) TransferFacts {
	if len(src)%4 != 0 {
		return TransferFacts{Status: Invalid}
	}
	var r RadixReader
	r.Reset(Base64Transfer)
	_, f := r.Feed(src, dst, true)
	if r.alphabet&128 != 0 {
		f.Status |= Invalid
	}
	return f
}
