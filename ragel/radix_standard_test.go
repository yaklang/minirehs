package ragel

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestStandardBase64(t *testing.T) {
	for _, s := range []string{"", "Zg==", "Zg", "Zh==", "Zg==Zg==", "YWJj", "_w==", "/w==", "-w==", "+w==", "\n\r\n\r", "Zg=====", "e31bXQ==", "Ww==", "e30="} {
		want, err := base64.StdEncoding.Strict().DecodeString(s)
		for n := 0; n <= 12; n++ {
			buf := make([]byte, n)
			got := StandardBase64([]byte(s), buf)
			ok := err == nil && base64.StdEncoding.EncodeToString(want) == s && len(want) <= n
			if (got.Status == 0) != ok || ok && !bytes.Equal(buf[:got.Written], want) {
				t.Fatalf("field=%q n=%d facts=%v", s, n, got)
			}
		}
	}
}
