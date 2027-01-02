package ragel

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"testing"
)

func TestBase64Label(t *testing.T) {
	std, url := base64.RawStdEncoding.Strict(), base64.RawURLEncoding.Strict()
	r := rand.New(rand.NewSource(117))
	alpha := []byte("abcdAz+/12-_\n\r==\xFE")
	var dst, ref [144]byte
	for i := 0; i < 16000; i++ {
		src := make([]byte, r.Intn(152))
		for k := range src {
			src[k] = alpha[r.Intn(len(alpha))]
		}
		if i%3 == 0 {
			src = []byte(url.EncodeToString(src[:min(len(src), 88)]) + "===")
		}
		p := Base64Label{TrimPadding: i%4 < 2, IgnoreCRLF: i%2 == 1}
		v := src
		if p.TrimPadding {
			v = bytes.TrimRight(src, "=")
		}
		n, err := std.Decode(ref[:], v)
		if err != nil {
			n, err = url.Decode(ref[:], v)
		}
		ok := err == nil && (p.IgnoreCRLF || !bytes.ContainsAny(v, "\n\r"))
		got := p.Decode(src, dst[:])
		if (got.Status == 0) != ok || ok && (got.Written != n || !bytes.Equal(dst[:n], ref[:n])) {
			t.Fatalf("case %d len=%d match=%t status=%d", i, len(src), ok, got.Status)
		}
	}
	if (Base64Label{}).Decode([]byte("TWFu"), nil).Status&Overflow == 0 {
		t.Fatal("short destination reported complete")
	}
}

func TestBase64Frame(t *testing.T) {
	label := Base64Label{TrimPadding: true}
	p := Base64Frame{Outer: label, Prefix: "id/", MinSize: 5, Inner: &label}
	enc := base64.StdEncoding.EncodeToString
	var dst [150]byte
	for i := 1; i <= 108; i++ {
		data := bytes.Repeat([]byte{byte(i)}, i)
		env := []byte(enc([]byte("id/" + enc(data))))
		f := p.Project(env, dst[:])
		if f.Status != 0 || !bytes.Equal(dst[:f.Written], data) {
			t.Fatalf("nested label %d: %+v", i, f)
		}
		if p.Project(env, dst[:2]).Status&Overflow == 0 {
			t.Fatal("short output reported complete")
		}
	}
	for _, b := range []string{"", "id/", "no/AAAA", "id/!%", "id/+-_a"} {
		if p.Project([]byte(enc([]byte(b))), dst[:]).Status&Invalid == 0 {
			t.Errorf("accepted invalid layer %q", b)
		}
	}
}

func TestBase64FormLabel(t *testing.T) {
	p := Base64Label{TrimPadding: true}
	var dst [64]byte
	for _, tail := range []string{"", "=", "==", "%3D%3d", "=%3D", "==%3d%3D"} {
		f, n := p.DecodeFormLabel([]byte("Zg"+tail), dst[:])
		if n != 2 || f.Status != 0 || f.Written != 1 || dst[0] != 'f' || f.Mask['f'>>6] != 1<<('f'&63) {
			t.Errorf("%s body=%d %+v", tail, n, f)
		}
	}
	for _, s := range []string{"Zg%3D=", "Z%67", "Zg%3", "Zh%3D%3D", "Zg%2f"} {
		if f, _ := p.DecodeFormLabel([]byte(s), dst[:]); f.Status == 0 {
			t.Errorf("%q should not commit", s)
		}
	}
}
