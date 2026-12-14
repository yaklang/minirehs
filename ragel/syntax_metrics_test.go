package ragel

import (
	"strings"
	"testing"
)

func TestSyntaxPromQL(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, v := range []struct {
		query                   string
		calls, matchers, groups uint16
		duration                bool
	}{
		{`http_requests_total{job="gateway"}`, 0, 1, 0, false},
		{`avg by (zone) (rate(samples_total{env!="qa",status=~"2.."}[15s]))`, 2, 2, 1, true},
		{`max(increase(queue_depth{team="north",name!~"tmp.*"}[250ms])) without (instance,zone)`, 2, 2, 2, true},
		{`rate(packet_bytes{role="edge"}[5m])`, 1, 1, 0, true},
		{`count(metric{tag="property"}) by (kind)`, 1, 1, 1, false},
	} {
		b := []byte(v.query)
		opts := SyntaxOptions{Languages: SyntaxAll}
		state, _ := NewSyntaxState(opts, nil)
		state.Push(b)
		result := state.Finish()
		g := result.PromQL
		if result.Languages != SyntaxPromQL || g.Status != SyntaxComplete || uint16(g.Calls) != v.calls || g.Matchers != v.matchers || g.Labels != v.groups || g.Range != v.duration {
			t.Fatalf("%q: languages=%d %+v", v.query, result.Languages, g)
		}
		for i := range b {
			checkSyntax(t, p, opts, b, i)
		}
	}
}
func TestSyntaxPromQLPartial(t *testing.T) {
	for _, text := range []string{
		`sum({})`, `sum(metric{bad})`, `rate(m{name="ab"}[zz])`, `rate(m{x="c"}[2M])`,
		`rate(m{x="c"}[2msec])`, `rate(m{x="c"}[2m7])`, `rate(m{x="c"}[0s])`, `rate(m{x="c"}[2m]`,
		`m{x="y"}; extra`, `m{x="y"} by (user)`, `avg(m{x="y"}) by (user) by (other)`,
		`sum by (key) (m{x="value"}) without (key)`, `x{a! ="foo"}`, `n{x=~"a\"}"`, `n{value=""a""}`, `n{nm="a\\b"}`,
		`n{nm="abc#"}`, "n{nm=\"abc`\"}", `n{nm="a/b"}`, `n{nm="未定"}`,
	} {
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll}, nil)
		s.Push([]byte(text))
		if r := s.Finish(); r.Languages&SyntaxPromQL != 0 || r.PromQL.Status&SyntaxComplete != 0 {
			t.Fatalf("unexpected complete observation %q: %+v", text, r.PromQL)
		}
	}
	for _, cfg := range []SyntaxOptions{{Languages: SyntaxPromQL, MaxBytes: 20}, {Languages: SyntaxPromQL, MaxTokens: 12}, {Languages: SyntaxPromQL, MaxDepth: 2}} {
		s, _ := NewSyntaxState(cfg, nil)
		s.Push([]byte(strings.Repeat("max(", 3) + `readings{k="a",v="b"})))`))
		if r := s.Finish(); r.Languages != 0 || r.PromQL.Status&SyntaxComplete != 0 || !(r.Status | r.PromQL.Status).Incomplete() {
			t.Fatalf("limit %+v: status=%x %+v", cfg, r.Status, r.PromQL)
		}
	}
}
