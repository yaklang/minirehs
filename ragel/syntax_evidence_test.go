package ragel

import "testing"

func TestSyntaxEvidenceRetentionOrder(t *testing.T) {
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Sequence: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for mask := 0; mask < 1<<MaxSyntaxEvidence; mask++ {
		s.Reset()
		var want [MaxSyntaxEvidence]SyntaxEvent
		for i := 0; i < 4*MaxSyntaxEvidence; i++ {
			role := RoleIdentifier
			if i < MaxSyntaxEvidence && mask&(1<<i) != 0 || i >= MaxSyntaxEvidence && i%2 == 0 {
				role = RoleExpression
			}
			e := SyntaxEvent{Role: role, Language: SyntaxSQL, From: uint32(i), To: uint32(i + 1)}
			s.event(e.Language, e.Role, e.From, e.To, e.Depth)
			if i < MaxSyntaxEvidence {
				want[i] = e
			} else if structuralRole(role) {
				j := 0
				for j+1 < len(want) && structuralRole(want[j].Role) {
					j++
				}
				want[j] = e
			}
			if s.out.Evidence != want || int(s.out.Retained) != min(i+1, len(want)) {
				t.Fatalf("mask %x, event %d", mask, i)
			}
		}
	}
}
