package ragel

import (
	"strings"
	"testing"
)

func TestListMemberSinglePass(t *testing.T) {
	spec := contractListSchema()
	spec.Fields.NameExact = []string{"Key"}
	bare := contractList(t, spec)
	spec.Fields.Forms = contractForms(t, "[A-Za-z]+", "(?i:key)@.+", "[A-Za-z]+[ ]+", "([0-9]+|@.*)", "(aa)+")
	spec.Fields.MaxValueBytes, spec.Fields.MaxFormBytes = 8, 8
	base := contractList(t, spec)
	marks, err := CompileFieldWindows(FieldWindow{0, 4, contractForms(t, "a", "B", "@"), 18}, FieldWindow{10, 1, contractForms(t, "[0-9]"), 31})
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.WithValueWindows(marks)
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.WithValueContains(1<<40, "aa", "bb")
	if err != nil {
		t.Fatal(err)
	}
	for _, parent := range []*ListProgram{bare, base} {
		p, err := parent.WithMemberForms(base, 15)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.WithMemberForms(base, 15); err == nil {
			t.Fatal("repeated binding")
		}
		for _, text := range []string{
			"ab@aa|Key@B|@empty|bare   |a  @ b  |aa@|Key@|aa@  |Last@1",
			"a@aa\x80bb   |ab@12345678900 |aa@a\t  a|kEy@abababa |a@123456789000000|a@1234567890000000",
			"a@a" + strings.Repeat(" ", 51) + "|" + strings.Repeat("a", 15) + "@a@b|" + strings.Repeat("B", 16) + "@9",
			"aaa@aa  |a@x   bb  |a@bb  |   |a@aa@|a@@ |123| @ |a@a b a b \xff ",
		} {
			src := []byte(text)
			want := contractBatch(parent, src)
			project := func(v []byte) ListFormEvidence {
				if len(v) > 15 {
					return ListFormEvidence{Overflow: true}
				}
				flags, _ := base.ProjectSpelling(v)
				return ListFormEvidence{Flags: flags, Known: true}
			}
			for i := range want {
				a := &want[i]
				lo := a.Start
				if a.Equal > a.Start {
					a.KeySpelling = project(src[lo:a.Equal])
					if !a.NameMatch {
						lo = a.Equal + 1
					}
				}
				a.SelectedSpelling = project(src[lo:a.End])
			}
			contractCuts(t, p, src, want)
			contractNoAllocs(t, p, src)
		}
	}
	if _, err := bare.WithMemberForms(bare, 1); err == nil {
		t.Fatal("missing forms")
	}
	if _, err := base.WithMemberForms(base, 7); err == nil {
		t.Fatal("short budget")
	}
	if _, err := base.WithMemberForms(contractList(t, spec), 15); err == nil {
		t.Fatal("conflicting plans")
	}
}
