package envdoc

import "testing"

func TestParse(t *testing.T) {
	vars, ok := Parse([]byte("# c\n\nB=2\r\nexport A=\"x=y\"\nEMPTY=\n"))
	if !ok || len(vars) != 3 {
		t.Fatalf("%v %+v", ok, vars)
	}
	if vars[0].Key != "B" || vars[1].Key != "A" || vars[1].Value != `"x=y"` || vars[2].Value != "" {
		t.Fatalf("%+v", vars)
	}
	if vars[1].Line != 4 {
		t.Fatalf("line %d", vars[1].Line)
	}
}

func TestParseRejectsNonEnv(t *testing.T) {
	for _, in := range []string{"[section]\nkey = 1", "A B=1", "=1"} {
		if _, ok := Parse([]byte(in)); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestExportLine(t *testing.T) {
	got := ExportLine(Var{Key: "A", Value: `"it's"`})
	if got != `export A='it'\''s'` {
		t.Fatalf("%s", got)
	}
}
