package nuget

import "testing"

func TestIsNormalizedNuGetVersion_Table_MatchesNuGetNormalisation(t *testing.T) {
	cases := map[string]bool{
		"1.0.0": true, "0.0.0": true, "1.2.3.4": true, "2.0.0-rc1": true, "1.0.0-beta.01": true, "1.0.0.1-alpha": true,
		"1.0": false, "1": false, "1.0.0.0": false, "01.0.0": false, "1.00.0": false, "1.0.0+meta": false,
		"1.0.0-": false, "1..0": false, "1.0.0.1.1": false, "a.b.c": false, "": false, "1.0.0.0-beta": false,
	}
	for v, want := range cases {
		if got := isNormalizedNuGetVersion(v); got != want {
			t.Errorf("isNormalizedNuGetVersion(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestASCIILower_NonASCII_Unchanged(t *testing.T) {
	if got := asciiLower("Foo.K.NUPKG"); got != "foo.K.nupkg" {
		t.Errorf("got %q", got)
	}
}
