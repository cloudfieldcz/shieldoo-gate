package scanner

import "testing"

func TestCanonicalPackageName_PyPI(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"strawberry-graphql", "strawberry-graphql"},
		{"strawberry_graphql", "strawberry-graphql"},
		{"zope.interface", "zope-interface"},
		{"Some__Weird.NAME", "some-weird-name"},
		{"Flask", "flask"},
		{"a..__--b", "a-b"},
	}
	for _, tc := range cases {
		got := CanonicalPackageName(EcosystemPyPI, tc.in)
		if got != tc.want {
			t.Errorf("CanonicalPackageName(PyPI, %q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalPackageName_OtherEcosystemsUnchanged(t *testing.T) {
	for _, eco := range []Ecosystem{EcosystemNPM, EcosystemDocker} {
		in := "Some_Weird.Name"
		got := CanonicalPackageName(eco, in)
		if got != in {
			t.Errorf("CanonicalPackageName(%s, %q) = %q, want unchanged %q", eco, in, got, in)
		}
	}
}

func TestBaseEcosystem_NamespacedAndBare_ReturnsBase(t *testing.T) {
	cases := map[Ecosystem]Ecosystem{
		"nuget__corp":       EcosystemNuGet,
		"pypi__corp-mirror": EcosystemPyPI,
		EcosystemNPM:        EcosystemNPM,
		"npm__internal":     EcosystemNPM,
		"":                  "",
	}
	for in, want := range cases {
		if got := BaseEcosystem(in); got != want {
			t.Errorf("BaseEcosystem(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalPackageName_NamespacedEcosystem_UsesBaseRules(t *testing.T) {
	cases := []struct {
		eco  Ecosystem
		in   string
		want string
	}{
		{"nuget__corp", "Corp.Lib", "corp.lib"},
		{"pypi__corp", "Foo_Bar", "foo-bar"},
		{"npm__corp", "Left-Pad", "Left-Pad"},
	}
	for _, c := range cases {
		if got := CanonicalPackageName(c.eco, c.in); got != c.want {
			t.Errorf("CanonicalPackageName(%q, %q) = %q, want %q", c.eco, c.in, got, c.want)
		}
	}
}
