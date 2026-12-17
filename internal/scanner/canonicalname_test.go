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

// Only ASCII A-Z is folded: Unicode case mapping would turn the Kelvin sign
// (U+212A) into "k" and let a look-alike name match a real one.
func TestCanonicalPackageName_NonASCII_NotFolded(t *testing.T) {
	kelvin := "Kestrel.Lib"
	for _, eco := range []Ecosystem{EcosystemNuGet, Ecosystem("nuget__corp"), EcosystemPyPI} {
		got := CanonicalPackageName(eco, kelvin)
		if got == "kestrel.lib" || got == "kestrel-lib" {
			t.Errorf("CanonicalPackageName(%s, Kelvin) folded to ASCII: %q", eco, got)
		}
	}
	if got := CanonicalPackageName(EcosystemNuGet, "Ÿ.Pkg"); got != "Ÿ.pkg" {
		t.Errorf("non-ASCII letter must stay as is, got %q", got)
	}
}

func TestValidatePackageName_NonASCIINuGetPyPI_ReturnsError(t *testing.T) {
	for _, eco := range []Ecosystem{EcosystemNuGet, Ecosystem("nuget__corp"), EcosystemPyPI, Ecosystem("pypi__corp")} {
		if err := ValidatePackageName(eco, "Kestrel"); err == nil {
			t.Errorf("%s: non-ASCII name must be rejected", eco)
		}
		if err := ValidatePackageName(eco, "Newtonsoft.Json"); err != nil {
			t.Errorf("%s: ASCII name rejected: %v", eco, err)
		}
	}
}

func TestValidatePackageName_OtherEcosystems_AcceptsNonASCII(t *testing.T) {
	if err := ValidatePackageName(EcosystemNPM, "ünïcode"); err != nil {
		t.Errorf("npm: %v", err)
	}
}

// Refs #406: NuGet versions are case-insensitive (SemVer pre-release labels);
// the flat container serves the lowercase form.
func TestCanonicalVersion_NuGet_LowercasesASCII(t *testing.T) {
	for _, eco := range []Ecosystem{EcosystemNuGet, Ecosystem("nuget__corp")} {
		if got := CanonicalVersion(eco, "2.0.0-RC1"); got != "2.0.0-rc1" {
			t.Errorf("CanonicalVersion(%s) = %q, want 2.0.0-rc1", eco, got)
		}
	}
	if got := CanonicalVersion(EcosystemNuGet, "1.0.0-\u212Abeta"); got != "1.0.0-\u212Abeta" {
		t.Errorf("non-ASCII must not be folded, got %q", got)
	}
}

func TestCanonicalVersion_OtherEcosystems_Unchanged(t *testing.T) {
	for _, eco := range []Ecosystem{EcosystemPyPI, EcosystemNPM, Ecosystem("pypi__corp")} {
		if got := CanonicalVersion(eco, "1.0.0-RC1"); got != "1.0.0-RC1" {
			t.Errorf("CanonicalVersion(%s) = %q, want unchanged", eco, got)
		}
	}
}

func TestCanonicalArtifactID_NuGet_FoldsNameAndVersion(t *testing.T) {
	if got := CanonicalArtifactID(Ecosystem("nuget__corp"), "Corp.Lib", "2.0.0-RC1"); got != "nuget__corp:corp.lib:2.0.0-rc1" {
		t.Errorf("got %q", got)
	}
	if got := CanonicalArtifactID(EcosystemNPM, "Foo", "1.0.0-RC1"); got != "npm:Foo:1.0.0-RC1" {
		t.Errorf("got %q", got)
	}
}

// Refs #415: a Docker override name must be a current safe name; a legacy
// one ("docker_io_library_nginx") matches no artifact any more, so a DENY on
// it would be stored and silently never apply.
func TestValidatePackageName_Docker_RequiresCurrentSafeName(t *testing.T) {
	for _, ok := range []string{"_pull_docker.io_slibrary_snginx", "_push_team_sapp"} {
		if err := ValidatePackageName(EcosystemDocker, ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"docker_io_library_nginx", "_internal_team_app", "library/nginx", "nginx", "_pull_docker.io", "_pull_a_sb_h000061"} {
		if err := ValidatePackageName(EcosystemDocker, bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestCanonicalEcosystem_KnownAndNamespaced_ReturnsLowercase(t *testing.T) {
	for in, want := range map[string]Ecosystem{
		"pypi": "pypi", "PyPI": "pypi", " npm ": "npm", "NuGet__corp": "nuget__corp", "go": "go", "maven__my-repo1": "maven__my-repo1",
	} {
		got, err := CanonicalEcosystem(in)
		if err != nil || got != want {
			t.Errorf("CanonicalEcosystem(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestCanonicalEcosystem_Unknown_ReturnsError(t *testing.T) {
	for _, in := range []string{"", "pip", "cargo", "pypi__", "pypi__a_b", "pypi__a__b", "__corp"} {
		if _, err := CanonicalEcosystem(in); err == nil {
			t.Errorf("CanonicalEcosystem(%q) accepted", in)
		}
	}
}
