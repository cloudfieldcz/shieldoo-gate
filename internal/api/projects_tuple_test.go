package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseArtifactTuple_IDShapes_RecoversEcoNameVersion(t *testing.T) {
	cases := map[string][3]string{
		"pypi:requests:2.31.0":                                  {"pypi", "requests", "2.31.0"},
		"maven:org.slf4j:slf4j-api:2.0.13":                      {"maven", "org.slf4j:slf4j-api", "2.0.13"},
		"maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13.jar": {"maven", "org.slf4j:slf4j-api", "2.0.13"},
		"maven__corp:com.x:lib:1.0.0:lib-1.0.0-sources.jar":     {"maven__corp", "com.x:lib", "1.0.0"},
		"npm:_3_foo_bar:1.0.0":                                  {"npm", "@foo/bar", "1.0.0"},
		"npm__corp:_4_corp_lib:2.0.0":                           {"npm__corp", "@corp/lib", "2.0.0"},
		"npm:foo_bar:1.0.0":                                     {"npm", "foo_bar", "1.0.0"},
	}
	for id, want := range cases {
		eco, name, ver := parseArtifactTuple(id)
		assert.Equal(t, want, [3]string{eco, name, ver}, id)
	}
	eco, _, _ := parseArtifactTuple("garbage")
	assert.Empty(t, eco)
}
