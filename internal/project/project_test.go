package project

import (
	"context"
	"testing"
)

func TestWithoutProject_ProjectOnParent_ReturnsNil(t *testing.T) {
	ctx := WithContext(context.Background(), &Project{ID: 7, Label: "a"})
	if FromContext(WithoutProject(ctx)) != nil {
		t.Fatal("WithoutProject must hide the parent project")
	}
}
