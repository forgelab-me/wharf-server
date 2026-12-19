package main

import (
	"reflect"
	"testing"
)

// A service built on the host has no registry digest to follow: it must not
// get an image policy, whether or not it names its image.
func TestParseComposeImagesSkipsBuiltServices(t *testing.T) {
	cases := []struct {
		name    string
		compose string
		want    map[string]string
	}{
		{"registry image", "services:\n  db:\n    image: postgres:16\n", map[string]string{"db": "postgres:16"}},
		{"build only", "services:\n  app:\n    build: .\n", map[string]string{}},
		{"build with a name for the result", "services:\n  app:\n    image: me/app:dev\n    build: .\n", map[string]string{}},
		{"build long form", "services:\n  app:\n    image: me/app:dev\n    build:\n      context: ./app\n      dockerfile: Dockerfile.prod\n", map[string]string{}},
		{"empty build is no build", "services:\n  web:\n    image: nginx\n    build:\n", map[string]string{"web": "nginx"}},
		{"mixed", "services:\n  app:\n    image: me/app\n    build: .\n  db:\n    image: postgres:16\n", map[string]string{"db": "postgres:16"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseComposeImages(c.compose)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
