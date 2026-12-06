package main

import (
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// familiarImageRef is what lets a docker-ps Image string be matched
// against a docker-images Repository:Tag despite Docker normalizing
// them differently for an official/single-namespace image -- see its
// own comment for the real "traefik" mismatch that surfaced this.
func TestFamiliarImageRef(t *testing.T) {
	cases := []struct {
		name, ref, want string
	}{
		{"official image, fully qualified", "docker.io/library/traefik:latest", "traefik:latest"},
		{"official image, already short", "traefik:latest", "traefik:latest"},
		{"single-namespace, fully qualified", "docker.io/someuser/repo:latest", "someuser/repo:latest"},
		{"single-namespace, already short", "someuser/repo:latest", "someuser/repo:latest"},
		{"explicit third-party registry, untouched", "ghcr.io/forgelab-me/wharf-server:latest", "ghcr.io/forgelab-me/wharf-server:latest"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := familiarImageRef(c.ref); got != c.want {
				t.Errorf("familiarImageRef(%q) = %q, want %q", c.ref, got, c.want)
			}
		})
	}
}

func TestImageUsedBy(t *testing.T) {
	img := func(id, repo, tag string) store.HostImage {
		return store.HostImage{HostID: "h1", ImageID: id, Repository: repo, Tag: tag}
	}
	ctr := func(host, name, image, imageID string) store.HostContainer {
		return store.HostContainer{HostID: host, Name: name, Image: image, ImageID: imageID}
	}
	cases := []struct {
		name string
		img  store.HostImage
		cs   []store.HostContainer
		want string
	}{
		{"untagged reference runs the :latest image", img("aaaaaaaaaaaa", "nginx", "latest"),
			[]store.HostContainer{ctr("h1", "web", "nginx", "")}, "web"},
		{"image id wins over a moved tag", img("old000000000", "<none>", "<none>"),
			[]store.HostContainer{ctr("h1", "web", "myapp:v1", "old000000000")}, "web"},
		{"stale tag string does not count when the id differs", img("new000000000", "myapp", "v1"),
			[]store.HostContainer{ctr("h1", "web", "myapp:v1", "old000000000")}, ""},
		{"second tag of the same image is in use too", img("aaaaaaaaaaaa", "nginx", "stable"),
			[]store.HostContainer{ctr("h1", "web", "nginx:1.27", "aaaaaaaaaaaa")}, "web"},
		{"sha256-prefixed ids still match", img("sha256:aaaaaaaaaaaa", "nginx", "1"),
			[]store.HostContainer{ctr("h1", "web", "nginx:1", "aaaaaaaaaaaa")}, "web"},
		{"another host's container is ignored", img("aaaaaaaaaaaa", "nginx", "1"),
			[]store.HostContainer{ctr("h2", "web", "nginx:1", "aaaaaaaaaaaa")}, ""},
		{"agent without image id falls back to the name", img("aaaaaaaaaaaa", "traefik", "latest"),
			[]store.HostContainer{ctr("h1", "lb", "docker.io/library/traefik", "")}, "lb"},
		{"registry port is not a tag", img("aaaaaaaaaaaa", "localhost:5000/app", "latest"),
			[]store.HostContainer{ctr("h1", "app", "localhost:5000/app", "")}, "app"},
		{"several containers are joined", img("aaaaaaaaaaaa", "nginx", "1"),
			[]store.HostContainer{ctr("h1", "a", "nginx:1", "aaaaaaaaaaaa"), ctr("h1", "b", "nginx:1", "aaaaaaaaaaaa")}, "a, b"},
	}
	for _, c := range cases {
		if got := imageUsedBy(c.img, c.cs); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
