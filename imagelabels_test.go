package main

import (
	"strings"
	"testing"
)

func TestServiceLabelsAsMapAndAsList(t *testing.T) {
	got, err := parseServiceLabels(`
services:
  web:
    image: nginx:1.27
    labels:
      wharf.update.policy: auto
      wharf.update.window: "02:00-05:00"
      wharf.update.block: worse
      traefik.enable: "true"
  db:
    image: postgres:17
    labels:
      - wharf.update.policy=propose
      - wharf.update.window=sat,sun 22:00-04:00 Europe/Paris
  plain:
    image: redis:7
`)
	if err != nil {
		t.Fatal(err)
	}
	web := got["web"]
	if web.Policy != "auto" || web.Window != "02:00-05:00" || web.Block != "worse" || len(web.Notes) != 0 {
		t.Errorf("web = %+v", web)
	}
	db := got["db"]
	if db.Policy != "propose" || db.Window != "sat,sun 22:00-04:00 Europe/Paris" || db.Block != "" {
		t.Errorf("db (labels as a list) = %+v", db)
	}
	if _, ok := got["plain"]; ok {
		t.Error("a service without wharf labels is left out")
	}
	if web.managedKeys() != "policy,window,block" || db.managedKeys() != "policy,window" {
		t.Errorf("managed keys: %q, %q", web.managedKeys(), db.managedKeys())
	}
}

func TestAnInvalidLabelIsReportedNotApplied(t *testing.T) {
	got, err := parseServiceLabels(`
services:
  web:
    image: nginx:1.27
    labels:
      wharf.update.policy: yolo
      wharf.update.window: "banana"
      wharf.update.block: sometimes
      wharf.update.colour: blue
`)
	if err != nil {
		t.Fatal(err)
	}
	l := got["web"]
	if l.Policy != "" || l.Window != "" || l.Block != "" {
		t.Errorf("nothing invalid may be applied: %+v", l)
	}
	if len(l.Notes) != 4 {
		t.Fatalf("one note per refused label: %v", l.Notes)
	}
	joined := strings.Join(l.Notes, "|")
	for _, want := range []string{"wharf.update.policy", "wharf.update.window", "wharf.update.block", "unknown label"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes should mention %q: %s", want, joined)
		}
	}
	if l.managedKeys() != "" {
		t.Errorf("a refused label does not lock the setting: %q", l.managedKeys())
	}
}

func TestLabelsOnANonYAMLFileAreAnError(t *testing.T) {
	if _, err := parseServiceLabels("services: [unclosed"); err == nil {
		t.Error("an unreadable compose file is reported")
	}
}
