package secrets

import (
	"strings"
	"testing"
)

// {host} stands for the id of the host a stack runs on, next to {stack}: a
// folder per host, then per stack ("prod/{host}/{stack}").

func TestExpandRulesPutsTheHostIDInPlaceOfHost(t *testing.T) {
	got := ExpandRules([]string{"prod/{host}/{stack}", "{host}_{stack}_*", "shared_*"}, "traefik-1", "docker1")
	if strings.Join(got, "|") != "prod/docker1/traefik-1|docker1_traefik-1_*|shared_*" {
		t.Errorf("expanded = %q", got)
	}
}

func TestExpandRulesDropsOnlyTheRulesThatNeedAHostWhenThereIsNone(t *testing.T) {
	rules := []string{"prod/{host}/{stack}", "prod/{stack}"}
	for _, host := range []string{"", "Docker1", "a/b", "../x", "-a", "docker1*", "dock_er"} {
		got := ExpandRules(rules, "blog", host)
		if strings.Join(got, "|") != "prod/blog" {
			t.Errorf("host %q: the {host} rule must allow nothing and the other stay, got %q", host, got)
		}
	}
	// a stack id that is not a plain id still gets nothing at all
	if got := ExpandRules(rules, "../x", "docker1"); got != nil {
		t.Errorf("bad stack id: got %q", got)
	}
}

func TestHostRuleDoesNotReachAnotherHostsSecrets(t *testing.T) {
	rules := ExpandRules([]string{"prod/{host}/{stack}"}, "traefik-1", "docker1")
	for path, want := range map[string]bool{
		"prod/docker1/traefik-1":       true,
		"prod/docker1/traefik-1/sub":   true,
		"prod/docker2/traefik-1":       false, // another host
		"prod/docker1/traefik-2":       false, // another stack on the same host
		"prod/docker1":                 false, // the whole host's folder
		"prod/docker1/traefik-10":      false, // a longer id with the same start
		"prod/docker10/traefik-1":      false, // same for the host
		"prod/docker1-extra/traefik-1": false,
		"prod/traefik-1":               false,
	} {
		if got := RuleAllowed(rules, path); got != want {
			t.Errorf("path %q: allowed = %v, want %v", path, got, want)
		}
	}
}

func TestParseRulesAcceptsAndRefusesHost(t *testing.T) {
	for _, ok := range []string{"prod/{host}/{stack}", "{host}", "{host}_{stack}_*", "homelab/{host}_*"} {
		if _, err := ParseRules(ok); err != nil {
			t.Errorf("rule %q should be accepted: %v", ok, err)
		}
	}
	for rule, want := range map[string]string{
		"prod/{host}-x":      "must be followed by _", // "-" is part of an id: "docker1" would read "docker1-x"
		"prod/{host}x":       "must be followed by _",
		"prod/{host}{stack}": "must be followed by _",
		"prod/{hosts}":       "only {stack} and {host}", // not a placeholder
		"prod/{Host}":        "only {stack} and {host}",
		"prod/{host":         "only {stack} and {host}",
		"{host}/*":           "", // fine: * after a fixed host folder
		"*":                  "allows every path",
	} {
		_, err := ParseRules(rule)
		switch {
		case want == "" && err != nil:
			t.Errorf("rule %q should be accepted: %v", rule, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("rule %q: err = %v, want one mentioning %q", rule, err, want)
		}
	}
}

func TestRefExpandHost(t *testing.T) {
	ref, err := ParseRef("ref+infisical://proj/prod/{host}/{stack}#/smb")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ref.Expand("traefik-1", "docker1")
	if err != nil || got.Path != "proj/prod/docker1/traefik-1" {
		t.Fatalf("Expand = %q, %v", got.Path, err)
	}

	for _, host := range []string{"Docker1", "a/b", "..", "-a", "d*", "d_1", "d{host}"} {
		if _, err := ref.Expand("traefik-1", host); err == nil || !strings.Contains(err.Error(), "{host} cannot be used") {
			t.Errorf("host %q must be refused, got %v", host, err)
		}
	}
	if _, err := ref.Expand("traefik-1", ""); err == nil || !strings.Contains(err.Error(), "has no host") {
		t.Errorf("a stack with no host cannot use {host}: %v", err)
	}
	if _, err := ref.Expand("../x", "docker1"); err == nil || !strings.Contains(err.Error(), "{stack} cannot be used") {
		t.Errorf("a bad stack id is still refused: %v", err)
	}
}

func TestRefWithoutHostDoesNotNeedOne(t *testing.T) {
	ref, err := ParseRef("ref+infisical://proj/prod/{stack}#/smb")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ref.Expand("traefik-1", "")
	if err != nil || got.Path != "proj/prod/traefik-1" {
		t.Fatalf("a path with only {stack} works on a stack with no host: %q, %v", got.Path, err)
	}
	plain, _ := ParseRef("ref+infisical://proj/prod/db#/smb")
	if got, err := plain.Expand("", ""); err != nil || got.Path != "proj/prod/db" {
		t.Errorf("a path with no placeholder is untouched: %q, %v", got.Path, err)
	}
}

func TestParseRefBracesStayRefusedExceptStackAndHost(t *testing.T) {
	for _, bad := range []string{
		"ref+infisical://proj/prod/{other}#/smb",
		"ref+infisical://proj/prod/{hosts}#/smb",
		"ref+infisical://proj/prod/{host#/smb",
		"ref+infisical://proj/prod/db#/{host}", // the field is never a placeholder
		"ref+infisical://proj/prod/db#/{stack}",
	} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// The host is not something a repository can choose: whatever a secrets.refs.yaml
// writes, the host is the one the controller passes, so another host's folder
// cannot be named through the placeholder.
func TestHostPathRuleHoldsOnTheExpandedPath(t *testing.T) {
	eff := NewEffective("infisical", map[string]string{PathRulesKey: "p/prod/{host}/{stack}"}, map[string]string{}, nil, "test")
	if err := eff.ApplyPathRules("traefik-1", "docker1"); err != nil {
		t.Fatal(err)
	}
	ref, err := ParseRef("ref+infisical://p/prod/{host}/{stack}#/smb")
	if err != nil {
		t.Fatal(err)
	}
	own, _ := ref.Expand("traefik-1", "docker1")
	if err := eff.CheckPath(own.Path); err != nil {
		t.Errorf("its own folder must be readable: %v", err)
	}
	// the same stack id, moved to another host, no longer reads the first host's folder
	elsewhere, _ := ref.Expand("traefik-1", "docker2")
	if err := eff.CheckPath(elsewhere.Path); err == nil {
		t.Errorf("%q must be refused by the rule of docker1", elsewhere.Path)
	}
	// a literal path to another host's folder is refused too
	if err := eff.CheckPath("p/prod/docker2/traefik-1"); err == nil {
		t.Errorf("another host's folder must be refused")
	}
}
