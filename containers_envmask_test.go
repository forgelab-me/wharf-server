package main

import (
	"reflect"
	"sort"
	"testing"
)

// buildEnvVars masks a Git stack's env vars by key, and the keys come from
// substitutedEnvKeys: every variable the compose file sets through a
// substitution. A form it does not recognise is a secret shown in clear on the
// container's page, so these tests pin every spelling Compose accepts.

func substitutedKeys(t *testing.T, compose string) []string {
	t.Helper()
	keys, err := substitutedEnvKeys(compose)
	if err != nil {
		t.Fatalf("substitutedEnvKeys: %v", err)
	}
	sort.Strings(keys)
	if keys == nil {
		keys = []string{}
	}
	return keys
}

// The exact compose that showed an SA password in clear: a required variable
// (`:?`), written without quotes, next to a literal that must stay visible.
func TestSubstitutedEnvKeysRequiredVariable(t *testing.T) {
	compose := `
services:
  database:
    image: mcr.microsoft.com/mssql/server:2025-latest
    environment:
      ACCEPT_EULA: "Y"
      MSSQL_SA_PASSWORD: ${MSSQL_SA_PASSWORD:?MSSQL_SA_PASSWORD must be set}
`
	got := substitutedKeys(t, compose)
	want := []string{"MSSQL_SA_PASSWORD"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestSubstitutedEnvKeysSeesEveryComposeSubstitutionForm(t *testing.T) {
	forms := []string{
		"${DB_PASSWORD}",
		"$DB_PASSWORD",
		"${DB_PASSWORD:?DB_PASSWORD must be set}",
		"${DB_PASSWORD?must be set}",
		"${DB_PASSWORD:-changeme}",
		"${DB_PASSWORD-changeme}",
		"${DB_PASSWORD:+set}",
		"${DB_PASSWORD+set}",
		"Server=db;Password=${DB_PASSWORD:-x};",
		"${DB_PASSWORD:-${FALLBACK}}",
	}
	for _, form := range forms {
		t.Run("map "+form, func(t *testing.T) {
			compose := "services:\n  app:\n    environment:\n      PASSWORD: \"" + form + "\"\n"
			if got := substitutedKeys(t, compose); !reflect.DeepEqual(got, []string{"PASSWORD"}) {
				t.Fatalf("%q was not seen as a substitution: got %v", form, got)
			}
		})
		t.Run("list "+form, func(t *testing.T) {
			compose := "services:\n  app:\n    environment:\n      - \"PASSWORD=" + form + "\"\n"
			if got := substitutedKeys(t, compose); !reflect.DeepEqual(got, []string{"PASSWORD"}) {
				t.Fatalf("%q was not seen as a substitution: got %v", form, got)
			}
		})
	}
}

// A literal value, or a dollar that is not a variable reference, is not a
// secret: masking it would make the panel useless again (PATH and TZ masked
// like a real password, cf. buildEnvVars).
func TestSubstitutedEnvKeysLeavesLiteralsAlone(t *testing.T) {
	compose := `
services:
  app:
    environment:
      ACCEPT_EULA: "Y"
      TZ: America/Toronto
      PORT: 5432
      DATA_DIR: /var/opt/mssql
      PRICE: "5$"
      PASSWORD: ${PASSWORD:?must be set}
`
	got := substitutedKeys(t, compose)
	want := []string{"PASSWORD"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The bare list form (`- ${TOKEN}`) passes the variable through under its own
// name; the name has to come out clean even with a modifier after it.
func TestSubstitutedEnvKeysBareListFormNames(t *testing.T) {
	for _, item := range []string{"${TOKEN}", "$TOKEN", "${TOKEN:?need a token}", "${TOKEN:-none}"} {
		compose := "services:\n  app:\n    environment:\n      - \"" + item + "\"\n"
		if got := substitutedKeys(t, compose); !reflect.DeepEqual(got, []string{"TOKEN"}) {
			t.Errorf("%q: got %v, want [TOKEN]", item, got)
		}
	}
}
