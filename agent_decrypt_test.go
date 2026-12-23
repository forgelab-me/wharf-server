package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/identity"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// A host may only open the secrets of a stack it has been asked to deploy.
func TestAgentDecryptsOnlyItsOwnDeployments(t *testing.T) {
	f := newWebFixture(t)
	a := f.a

	certs := map[string][]byte{}
	enrolled := func(name string, approve bool) string {
		t.Helper()
		certs[name] = []byte("certificate of " + name)
		h := f.host(t, name, identity.Fingerprint(certs[name]))
		if approve {
			if err := a.store.ApproveHost(h.ID, "root"); err != nil {
				t.Fatal(err)
			}
		}
		return h.ID
	}
	mine, other := enrolled("mine", true), enrolled("other", true)
	enrolled("waiting", false)

	deployment := func(stack, host string) (string, string) {
		t.Helper()
		f.stack(t, store.Stack{ID: stack, SourceType: "local", Host: host})
		sealed, err := a.keys.Encrypt(stack, []byte("A="+stack))
		if err != nil {
			t.Fatal(err)
		}
		dep, err := a.store.EnqueueDeployment(stack, host, "manual", "up")
		if err != nil {
			t.Fatal(err)
		}
		return dep.ID, base64.StdEncoding.EncodeToString(sealed)
	}
	myDep, mySecret := deployment("blog", mine)
	_, theirSecret := deployment("wiki", other)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/decrypt", a.agentAuth(a.decryptHandler))
	ask := func(host, dep, ciphertext string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"deployment_id": dep, "ciphertext_base64": ciphertext})
		cert := certs[host]
		if cert == nil {
			cert = []byte("never enrolled")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, withCert(httptest.NewRequest("POST", "/agent/decrypt", bytes.NewReader(body)), cert))
		var got struct {
			Plaintext string `json:"plaintext_base64"`
		}
		json.Unmarshal(rec.Body.Bytes(), &got)
		plain, _ := base64.StdEncoding.DecodeString(got.Plaintext)
		return rec.Code, string(plain)
	}

	if code, plain := ask("mine", myDep, mySecret); code != 200 || plain != "A=blog" {
		t.Fatalf("its own deployment = %d %q", code, plain)
	}
	for name, c := range map[string]struct {
		host, dep, ciphertext string
		want                  int
	}{
		"another host's deployment": {"other", myDep, mySecret, 403},
		"a pending host":            {"waiting", myDep, mySecret, 403},
		"an unknown certificate":    {"stranger", myDep, mySecret, 403},
		"no such deployment":        {"mine", "nope", mySecret, 404},
		"not base64":                {"mine", myDep, "%%%", 400},
		// Its own deployment id does not open another stack's secrets.
		"another stack's ciphertext": {"mine", myDep, theirSecret, 500},
	} {
		if code, plain := ask(c.host, c.dep, c.ciphertext); code != c.want || plain != "" {
			t.Errorf("%s = %d %q, want %d", name, code, plain, c.want)
		}
	}
}
