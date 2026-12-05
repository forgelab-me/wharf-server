package main

import "testing"

// The connection form of a Certificate Manager connection offers the issuer's
// settings: the URL and the CA as config, the token as a write-only credential.
func TestTheCertManagerConnectionFormOffersTheIssuer(t *testing.T) {
	f := newCertFixture(t)
	connector, ok := f.a.resolver.Connector("infisicalcert")
	if !ok {
		t.Fatal("no infisicalcert connector")
	}
	cfg, creds := fieldViews(connector, nil, nil)
	has := func(views []fieldView, name string) bool {
		for _, v := range views {
			if v.Name == name {
				return true
			}
		}
		return false
	}
	if !has(cfg, "issuer_url") || !has(cfg, "issuer_ca_pem") || !has(creds, "issuer_token") {
		t.Fatalf("config fields %v, credential fields %v", cfg, creds)
	}
}
