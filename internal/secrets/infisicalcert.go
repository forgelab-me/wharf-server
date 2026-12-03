package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// InfisicalCertScheme is the scheme of ref+infisicalcert:// references.
const InfisicalCertScheme = infisicalCertScheme

const (
	infisicalCertScheme = "infisicalcert"

	certSearchLimit = 10
)

var applicationIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// InfisicalCertProvider serves ref+infisicalcert://<application id>/<common name>#/<field>
// from the Certificate Manager of Infisical (cloud or self-hosted): the most
// recent active certificate of that name in the application, as a PKCS#12
// file (pfx, with its generated pfx_password) or as PEM (cert, chain,
// fullchain, key). It only reads: it never issues, renews, revokes or deletes
// a certificate. It reuses the Infisical provider's connection form, login
// and token cache, under a scheme of its own so that it can use another
// machine identity.
//
// What a reference means (which certificate, the fields, the PKCS#12
// password) is in certsource.go and is the same for any store. This file is
// the Infisical side: the paths it accepts and its Certificate Manager API.
func InfisicalCertProvider() Connector {
	api := newInfisicalProvider()
	return newCertProvider(infisicalCertScheme, "Infisical Certificate Manager", api, &infisicalCertSource{api: api})
}

// infisicalCertSource reads certificates from Infisical's Certificate Manager,
// through the same client (login, token cache) as the secrets provider.
type infisicalCertSource struct {
	api *infisicalProvider
}

func (*infisicalCertSource) Name() string { return "Infisical" }

// ParsePath pulls the application id and the certificate's common name out of
// a reference's path.
func (*infisicalCertSource) ParsePath(path string) (certLocator, error) {
	segs := strings.Split(path, "/")
	if len(segs) != 2 || !applicationIDRe.MatchString(segs[0]) {
		return certLocator{}, errors.New("path must be <application id>/<common name>, the application id being the UUID of a Certificate Manager application")
	}
	return certLocator{Scope: segs[0], CommonName: segs[1], Where: "application " + segs[0]}, nil
}

// Find lists the active certificates of the application whose name matches,
// the last to expire first.
func (s *infisicalCertSource) Find(ctx context.Context, eff *Effective, loc certLocator) ([]certCandidate, error) {
	status, body, err := s.api.authed(ctx, eff, http.MethodPost, "api/v1/cert-manager/certificates/search", map[string]any{
		"applicationIds": []string{loc.Scope},
		"commonName":     loc.CommonName,
		"status":         []string{"active"},
		"sortBy":         "notAfter",
		"sortOrder":      "desc",
		"limit":          certSearchLimit,
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, infisicalCertError("the certificates of "+loc.Where, status, body)
	}
	var out struct {
		Certificates []struct {
			ID            string `json:"id"`
			CommonName    string `json:"commonName"`
			HasPrivateKey bool   `json:"hasPrivateKey"`
			NotAfter      string `json:"notAfter"`
		} `json:"certificates"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("unexpected response from Infisical")
	}
	found := make([]certCandidate, 0, len(out.Certificates))
	for _, c := range out.Certificates {
		ends, _ := time.Parse(time.RFC3339, c.NotAfter) // unreadable: the zero time, which never beats a real date
		found = append(found, certCandidate{ID: c.ID, CommonName: c.CommonName, HasPrivateKey: c.HasPrivateKey, NotAfter: ends})
	}
	return found, nil
}

// Bundle reads a certificate with its chain and private key.
func (s *infisicalCertSource) Bundle(ctx context.Context, eff *Effective, cert certCandidate) (certBundle, error) {
	status, body, err := s.api.authed(ctx, eff, http.MethodGet, "api/v1/cert-manager/certificates/"+url.PathEscape(cert.ID)+"/bundle", nil)
	if err != nil {
		return certBundle{}, err
	}
	if status != http.StatusOK {
		return certBundle{}, infisicalCertError("certificate "+cert.ID, status, body)
	}
	var out struct {
		Certificate string `json:"certificate"`
		Chain       string `json:"certificateChain"`
		PrivateKey  string `json:"privateKey"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return certBundle{}, errors.New("unexpected response from Infisical")
	}
	return certBundle{Certificate: out.Certificate, Chain: out.Chain, PrivateKey: out.PrivateKey}, nil
}

// PKCS12 has Infisical make a PKCS#12 file protected by the given password.
func (s *infisicalCertSource) PKCS12(ctx context.Context, eff *Effective, cert certCandidate, alias, password string) ([]byte, error) {
	status, body, err := s.api.authed(ctx, eff, http.MethodPost, "api/v1/cert-manager/certificates/"+url.PathEscape(cert.ID)+"/pkcs12", map[string]string{
		"password": password,
		"alias":    alias,
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, infisicalCertError("certificate "+cert.ID, status, body)
	}
	return body, nil
}

// infisicalCertError turns a failed Certificate Manager call into a message
// that says what was being read and why it failed, with only Infisical's own
// error text.
func infisicalCertError(subject string, status int, body []byte) error {
	detail := infisicalErrorText(body)
	switch {
	case status >= 300 && status < 400:
		return fmt.Errorf("Infisical answered with a redirect (%d), which is not followed", status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		msg := "permission denied by Infisical for " + subject
		if detail != "" {
			msg += " (" + detail + ")"
		}
		return errors.New(msg + ": the identity needs the Product Member role of Certificate Manager and, on the application, the Operator role or higher")
	case status == http.StatusNotFound:
		return fmt.Errorf("Infisical does not know %s", subject)
	}
	if detail == "" {
		detail = "no details"
	}
	return fmt.Errorf("Infisical answered %d: %s", status, detail)
}
