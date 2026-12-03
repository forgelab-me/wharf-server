package store

import (
	"errors"
	"testing"
	"time"
)

const (
	testApp  = "11111111-2222-3333-4444-555555555555"
	testName = "api.example.com"
	testPath = testApp + "/" + testName
)

var (
	t2027 = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	t2028 = time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC)
)

func onlyCertPolicy(t *testing.T, s *Store, stackID string) CertPolicy {
	t.Helper()
	got, err := s.ListCertPoliciesForStack(stackID)
	if err != nil || len(got) != 1 {
		t.Fatalf("policies of %s = %+v (%v), want one", stackID, got, err)
	}
	return got[0]
}

func TestANewCertPolicyStartsPinnedAndNeverChecked(t *testing.T) {
	s := newTestStore(t)
	if err := s.UpsertCertPolicy("web", testApp, testName, testPath); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.Policy != "pinned" || p.CheckedAt != "" || p.LastError != "" || p.AppliedID != "" || p.AvailableID != "" {
		t.Errorf("a discovered reference is pinned, never checked and knows no certificate: %+v", p)
	}
	if p.ApplicationID != testApp || p.CommonName != testName || p.Path != testPath || p.Name() != testName {
		t.Errorf("identity = %+v", p)
	}
}

func TestACertPolicyIsKeyedByApplicationAndNameWithoutRegardToCase(t *testing.T) {
	s := newTestStore(t)
	for _, path := range []string{testPath, testApp + "/API.Example.COM", "11111111-2222-3333-4444-555555555555/Api.example.com"} {
		if err := s.UpsertCertPolicy("web", testApp, path[len(testApp)+1:], path); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.ListCertPoliciesForStack("web"); len(got) != 1 {
		t.Fatalf("one certificate, three spellings: %d rows %+v", len(got), got)
	}
	// the same name in another application, or in another stack, is another row
	s.UpsertCertPolicy("web", "99999999-2222-3333-4444-555555555555", testName, "99999999-2222-3333-4444-555555555555/"+testName)
	s.UpsertCertPolicy("db", testApp, testName, testPath)
	if all, _ := s.ListCertPolicies(); len(all) != 3 {
		t.Errorf("rows = %d, want 3 (two applications on web, one on db): %+v", len(all), all)
	}
}

func TestAnExistingCertPolicyKeepsItsPolicyAndWhatIsKnown(t *testing.T) {
	s := newTestStore(t)
	s.UpsertCertPolicy("web", testApp, testName, testPath)
	s.SetCertPolicy("web", testApp, testName, "auto")
	s.SetAppliedCert("web", testApp, testName, "c1", t2027)
	s.SetCertAvailable("web", testApp, testName, "c2", t2028)

	if err := s.UpsertCertPolicy("web", testApp, testName, testPath); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.Policy != "auto" || p.AppliedID != "c1" || !p.AppliedNotAfter.Equal(t2027) || p.AvailableID != "c2" || p.CheckedAt == "" {
		t.Errorf("discovering the same reference again changes nothing: %+v", p)
	}
}

func TestAChangedReferenceResetsWhatWasKnownButKeepsThePolicy(t *testing.T) {
	s := newTestStore(t)
	s.UpsertCertPolicy("web", testApp, testName, testApp+"/"+testName)
	s.SetCertPolicy("web", testApp, testName, "propose")
	s.SetAppliedCert("web", testApp, testName, "c1", t2027)
	s.SetCertAvailable("web", testApp, testName, "c2", t2028)
	s.SetCertCheckError("web", testApp, testName, "boom")

	// same application and name, written differently: the reference is not the same text
	if err := s.UpsertCertPolicy("web", testApp, testName, testApp+"/API.example.com"); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.AppliedID != "" || !p.AppliedNotAfter.IsZero() || p.AvailableID != "" || !p.AvailableNotAfter.IsZero() || p.CheckedAt != "" || p.LastError != "" {
		t.Errorf("what was known about the old reference no longer describes this one: %+v", p)
	}
	if p.Policy != "propose" || p.Path != testApp+"/API.example.com" {
		t.Errorf("the operator's choice stays, the path is the new one: %+v", p)
	}
}

func TestSetCertPolicy(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetCertPolicy("web", testApp, testName, "auto"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a reference nobody discovered is not found: %v", err)
	}
	s.UpsertCertPolicy("web", testApp, testName, testPath)
	// the key is not case sensitive
	if err := s.SetCertPolicy("web", testApp, "API.example.com", "propose"); err != nil {
		t.Fatal(err)
	}
	if p := onlyCertPolicy(t, s, "web"); p.Policy != "propose" {
		t.Errorf("policy = %q", p.Policy)
	}

	// back to pinned: a pinned row is never checked, so an old answer must not linger
	s.SetAppliedCert("web", testApp, testName, "c1", t2027)
	s.SetCertAvailable("web", testApp, testName, "c2", t2028)
	s.SetCertCheckError("web", testApp, testName, "boom")
	if err := s.SetCertPolicy("web", testApp, testName, "pinned"); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.AvailableID != "" || p.CheckedAt != "" || p.LastError != "" || p.NewerAvailable() {
		t.Errorf("pinning forgets the last check: %+v", p)
	}
	if p.AppliedID != "c1" || !p.AppliedNotAfter.Equal(t2027) {
		t.Errorf("what the stack runs is not forgotten: %+v", p)
	}
}

func TestACheckRecordsWhatItFoundAndAFailureKeepsIt(t *testing.T) {
	s := newTestStore(t)
	s.UpsertCertPolicy("web", testApp, testName, testPath)
	s.SetAppliedCert("web", testApp, testName, "c1", t2027)

	if err := s.SetCertAvailable("web", testApp, testName, "c2", t2028); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.AvailableID != "c2" || !p.AvailableNotAfter.Equal(t2028) || p.CheckedAt == "" || p.LastError != "" || !p.NewerAvailable() {
		t.Fatalf("after a check: %+v", p)
	}

	if err := s.SetCertCheckError("web", testApp, testName, "permission denied"); err != nil {
		t.Fatal(err)
	}
	p = onlyCertPolicy(t, s, "web")
	if p.LastError != "permission denied" || p.AvailableID != "c2" || !p.NewerAvailable() {
		t.Errorf("a failed check keeps the last good answer and says why it failed: %+v", p)
	}

	s.SetCertAvailable("web", testApp, testName, "c2", t2028)
	if p := onlyCertPolicy(t, s, "web"); p.LastError != "" {
		t.Errorf("a good check clears the error: %+v", p)
	}
}

func TestNewerAvailable(t *testing.T) {
	cases := []struct {
		name string
		p    CertPolicy
		want bool
	}{
		{"another certificate that expires later", CertPolicy{AppliedID: "a", AppliedNotAfter: t2027, AvailableID: "b", AvailableNotAfter: t2028}, true},
		{"the applied certificate itself", CertPolicy{AppliedID: "a", AppliedNotAfter: t2027, AvailableID: "a", AvailableNotAfter: t2027}, false},
		{"another certificate that expires earlier", CertPolicy{AppliedID: "a", AppliedNotAfter: t2028, AvailableID: "b", AvailableNotAfter: t2027}, false},
		{"another certificate that expires at the same time", CertPolicy{AppliedID: "a", AppliedNotAfter: t2027, AvailableID: "b", AvailableNotAfter: t2027}, false},
		{"a date nobody could read", CertPolicy{AppliedID: "a", AppliedNotAfter: t2027, AvailableID: "b"}, false},
		{"no certificate found yet", CertPolicy{AppliedID: "a", AppliedNotAfter: t2027}, false},
		{"nothing known about what runs", CertPolicy{AvailableID: "b", AvailableNotAfter: t2028}, false},
		{"an applied date nobody could read", CertPolicy{AppliedID: "a", AvailableID: "b", AvailableNotAfter: t2028}, true},
	}
	for _, c := range cases {
		if got := c.p.NewerAvailable(); got != c.want {
			t.Errorf("%s: NewerAvailable = %v, want %v", c.name, got, c.want)
		}
	}
}

func deployed(a, cn, certID string, notAfter time.Time) DeploymentCert {
	return DeploymentCert{ApplicationID: a, CommonName: cn, Path: a + "/" + cn, CertID: certID, NotAfter: notAfter}
}

func TestADeploymentOnlyAppliesItsCertificatesOnceItSucceeded(t *testing.T) {
	s := newTestStore(t)
	if err := s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListCertPolicies(); len(got) != 0 {
		t.Fatalf("a deployment that has not succeeded creates nothing: %+v", got)
	}
	if got, _ := s.ListDeploymentCerts("d1"); len(got) != 1 || got[0].CertID != "c1" || !got[0].NotAfter.Equal(t2027) {
		t.Fatalf("remembered = %+v", got)
	}

	n, err := s.ApplyDeploymentCerts("d1", "web")
	if err != nil || n != 1 {
		t.Fatalf("apply = %d, %v", n, err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.Policy != "pinned" || p.AppliedID != "c1" || !p.AppliedNotAfter.Equal(t2027) || p.CheckedAt != "" {
		t.Errorf("a new reference starts pinned and applied: %+v", p)
	}
	if got, _ := s.ListDeploymentCerts("d1"); len(got) != 0 {
		t.Errorf("what the deployment remembered is forgotten once applied: %+v", got)
	}
}

func TestAFailedDeploymentLeavesTheAppliedCertificateAlone(t *testing.T) {
	s := newTestStore(t)
	s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)})
	s.ApplyDeploymentCerts("d1", "web")
	s.SetCertPolicy("web", testApp, testName, "auto")

	// d2 resolved a renewed certificate, then failed: the server forgets what it
	// resolved and never applies it
	s.RecordDeploymentCerts("d2", "web", []DeploymentCert{deployed(testApp, testName, "c2", t2028)})
	if p := onlyCertPolicy(t, s, "web"); p.AppliedID != "c1" {
		t.Fatalf("resolving is not applying: %+v", p)
	}
	if err := s.DeleteDeploymentCerts("d2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListDeploymentCerts("d2"); len(got) != 0 {
		t.Errorf("remembered = %+v", got)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.AppliedID != "c1" || !p.AppliedNotAfter.Equal(t2027) || p.Policy != "auto" {
		t.Errorf("what runs is still the first certificate: %+v", p)
	}
}

func TestASuccessfulDeploymentMovesTheAppliedCertificateAndKeepsThePolicy(t *testing.T) {
	s := newTestStore(t)
	s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)})
	s.ApplyDeploymentCerts("d1", "web")
	s.SetCertPolicy("web", testApp, testName, "auto")
	s.SetCertAvailable("web", testApp, testName, "c2", t2028)
	if !onlyCertPolicy(t, s, "web").NewerAvailable() {
		t.Fatal("c2 is newer")
	}

	s.RecordDeploymentCerts("d2", "web", []DeploymentCert{deployed(testApp, testName, "c2", t2028)})
	if _, err := s.ApplyDeploymentCerts("d2", "web"); err != nil {
		t.Fatal(err)
	}
	p := onlyCertPolicy(t, s, "web")
	if p.AppliedID != "c2" || !p.AppliedNotAfter.Equal(t2028) || p.Policy != "auto" {
		t.Errorf("applied and policy: %+v", p)
	}
	if p.NewerAvailable() {
		t.Errorf("the certificate that was available is the one that runs now: %+v", p)
	}
}

func TestADeploymentWithTheSameReferenceTwiceCountsItOnce(t *testing.T) {
	s := newTestStore(t)
	err := s.RecordDeploymentCerts("d1", "web", []DeploymentCert{
		deployed(testApp, testName, "c1", t2027),
		deployed(testApp, "API.Example.com", "c1", t2027), // another field of the same certificate, spelled differently
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListDeploymentCerts("d1"); len(got) != 1 {
		t.Fatalf("remembered = %+v", got)
	}
	// resolving again replaces what the first resolution remembered
	s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, "other.example.com", "c9", t2028)})
	if got, _ := s.ListDeploymentCerts("d1"); len(got) != 1 || got[0].CommonName != "other.example.com" {
		t.Errorf("remembered = %+v", got)
	}
}

func TestADeploymentWithoutTheReferenceDropsItsRow(t *testing.T) {
	s := newTestStore(t)
	s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027), deployed(testApp, "old.example.com", "o1", t2027)})
	s.ApplyDeploymentCerts("d1", "web")
	s.RecordDeploymentCerts("other", "db", []DeploymentCert{deployed(testApp, testName, "d1", t2027)})
	s.ApplyDeploymentCerts("other", "db")

	s.RecordDeploymentCerts("d2", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)})
	s.ApplyDeploymentCerts("d2", "web")
	web, _ := s.ListCertPoliciesForStack("web")
	if len(web) != 1 || web[0].CommonName != testName {
		t.Errorf("web keeps the reference it still has and drops the other: %+v", web)
	}
	if db, _ := s.ListCertPoliciesForStack("db"); len(db) != 1 {
		t.Errorf("another stack's rows are not touched: %+v", db)
	}

	// no certificate reference left in the stack's secrets.refs.yaml
	s.RecordDeploymentCerts("d3", "web", nil)
	if _, err := s.ApplyDeploymentCerts("d3", "web"); err != nil {
		t.Fatal(err)
	}
	if web, _ := s.ListCertPoliciesForStack("web"); len(web) != 0 {
		t.Errorf("a stack with no reference left has no row: %+v", web)
	}
	if db, _ := s.ListCertPoliciesForStack("db"); len(db) != 1 {
		t.Errorf("another stack's rows are not touched: %+v", db)
	}
}

func TestOldDeploymentCertificatesArePruned(t *testing.T) {
	s := newTestStore(t)
	s.RecordDeploymentCerts("d1", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)})

	if n, err := s.PruneDeploymentCerts(time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("a recent deployment is kept: %d, %v", n, err)
	}
	if n, err := s.PruneDeploymentCerts(time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("an old one is dropped: %d, %v", n, err)
	}
	if got, _ := s.ListDeploymentCerts("d1"); len(got) != 0 {
		t.Errorf("remembered = %+v", got)
	}
}

func TestDeletingAStackDeletesItsCertificates(t *testing.T) {
	s := newTestStore(t)
	newTestStack(t, s, "web")
	newTestStack(t, s, "db")
	for _, id := range []string{"web", "db"} {
		s.RecordDeploymentCerts("dep-"+id, id, []DeploymentCert{deployed(testApp, testName, "c1", t2027)})
	}
	s.ApplyDeploymentCerts("dep-db", "db")
	s.RecordDeploymentCerts("pending-web", "web", []DeploymentCert{deployed(testApp, testName, "c1", t2027)})

	if err := s.DeleteStack("web"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListDeploymentCerts("pending-web"); len(got) != 0 {
		t.Errorf("what a deployment of the stack remembered goes with it: %+v", got)
	}
	if got, _ := s.ListCertPoliciesForStack("db"); len(got) != 1 {
		t.Errorf("another stack keeps its rows: %+v", got)
	}
	if err := s.DeleteStack("db"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListCertPolicies(); len(got) != 0 {
		t.Errorf("policies = %+v", got)
	}
}
