// The certificate policy declared in the compose file, as a service label.
// The counterpart of imagelabels.go for the Certificates panel: a label present
// in the compose file is the source of truth, the page shows the setting locked,
// and removing the label hands it back to the page.
package main

import (
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

// labelCertPolicy is "pinned", "auto" or "propose". A stack's certificates are
// read through its secrets.refs.yaml, not by one service, so the label is the
// stack's: it applies to every certificate the stack reads, whichever service
// carries it. Put it on the service that uses the certificates.
const labelCertPolicy = actions.LabelCertPolicy

// parseCertLabel returns the policy the compose file declares ("" when none
// does, or when what it says cannot be used) and why a label was not used. A
// refused value never fails anything: the deployment already succeeded.
func parseCertLabel(composeYAML string) (policy string, notes []string, err error) {
	var doc struct {
		Services map[string]struct {
			Labels any `yaml:"labels"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeYAML), &doc); err != nil {
		return "", nil, err
	}
	names := make([]string, 0, len(doc.Services))
	for name := range doc.Services {
		names = append(names, name)
	}
	sort.Strings(names)

	declared := map[string][]string{} // value -> the services that say it
	for _, name := range names {
		labels := labelMap(doc.Services[name].Labels)
		keys := make([]string, 0, len(labels))
		for k := range labels {
			if strings.HasPrefix(k, "wharf.cert.") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := labels[k]
			switch {
			case k != labelCertPolicy:
				notes = append(notes, fmt.Sprintf("%s: unknown label", k))
			case v == "pinned" || v == "auto" || v == "propose":
				declared[v] = append(declared[v], name)
			default:
				notes = append(notes, fmt.Sprintf("%s: %q is not pinned, auto or propose", k, v))
			}
		}
	}
	switch len(declared) {
	case 0:
		return "", notes, nil
	case 1:
		for v := range declared {
			return v, notes, nil
		}
	}
	// two services disagree: no way to tell which one the stack means, and
	// guessing would be a policy nobody wrote
	var parts []string
	for _, v := range []string{"pinned", "auto", "propose"} {
		if svcs := declared[v]; len(svcs) > 0 {
			parts = append(parts, fmt.Sprintf("%s on %s", v, strings.Join(svcs, ", ")))
		}
	}
	notes = append(notes, fmt.Sprintf("%s: services disagree (%s), so none is used", labelCertPolicy, strings.Join(parts, "; ")))
	return "", notes, nil
}

// applyCertLabels runs after a successful deployment, once the rows of the
// certificates it read exist: the compose file's policy takes effect for all of
// them, and a stack that no longer declares one gets the setting back.
func (a *app) applyCertLabels(stackID, composeYAML string) {
	policy, notes, err := parseCertLabel(composeYAML)
	if err != nil {
		log.Println("cert policies:", stackID, "parse labels:", err)
		return
	}
	if err := a.store.ApplyCertLabel(stackID, policy, strings.Join(notes, "; ")); err != nil {
		log.Println("cert policies:", stackID, "apply labels:", err)
	}
}
