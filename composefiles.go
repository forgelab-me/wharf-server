// Stacks made of several compose files, and the services a stack's state
// leaves out. Cf. ARCHITECTURE.md, "Plusieurs fichiers compose et services
// ignorés".
package main

import (
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// minAgentForComposeFiles is the first agent that passes every compose file to
// docker compose. An older one would deploy the first file alone, silently.
const minAgentForComposeFiles = "0.14.0"

func agentTooOldForComposeFiles(agentVersion string) bool {
	return agentVersion == "" || semverLess(agentVersion, minAgentForComposeFiles)
}

func agentTooOldForComposeFilesMessage(agentVersion string) string {
	if agentVersion == "" {
		agentVersion = "an unknown version"
	}
	return "this stack has several compose files, which need agent " + minAgentForComposeFiles +
		" or later (this host runs " + agentVersion + "): update the agent, then deploy again"
}

// labelIgnore is the service label that leaves a service out of its stack's state.
const labelIgnore = "wharf.ignore"

// ignoredServices lists the services of a compose file carrying
// `wharf.ignore: state`, sorted. Any other value is not an ignore: nothing
// else is defined yet, and an unknown one must not hide a service by accident.
func ignoredServices(composeYAML string) ([]string, error) {
	var doc struct {
		Services map[string]struct {
			Labels any `yaml:"labels"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeYAML), &doc); err != nil {
		return nil, err
	}
	var out []string
	for name, svc := range doc.Services {
		if labelMap(svc.Labels)[labelIgnore] == "state" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// serviceSet reads the stored comma-joined list.
func serviceSet(joined string) map[string]bool {
	set := map[string]bool{}
	for _, s := range strings.Split(joined, ",") {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	return set
}
