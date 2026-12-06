// Stacks made of several compose files, and the services a stack's state
// leaves out. Cf. ARCHITECTURE.md, "Plusieurs fichiers compose et services
// ignorés".
package main

import (
	"fmt"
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

// maxComposeFiles bounds how many files one stack can name.
const maxComposeFiles = 10

// splitComposePaths reads the compose file path field: one path, or several
// separated by commas, in the order docker compose receives them.
func splitComposePaths(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizeComposePaths is how the field is stored: no spaces, no empty entry.
// One path comes back as it was, so a stack that already had one is unchanged.
func normalizeComposePaths(s string) string {
	return strings.Join(splitComposePaths(s), ",")
}

// validateComposePaths checks the whole field: at least one path, at most
// maxComposeFiles, no repeats, each one a valid path inside the repository.
func validateComposePaths(s string) error {
	paths := splitComposePaths(s)
	if len(paths) == 0 {
		return fmt.Errorf("compose file path can't be empty")
	}
	if len(paths) > maxComposeFiles {
		return fmt.Errorf("a stack can have at most %d compose files", maxComposeFiles)
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			return fmt.Errorf("compose file %q is listed twice", p)
		}
		seen[p] = true
		if err := validateComposePath(p); err != nil {
			return err
		}
	}
	return nil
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
