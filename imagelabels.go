// Image update policies declared in the compose file, as service labels.
// Cf. ARCHITECTURE.md, "Mises à jour plus sûres". A label present in the
// compose file is the source of truth for that setting; the UI shows it
// locked, and removing the label hands the setting back to the UI.
package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

const (
	labelPolicy = actions.LabelUpdatePolicy
	labelWindow = actions.LabelUpdateWindow
	labelBlock  = actions.LabelUpdateBlock
)

// serviceLabels is what one service's wharf.update.* labels say. A field is
// empty when its label is absent or its value was refused (the reason is in Notes).
type serviceLabels struct {
	Policy string
	Window string
	Block  string
	Notes  []string
}

// managedKeys lists, for the store, which settings the compose file owns.
func (l serviceLabels) managedKeys() string {
	var keys []string
	if l.Policy != "" {
		keys = append(keys, "policy")
	}
	if l.Window != "" {
		keys = append(keys, "window")
	}
	if l.Block != "" {
		keys = append(keys, "block")
	}
	return strings.Join(keys, ",")
}

func (l serviceLabels) empty() bool {
	return l.Policy == "" && l.Window == "" && l.Block == "" && len(l.Notes) == 0
}

// labelMap reads a service's `labels`, written as a map or as a list of KEY=VALUE.
func labelMap(raw any) map[string]string {
	out := map[string]string{}
	switch v := raw.(type) {
	case map[string]any:
		for k, val := range v {
			out[k] = strings.TrimSpace(fmt.Sprint(val))
		}
	case []any:
		for _, item := range v {
			k, val, _ := strings.Cut(fmt.Sprint(item), "=")
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	return out
}

// parseServiceLabels returns, per service, the wharf.update.* labels of the
// compose file. Services with none are left out. A refused value never fails
// anything: the deployment already succeeded, and a typo in a label must not
// turn that into a failure after the fact. It is reported in Notes instead.
func parseServiceLabels(composeYAML string) (map[string]serviceLabels, error) {
	var doc struct {
		Services map[string]struct {
			Labels any `yaml:"labels"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeYAML), &doc); err != nil {
		return nil, err
	}

	out := map[string]serviceLabels{}
	for name, svc := range doc.Services {
		var l serviceLabels
		labels := labelMap(svc.Labels)

		keys := make([]string, 0, len(labels))
		for k := range labels {
			if strings.HasPrefix(k, "wharf.update.") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)

		for _, k := range keys {
			v := labels[k]
			switch k {
			case labelPolicy:
				if v == "pinned" || v == "auto" || v == "propose" {
					l.Policy = v
				} else {
					l.Notes = append(l.Notes, fmt.Sprintf("%s: %q is not pinned, auto or propose", k, v))
				}
			case labelWindow:
				if _, err := parseUpdateWindow(v); err != nil {
					l.Notes = append(l.Notes, fmt.Sprintf("%s: %v", k, err))
				} else {
					l.Window = strings.Join(strings.Fields(v), " ")
				}
			case labelBlock:
				if v == "never" || v == "worse" {
					l.Block = v
				} else {
					l.Notes = append(l.Notes, fmt.Sprintf("%s: %q is not never or worse", k, v))
				}
			default:
				l.Notes = append(l.Notes, fmt.Sprintf("%s: unknown label", k))
			}
		}
		if !l.empty() {
			out[name] = l
		}
	}
	return out, nil
}
