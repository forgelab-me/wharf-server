package actions

import (
	"strings"
	"testing"
)

// The repository address is an argument of git: one that reads as an option
// would let whoever creates a stack run a program on the controller.
func TestValidateRepo(t *testing.T) {
	for _, ok := range []string{
		"git@github.com:org/repo.git", "https://git.example.org/org/repo.git", "ssh://git@example.org:2222/repo", "/srv/git/repo.git",
	} {
		if err := ValidateRepo(ok); err != nil {
			t.Errorf("%q should be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "-x", "--upload-pack=x", "https://example.org/a\nb", "a\x00b", strings.Repeat("a", 2049),
	} {
		if err := ValidateRepo(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}
