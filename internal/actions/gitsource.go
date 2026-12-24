package actions

// What may be written as the source of a Git stack. All three values are
// handed, unquoted, to programs: the repository and the branch to `git
// ls-remote` on the controller and `git clone` on the agent, the paths to the
// agent's file reads and `docker compose -f`. So they are checked here rather
// than trusted to a form or a request.

import (
	"fmt"
	"strings"
)

// ValidateRepo refuses what git would not take as a repository address. A
// leading "-" matters most: git reads it as an option, and some options name a
// program to run.
func ValidateRepo(repo string) error {
	switch {
	case repo == "":
		return fmt.Errorf("repository can't be empty")
	case len(repo) > 2048:
		return fmt.Errorf("repository address is too long (2048 characters at most)")
	case strings.HasPrefix(repo, "-"):
		return fmt.Errorf(`invalid repository: it can't start with "-"`)
	}
	for _, c := range repo {
		if c < ' ' || c == 0x7f {
			return fmt.Errorf("invalid repository: it can't contain control characters")
		}
	}
	return nil
}

// ValidateGitSource checks the two parts of a Git stack's source that live
// inside its repository. It is deliberately a strict subset of what Git and the
// filesystem accept: anything it refuses would not have worked at deploy time
// either. Callers pass the values already trimmed.
func ValidateGitSource(branch, composePaths string) error {
	if err := validateBranchName(branch); err != nil {
		return err
	}
	return ValidateComposePaths(composePaths)
}

// validateBranchName applies git-check-ref-format's rules for a branch, plus a
// leading "-" (an option, to the git commands that receive it) and a length cap.
func validateBranchName(b string) error {
	bad := func(why string) error { return fmt.Errorf("invalid branch name %q: %s", b, why) }
	switch {
	case b == "":
		return fmt.Errorf("branch can't be empty")
	case len(b) > 255:
		return fmt.Errorf("branch name is too long (255 characters at most)")
	case b == "@":
		return bad(`"@" alone is not a valid name`)
	case strings.HasPrefix(b, "-"):
		return bad(`it can't start with "-"`)
	case strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || strings.Contains(b, "//"):
		return bad(`no leading, trailing or doubled "/"`)
	case strings.HasSuffix(b, "."):
		return bad(`it can't end with "."`)
	case strings.Contains(b, ".."):
		return bad(`it can't contain ".."`)
	case strings.Contains(b, "@{"):
		return bad(`it can't contain "@{"`)
	}
	for _, c := range b {
		if c <= ' ' || c == 0x7f || strings.ContainsRune(`~^:?*[\`, c) {
			return bad("it can't contain spaces, control characters or any of ~ ^ : ? * [ \\")
		}
	}
	for _, part := range strings.Split(b, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return bad(`no part between "/" can start with "." or end with ".lock"`)
		}
	}
	return nil
}

// MaxComposeFiles bounds how many files one stack can name.
const MaxComposeFiles = 10

// SplitComposePaths reads the compose file path field: one path, or several
// separated by commas, in the order docker compose receives them.
func SplitComposePaths(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NormalizeComposePaths is how the field is stored: no spaces, no empty entry.
// One path comes back as it was, so a stack that already had one is unchanged.
func NormalizeComposePaths(s string) string {
	return strings.Join(SplitComposePaths(s), ",")
}

// ValidateComposePaths checks the whole field: at least one path, at most
// MaxComposeFiles, no repeats, each one a valid path inside the repository.
func ValidateComposePaths(s string) error {
	paths := SplitComposePaths(s)
	if len(paths) == 0 {
		return fmt.Errorf("compose file path can't be empty")
	}
	if len(paths) > MaxComposeFiles {
		return fmt.Errorf("a stack can have at most %d compose files", MaxComposeFiles)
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

// validateComposePath requires a path inside the repository: relative, with
// no ".." part, naming a file.
func validateComposePath(p string) error {
	bad := func(why string) error { return fmt.Errorf("invalid compose file path %q: %s", p, why) }
	switch {
	case p == "":
		return fmt.Errorf("compose file path can't be empty")
	case p == ".":
		return bad("it must name a file")
	case len(p) > 1024:
		return fmt.Errorf("compose file path is too long (1024 characters at most)")
	case strings.HasPrefix(p, "/"):
		return bad("it must be relative to the repository root")
	case strings.HasPrefix(p, "-"):
		return bad(`it can't start with "-"`)
	case strings.HasSuffix(p, "/"):
		return bad("it must name a file, not a directory")
	case strings.Contains(p, "//"):
		return bad(`no doubled "/"`)
	}
	for _, c := range p {
		if c < ' ' || c == 0x7f || c == '\\' {
			return bad(`it can't contain control characters or "\"; use "/" between folders`)
		}
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return bad(`it can't leave the repository (no ".." part)`)
		}
	}
	return nil
}
