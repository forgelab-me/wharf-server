#!/usr/bin/env python3
"""
release.py - publie une version : changelog, commit, tag, release GitHub, déclenchement des builds.

Flux (voir README.md) :
  1. vérifie : bonne branche, arbre propre, à jour avec origin, CI verte, tag libre
  2. calcule la version (bump auto d'après les commits, ou explicite)
  3. transforme "## [Unreleased]" de CHANGELOG.md en "## [X.Y.Z] - date" (et recrée un Unreleased vide)
  4. commit "chore(release): vX.Y.Z", tag annoté, push atomique
  5. crée la release GitHub (texte = la section du changelog)
  6. lance les workflows de build/publication sur le tag (workflow_dispatch)

Bibliothèque standard uniquement. Les réglages viennent des options ou des variables RELEASE_* (action.yml).
--dry-run n'écrit, ne commite et ne pousse rien.
"""
import argparse
import datetime as dt
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

Version = Tuple[int, int, int]


class ReleaseError(Exception):
    """Erreur attendue, message destiné à l'utilisateur."""


# --------------------------------------------------------------------------- commits

CC_RE = re.compile(r"^(?P<type>[A-Za-z]+)(?:\((?P<scope>[^)\n]+)\))?(?P<bang>!)?:\s+(?P<desc>\S.*)$")
BREAKING_RE = re.compile(r"^BREAKING[ -]CHANGE:", re.M)
MINOR_TYPES = {"feat"}
PATCH_TYPES = {"fix", "security", "perf", "refactor", "revert", "deps"}
SECTION_OF = {"feat": "Added", "fix": "Fixed", "security": "Security", "perf": "Changed",
              "refactor": "Changed", "revert": "Changed", "deps": "Changed"}


@dataclass
class Commit:
    sha: str
    author: str
    subject: str
    body: str
    type: Optional[str]
    scope: Optional[str]
    desc: str
    breaking: bool

    @property
    def is_release(self) -> bool:
        return self.type == "chore" and self.scope == "release"


def parse_commit(sha: str, author: str, subject: str, body: str) -> Commit:
    m = CC_RE.match(subject)
    return Commit(
        sha=sha, author=author, subject=subject, body=body,
        type=m.group("type").lower() if m else None,
        scope=m.group("scope") if m else None,
        desc=m.group("desc") if m else subject,
        breaking=bool(m and m.group("bang")) or bool(BREAKING_RE.search(body)),
    )


def suggest_bump(commits: List[Commit], current: Version) -> Tuple[str, str]:
    """Retourne (patch|minor|major|none, raison)."""
    if any(c.breaking for c in commits):
        return ("minor" if current[0] == 0 else "major"), "changement incompatible (!/BREAKING CHANGE)"
    if any(c.type in MINOR_TYPES for c in commits):
        n = sum(c.type in MINOR_TYPES for c in commits)
        return "minor", f"{n} feat"
    if any(c.type in PATCH_TYPES for c in commits):
        n = sum(c.type in PATCH_TYPES for c in commits)
        return "patch", f"{n} fix/security/perf/refactor/deps"
    return "none", "aucun commit feat/fix/security/perf/refactor/deps"


# --------------------------------------------------------------------------- versions

def fmt(v: Version) -> str:
    return ".".join(map(str, v))


def next_version(cur: Version, kind: str) -> Version:
    major, minor, patch = cur
    return {"major": (major + 1, 0, 0), "minor": (major, minor + 1, 0), "patch": (major, minor, patch + 1)}[kind]


def tag_version(tag: str, prefix: str) -> Optional[Version]:
    m = re.fullmatch(re.escape(prefix) + r"(\d+)\.(\d+)\.(\d+)", tag)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


# --------------------------------------------------------------------------- changelog

UNRELEASED_RE = re.compile(r"^##\s+\[?unreleased\]?\s*$", re.I)
H2_RE = re.compile(r"^##\s")
LINKDEF_RE = re.compile(r"^\[[^\]]+\]:\s*\S+")
H3_RE = re.compile(r"^###\s")
FENCE_RE = re.compile(r"^\s*(```|~~~)")


def _has_content(lines: List[str]) -> bool:
    text = re.sub(r"<!--.*?-->", "", "\n".join(lines), flags=re.S)
    return any(l.strip() and not re.match(r"^#{3,}\s", l) for l in text.split("\n"))


def locate_unreleased(lines: List[str]) -> Tuple[int, int]:
    start = next((i for i, l in enumerate(lines) if UNRELEASED_RE.match(l)), None)
    if start is None:
        raise ReleaseError("CHANGELOG.md n'a pas de section '## [Unreleased]'. Ajoutez-la sous l'introduction, "
                           "puis notez-y vos changements.")
    in_fence, end = False, len(lines)
    for j in range(start + 1, len(lines)):
        if FENCE_RE.match(lines[j]):
            in_fence = not in_fence
        if not in_fence and (H2_RE.match(lines[j]) or LINKDEF_RE.match(lines[j])):
            end = j
            break
    return start, end


def _drop_empty_subsections(lines: List[str]) -> List[str]:
    pre, sections = [], []
    for l in lines:
        if H3_RE.match(l):
            sections.append([l, []])
        elif sections:
            sections[-1][1].append(l)
        else:
            pre.append(l)
    out = pre[:]
    for head, content in sections:
        if _has_content(content):
            out.append(head)
            out.extend(content)
    return out


def _strip_blank_edges(lines: List[str]) -> List[str]:
    a, b = 0, len(lines)
    while a < b and not lines[a].strip():
        a += 1
    while b > a and not lines[b - 1].strip():
        b -= 1
    return lines[a:b]


def _update_links(lines: List[str], version: str, new_tag: str, old_tag: Optional[str]) -> None:
    for i, l in enumerate(lines):
        m = re.match(r"^\[Unreleased\]:\s*(\S+)\s*$", l, re.I)
        if not m:
            continue
        mm = re.match(r"^(.*/compare/)(.+?)\.\.\.(\S+)$", m.group(1))
        if mm:
            base = mm.group(1)
            lines[i] = f"[Unreleased]: {base}{new_tag}...{mm.group(3)}"
            lines.insert(i + 1, f"[{version}]: {base}{old_tag}...{new_tag}" if old_tag
                         else f"[{version}]: {base.replace('/compare/', '/releases/tag/')}{new_tag}")
        return


def read_unreleased(text: str) -> List[str]:
    lines = text.replace("\r\n", "\n").split("\n")
    start, end = locate_unreleased(lines)
    return lines[start + 1:end]


def release_changelog(text: str, version: str, date: str, new_tag: str, old_tag: Optional[str]) -> Tuple[str, str]:
    """Retourne (nouveau texte du fichier, notes de release)."""
    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").split("\n")
    start, end = locate_unreleased(lines)
    body = lines[start + 1:end]
    if not _has_content(body):
        raise ReleaseError("La section '## [Unreleased]' de CHANGELOG.md est vide : notez d'abord vos changements "
                           "(ou demandez un brouillon avec /changelog).")
    body = _strip_blank_edges(_drop_empty_subsections(body))
    new = lines[:start + 1] + ["", f"## [{version}] - {date}", ""] + body + [""] + lines[end:]
    _update_links(new, version, new_tag, old_tag)
    out = "\n".join(new)
    if not out.endswith("\n"):
        out += "\n"
    return out.replace("\n", eol), "\n".join(body) + "\n"


# --------------------------------------------------------------------------- git / gh

class Ctx:
    def __init__(self, cwd: str, env: dict, git_name: str, git_email: str):
        self.cwd = cwd
        self.env = dict(env)
        for k, v in (("NAME", git_name), ("EMAIL", git_email)):
            self.env[f"GIT_AUTHOR_{k}"] = v
            self.env[f"GIT_COMMITTER_{k}"] = v

    def git(self, *args: str, check: bool = True) -> str:
        r = subprocess.run(["git", *args], cwd=self.cwd, env=self.env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        if check and r.returncode != 0:
            raise ReleaseError(f"git {' '.join(args)} a échoué : {(r.stderr or r.stdout).strip()}")
        return r.stdout.strip()

    def git_ok(self, *args: str) -> bool:
        return subprocess.run(["git", *args], cwd=self.cwd, env=self.env, capture_output=True).returncode == 0

    def gh(self, *args: str, check: bool = True) -> str:
        try:
            r = subprocess.run(["gh", *args], cwd=self.cwd, env=self.env, capture_output=True, text=True,
                               encoding="utf-8", errors="replace")
        except FileNotFoundError:
            raise ReleaseError("la commande `gh` est introuvable")
        if check and r.returncode != 0:
            raise ReleaseError(f"gh {' '.join(args)} a échoué : {(r.stderr or r.stdout).strip()}")
        return r.stdout.strip()


def latest_tag(ctx: Ctx, prefix: str) -> Tuple[Optional[str], Version]:
    best: Tuple[Optional[str], Version] = (None, (0, 0, 0))
    for t in ctx.git("tag", "--list").splitlines():
        v = tag_version(t.strip(), prefix)
        if v and (best[0] is None or v > best[1]):
            best = (t.strip(), v)
    return best


def commits_since(ctx: Ctx, tag: Optional[str]) -> List[Commit]:
    rng = [f"{tag}..HEAD"] if tag else []
    raw = ctx.git("log", *rng, "--no-merges", "--format=%H%x1f%an%x1f%s%x1f%b%x1e")
    out = []
    for rec in raw.split("\x1e"):
        rec = rec.strip("\n")
        if not rec.strip():
            continue
        sha, author, subject, body = (rec.split("\x1f") + ["", "", "", ""])[:4]
        out.append(parse_commit(sha.strip(), author, subject, body))
    return out


def ci_state(ctx: Ctx, repo: str, sha: str, run_id: str) -> Tuple[str, str]:
    """('ok'|'pending'|'failed'|'none', détail) pour le commit, sans compter ce run."""
    pending, failed, total = [], [], 0
    out = ctx.gh("api", f"repos/{repo}/commits/{sha}/check-runs?per_page=100", "--paginate",
                 "--jq", r'.check_runs[] | [.name, .status, (.conclusion // ""), (.details_url // "")] | @tsv')
    for line in out.splitlines():
        name, status, conclusion, url = (line.split("\t") + ["", "", "", ""])[:4]
        if run_id and f"/actions/runs/{run_id}/" in url:
            continue
        total += 1
        if status != "completed":
            pending.append(name)
        elif conclusion not in ("success", "skipped", "neutral"):
            failed.append(f"{name} ({conclusion})")
    st = ctx.gh("api", f"repos/{repo}/commits/{sha}/status", "--jq", r'[.total_count, .state] | @tsv', check=False)
    if st:
        count, _, state = st.partition("\t")
        if count.strip().isdigit() and int(count) > 0:
            total += 1
            if state == "pending":
                pending.append("commit status")
            elif state != "success":
                failed.append(f"commit status ({state})")
    if failed:
        return "failed", ", ".join(failed)
    if pending:
        return "pending", ", ".join(pending)
    return ("ok", f"{total} vérification(s)") if total else ("none", "aucune vérification sur ce commit")


# --------------------------------------------------------------------------- orchestration

def truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "y", "on")


def parse_args(argv, env):
    e = env.get
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bump", default=e("RELEASE_BUMP") or "auto", choices=["auto", "patch", "minor", "major"])
    p.add_argument("--version", default=e("RELEASE_VERSION") or "", help="version explicite, ex. 1.4.0 (prioritaire)")
    p.add_argument("--changelog", default=e("RELEASE_CHANGELOG") or "CHANGELOG.md")
    p.add_argument("--tag-prefix", default=e("RELEASE_TAG_PREFIX") if e("RELEASE_TAG_PREFIX") is not None else "v")
    p.add_argument("--branch", default=e("RELEASE_BRANCH") or "")
    p.add_argument("--dry-run", action="store_true", default=truthy(e("RELEASE_DRY_RUN", "false")))
    p.add_argument("--ci-check", default=e("RELEASE_CI_CHECK") or "required", choices=["required", "warn", "skip"])
    p.add_argument("--create-release", default=truthy(e("RELEASE_CREATE_RELEASE", "true")),
                   action=argparse.BooleanOptionalAction)
    p.add_argument("--dispatch", default=e("RELEASE_DISPATCH") or "", help="workflows à lancer sur le tag, séparés par , ou saut de ligne")
    p.add_argument("--bump-command", default=e("RELEASE_BUMP_COMMAND") or "",
                   help="commande shell exécutée avant le commit, avec $VERSION et $TAG ; les fichiers modifiés sont inclus")
    p.add_argument("--date", default=e("RELEASE_DATE") or "")
    p.add_argument("--git-name", default=e("RELEASE_GIT_NAME") or "github-actions[bot]")
    p.add_argument("--git-email", default=e("RELEASE_GIT_EMAIL") or "41898282+github-actions[bot]@users.noreply.github.com")
    p.add_argument("--skip-github", action="store_true", help="aucun appel à gh (tests locaux)")
    p.add_argument("--repo-dir", default=".")
    return p.parse_args(argv)


def run(args, env) -> int:
    ctx = Ctx(os.path.abspath(args.repo_dir), env, args.git_name, args.git_email)
    warnings: List[str] = []
    github = not args.skip_github
    repo, run_id = env.get("GITHUB_REPOSITORY", ""), env.get("GITHUB_RUN_ID", "")

    # 1. garde-fous git
    if ctx.git("rev-parse", "--is-inside-work-tree", check=False) != "true":
        raise ReleaseError(f"{ctx.cwd} n'est pas un dépôt git")
    branch = ctx.git("rev-parse", "--abbrev-ref", "HEAD")
    if branch == "HEAD":
        raise ReleaseError("HEAD est détaché : lancez la release depuis la branche par défaut")
    if args.branch and branch != args.branch:
        raise ReleaseError(f"Lancée depuis '{branch}' : une release se fait depuis '{args.branch}' "
                           f"(choisissez cette branche dans « Use workflow from »).")
    ctx.git("fetch", "--quiet", "--tags", "origin")
    if ctx.git("status", "--porcelain", "--untracked-files=no"):
        raise ReleaseError("L'arbre de travail a des modifications non commitées.")
    head = ctx.git("rev-parse", "HEAD")
    remote_head = ctx.git("rev-parse", f"origin/{branch}", check=False)
    if not remote_head:
        raise ReleaseError(f"origin/{branch} est introuvable")
    if head != remote_head:
        ahead, behind = ctx.git("rev-list", "--left-right", "--count", f"HEAD...origin/{branch}").split()
        raise ReleaseError(f"'{branch}' n'est pas à jour avec origin ({ahead} commit(s) en avance, {behind} en retard) : "
                           "quelqu'un a poussé pendant ce temps, relancez.")

    # 2. dernier tag, commits, version
    old_tag, cur = latest_tag(ctx, args.tag_prefix)
    if old_tag and not ctx.git_ok("merge-base", "--is-ancestor", old_tag, "HEAD"):
        raise ReleaseError(f"Le tag {old_tag} n'est pas un ancêtre de HEAD : historique inattendu.")
    commits = [c for c in commits_since(ctx, old_tag) if not c.is_release]
    if not commits:
        raise ReleaseError(f"Aucun commit depuis {old_tag or 'le début'} : rien à publier.")
    suggestion, why = suggest_bump(commits, cur)
    unconventional = [c for c in commits if not c.type]
    if unconventional:
        warnings.append(f"{len(unconventional)} commit(s) sans préfixe feat:/fix:/security: — ils ne comptent pas "
                        "pour la version suggérée.")

    if args.version:
        m = re.fullmatch(r"(?:" + re.escape(args.tag_prefix) + r")?(\d+)\.(\d+)\.(\d+)", args.version.strip())
        if not m:
            raise ReleaseError(f"Version explicite invalide : '{args.version}' (attendu : 1.4.0)")
        new_v: Version = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if new_v <= cur:
            raise ReleaseError(f"La version {fmt(new_v)} doit être supérieure à la dernière ({fmt(cur)}).")
        how = "explicite"
    elif args.bump == "auto":
        if suggestion == "none":
            raise ReleaseError(f"Bump 'auto' impossible : {why}. Choisissez patch, minor ou major.")
        new_v, how = next_version(cur, suggestion), f"auto ({suggestion} : {why})"
    else:
        new_v, how = next_version(cur, args.bump), f"{args.bump} choisi"
        if suggestion != "none" and suggestion != args.bump:
            warnings.append(f"Les commits suggèrent '{suggestion}' ({why}) ; vous avez choisi '{args.bump}'.")
    version, tag = fmt(new_v), f"{args.tag_prefix}{fmt(new_v)}"
    if ctx.git("rev-parse", "-q", "--verify", f"refs/tags/{tag}", check=False):
        raise ReleaseError(f"Le tag {tag} existe déjà.")

    # 3. changelog
    cl_path = os.path.join(ctx.cwd, args.changelog)
    if not os.path.isfile(cl_path):
        raise ReleaseError(f"{args.changelog} est introuvable.")
    with open(cl_path, encoding="utf-8", newline="") as f:
        old_text = f.read()
    date = args.date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    new_text, notes = release_changelog(old_text, version, date, tag, old_tag)

    # 4. CI
    ci_line = "non vérifiée"
    if github and args.ci_check != "skip":
        if not repo:
            warnings.append("GITHUB_REPOSITORY absent : CI non vérifiée.")
        else:
            state, detail = ci_state(ctx, repo, head, run_id)
            ci_line = f"{state} — {detail}"
            if state in ("failed", "pending"):
                msg = f"CI {'en échec' if state == 'failed' else 'encore en cours'} sur {head[:7]} : {detail}."
                if args.ci_check == "required" and not args.dry_run:
                    raise ReleaseError(msg + " Attendez une CI verte, ou relancez avec ci-check=warn.")
                warnings.append(msg + (" (bloquerait une vraie release)" if args.ci_check == "required" else ""))
            elif state == "none":
                warnings.append("Aucune CI n'a tourné sur ce commit : rien ne garantit qu'il est sain.")

    # 5. plan
    plan = render_plan(old_tag, tag, how, commits, args, ci_line, warnings, notes)
    print(plan)
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(plan + "\n")
    if args.dry_run:
        print("\nSimulation : rien n'a été écrit, commité ni poussé.")
        set_outputs(env, version, tag, "")
        return 0

    # 6. exécution
    notes_file = os.path.join(env.get("RUNNER_TEMP") or ctx.cwd, "release-notes.md") if args.create_release else ""
    start_sha = head
    try:
        with open(cl_path, "w", encoding="utf-8", newline="") as f:
            f.write(new_text)
        if args.bump_command:
            r = subprocess.run(args.bump_command, shell=True, cwd=ctx.cwd,
                               env={**ctx.env, "VERSION": version, "TAG": tag})
            if r.returncode != 0:
                raise ReleaseError(f"La commande de bump a échoué (code {r.returncode}).")
        ctx.git("add", "-A")
        ctx.git("commit", "--quiet", "-m", f"chore(release): {tag}")
        ctx.git("tag", "-a", tag, "-m", tag)
        ctx.git("push", "--atomic", "origin", f"HEAD:refs/heads/{branch}", f"refs/tags/{tag}")
    except ReleaseError:
        ctx.git("tag", "-d", tag, check=False)
        ctx.git("reset", "--hard", start_sha, check=False)
        raise
    print(f"\nPoussé : {branch} + {tag}")

    if github and args.create_release:
        with open(notes_file, "w", encoding="utf-8") as f:
            f.write(notes)
        try:
            ctx.gh("release", "create", tag, "--title", tag, "--notes-file", notes_file, "--verify-tag")
        except ReleaseError as e:
            raise ReleaseError(f"Le tag {tag} est poussé mais la release GitHub n'a pas pu être créée : {e}. "
                               f"Créez-la à la main (gh release create {tag}).")
        print(f"Release GitHub {tag} créée.")
    if github:
        for wf in [w.strip() for w in re.split(r"[,\n]", args.dispatch) if w.strip()]:
            try:
                ctx.gh("workflow", "run", wf, "--ref", tag)
            except ReleaseError as e:
                raise ReleaseError(f"Le tag {tag} est poussé mais {wf} n'a pas pu être lancé : {e}. "
                                   f"Relancez-le : gh workflow run {wf} --ref {tag}")
            print(f"Workflow {wf} lancé sur {tag}.")
    set_outputs(env, version, tag, notes_file)
    return 0


def render_plan(old_tag, tag, how, commits, args, ci_line, warnings, notes) -> str:
    groups = {}
    skipped = 0
    for c in commits:
        sec = ("Breaking" if c.breaking else None) or SECTION_OF.get(c.type or "")
        if sec:
            groups.setdefault(sec, []).append(c)
        elif c.type:
            skipped += 1
        else:
            groups.setdefault("Sans préfixe", []).append(c)
    out = [f"## {'Simulation de ' if args.dry_run else ''}release {tag}", "",
           f"- Version précédente : `{old_tag or 'aucune'}` → **`{tag}`** — bump {how}",
           f"- Commits depuis : {len(commits)}", f"- CI : {ci_line}", f"- Changelog : `{args.changelog}`"]
    if args.dispatch.strip():
        out.append(f"- Workflows lancés après le tag : {args.dispatch.strip().replace(chr(10), ', ')}")
    if args.bump_command:
        out.append(f"- Commande de bump : `{args.bump_command}`")
    out.append(f"- Release GitHub : {'oui' if args.create_release else 'non (gérée par vos workflows)'}")
    for w in warnings:
        out.append(f"- ⚠️ {w}")
    out += ["", "### Commits"]
    for sec in ("Breaking", "Security", "Added", "Changed", "Fixed", "Sans préfixe"):
        for c in groups.get(sec, []):
            out.append(f"- **{sec}** {c.sha[:7]} {c.subject}")
    if skipped:
        out.append(f"- _{skipped} commit(s) docs/test/ci/chore/build, hors changelog_")
    out += ["", "### Texte de la release", "", notes.rstrip(), ""]
    return "\n".join(out)


def set_outputs(env, version, tag, notes_file) -> None:
    path = env.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"version={version}\ntag={tag}\nnotes-file={notes_file}\n")


def main(argv=None, env=None) -> int:
    env = dict(os.environ if env is None else env)
    try:
        return run(parse_args(argv, env), env)
    except ReleaseError as e:
        print(f"::error::{e}" if env.get("GITHUB_ACTIONS") else f"ERREUR : {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
