"""Keep repository documentation aligned with implemented code and layout."""

import re
from pathlib import Path
from typing import get_args

from agent_release_lab.governance.models import Role


ROOT = Path(__file__).resolve().parents[1]
DOC_FILES = [ROOT / "AGENTS.md", ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def _heading_slugs(path: Path) -> set[str]:
    slugs = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^#{1,6}\s+(.*)$", line)
        if match:
            slug = re.sub(r"[^\w\s-]", "", match.group(1).strip().lower())
            slugs.add(re.sub(r"\s+", "-", slug))
    return slugs


def test_markdown_links_and_anchors_resolve():
    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    broken = []
    for doc in DOC_FILES:
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for target in link_re.findall(line):
                if target.startswith(("http://", "https://")):
                    continue
                path_part, _, anchor = target.partition("#")
                resolved = (doc.parent / path_part).resolve() if path_part else doc
                if not resolved.exists():
                    broken.append(f"{doc.relative_to(ROOT)}:{lineno} -> missing target {target}")
                elif anchor and anchor not in _heading_slugs(resolved):
                    broken.append(f"{doc.relative_to(ROOT)}:{lineno} -> missing anchor #{anchor} in {target}")
    assert not broken, "Fix broken Markdown links:\n" + "\n".join(broken)


def test_governance_api_documents_all_roles():
    text = (ROOT / "docs/GOVERNANCE_API.md").read_text(encoding="utf-8")
    match = re.search(r"Roles are ([^.]+)\.", text)
    assert match, "docs/GOVERNANCE_API.md must include a 'Roles are ...' summary matching governance.models.Role"
    documented = set(re.findall(r"`([a-z_]+)`", match.group(1)))
    expected = set(get_args(Role))
    assert documented == expected, (
        f"Update the 'Roles are ...' list in docs/GOVERNANCE_API.md to match governance.models.Role "
        f"(missing: {sorted(expected - documented)}, extra: {sorted(documented - expected)})"
    )


def test_architecture_layout_paths_exist():
    text = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    block = re.search(r"```text\nagent-release-lab/\n(.*?)```", text, re.DOTALL)
    assert block, "docs/ARCHITECTURE.md must contain the repository layout tree"
    missing = []
    stack: list[Path] = [ROOT]
    for line in block.group(1).splitlines():
        match = re.match(r"^((?:│   |    )*)(?:├── |└── )(\S+)", line)
        if not match:
            continue
        depth = len(match.group(1)) // 4
        entry = match.group(2)
        stack = stack[: depth + 1]
        candidate = stack[-1] / entry.rstrip("/")
        if not candidate.exists():
            missing.append(candidate.relative_to(ROOT).as_posix() + ("/" if entry.endswith("/") else ""))
        if entry.endswith("/"):
            stack.append(candidate)
    assert not missing, (
        "Update the repository layout tree in docs/ARCHITECTURE.md; these documented paths do not exist: "
        + ", ".join(missing)
    )
