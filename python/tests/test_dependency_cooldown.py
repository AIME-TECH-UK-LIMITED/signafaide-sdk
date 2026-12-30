"""New package versions wait 7 days in every place that picks them (R-1666, R-1667)."""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
OWN = [REPO / "python" / "pyproject.toml", REPO / "python-langchain" / "pyproject.toml"]
SAMPLES = sorted(
    path
    for folder in ("examples", "templates")
    for path in (REPO / folder).rglob("pyproject.toml")
    if not {".venv", "node_modules"} & set(path.parts)
)


def _uv_settings(path: Path) -> str:
    """The [tool.uv] table, up to the next table."""
    return re.split(r"(?m)^\[", path.read_text(encoding="utf-8").split("\n[tool.uv]\n", 1)[1])[0]


def test_dependabot_waits_in_every_ecosystem():
    text = (REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    blocks = text.split("- package-ecosystem:")[1:]
    assert blocks
    for block in blocks:
        assert "\n    cooldown:\n      default-days: 7\n" in block, block.splitlines()[0]


@pytest.mark.parametrize("path", OWN + SAMPLES, ids=lambda p: p.parent.name)
def test_uv_waits(path):
    assert '\nexclude-newer = "7 days"\n' in f"\n{_uv_settings(path)}"


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.parent.name)
def test_samples_take_a_new_signafaide_at_once(path):
    assert "\nexclude-newer-package = { signafaide = false }\n" in _uv_settings(path)
