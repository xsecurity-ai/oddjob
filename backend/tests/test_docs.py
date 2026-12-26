"""Every documentation page has the current table of contents and working links."""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("docs_toc", ROOT / "scripts/docs_toc.py")
docs_toc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(docs_toc)


def test_tables_and_links():
    assert docs_toc.problems() == []


def test_check_notices_drift_and_a_broken_link(tmp_path, monkeypatch):
    monkeypatch.setattr(docs_toc, "ROOT", tmp_path)
    monkeypatch.setattr(docs_toc, "PAGES", {"G": [("README.md", "A"), ("docs/b.md", "B")]})
    monkeypatch.setattr(docs_toc, "LINKS_ONLY", [])
    (tmp_path / "docs").mkdir()
    a, b = tmp_path / "README.md", tmp_path / "docs/b.md"
    a.write_text("# A\n\n" + docs_toc.toc("README.md") + "\n\n[b](docs/b.md#two-words)\n")
    b.write_text("# B\n\n" + docs_toc.toc("docs/b.md") + "\n\n## Two words\n")
    assert docs_toc.problems() == []

    b.write_text(b.read_text().replace("## Two words", "## Renamed"))
    assert docs_toc.problems() == ["README.md: docs/b.md#two-words has no such heading"]

    a.write_text(a.read_text().replace("[B](docs/b.md)", "[B](docs/c.md)"))
    assert any("out of date" in p for p in docs_toc.problems())
    assert any("docs/c.md does not exist" in p for p in docs_toc.problems())

    (tmp_path / "docs/new.md").write_text("# New\n")
    assert "docs/new.md: not listed in PAGES" in docs_toc.problems()
