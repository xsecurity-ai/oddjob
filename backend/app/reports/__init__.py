"""The report store: packs, revisions, attachments, lint, export.

A report here is authored Markdown the operator writes, backed by a
versioned pack of authoring rules, with its attachments stored under content
addressing, and exported as a zip whose layout a customer can navigate.

**What used to be here.** A generator that read the findings straight out of
the database, wrote one fixed set of sections, optionally handed the prose
to an LLM (`agentic.py`), and rendered PDF and DOCX with reportlab and
python-docx (`template.py`, `render.py`). That produced a document nobody
edited, in a layout nobody chose, and the export was the only artifact --
so a correction meant regenerating all of it. It is retired; the tables it
wrote survive on existing installs and `legacy.py` still reads them.

Kept importable as a package with no side effects: importing any submodule
must not pull in a table, a key or a modelling pass.
"""
from . import blobs, lint, packs, zipbundle  # noqa: F401

__all__ = ["blobs", "lint", "packs", "zipbundle"]
