"""A fence line with an info string is content, not the closing fence."""
from app.reports.drafting import hold_sections


def test_info_string_does_not_close_a_fence():
    draft = "## Reproduction\n```\n```python\n## not a heading\n```\n## Summary\nok"
    kept, held = hold_sections(draft, ["Reproduction"])
    assert "## not a heading" in held["reproduction"]
    assert kept == "## Summary\nok"
