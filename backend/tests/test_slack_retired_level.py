"""A stored "quality" level round-trips as `validated_only`."""
from types import SimpleNamespace

from app.routers import settings


async def test_a_stored_quality_level_is_read_as_validated_only():
    class Session:
        async def execute(self, stmt):
            row = SimpleNamespace(key="slack.verbosity", value="quality")
            return SimpleNamespace(scalars=lambda: [row])

    assert (await settings.load_all(Session()))["slack.verbosity"] == "validated_only"
