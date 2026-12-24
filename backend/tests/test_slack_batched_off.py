"""Nothing more is sent once Slack is switched off mid-export."""
from app import slackcmd


async def test_fallback_stops_when_switched_off(monkeypatch):
    sent, checks = [], iter([False, True])

    async def respond(url, text, **kw):
        sent.append(text)

    async def off():
        return next(checks)

    monkeypatch.setattr(slackcmd, "_respond", respond)
    await slackcmd._respond_batched("u", "lead", ["x" * slackcmd._REPLY_CHARS] * 3, off)
    assert sent == ["lead"]
