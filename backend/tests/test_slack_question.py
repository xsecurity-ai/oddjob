"""`/oddjob question` posts nothing that can ping the channel. No database."""
from types import SimpleNamespace

from app import slack, slackchat
from app.slackcmd import _cmd_question


async def test_question_and_answer_are_defanged(monkeypatch):
    posted = []

    async def post(token, channel, text, thread_ts=None):
        posted.append(text)
        return SimpleNamespace(ok=True, ts="1.0")

    async def handle(*a):
        return "hi <!channel>"

    monkeypatch.setattr(slack, "post", post)
    monkeypatch.setattr(slackchat, "handle", handle)
    await _cmd_question(None, None, "why <!here>", cfg={"slack.answer_questions": True},
                        bot_token="t", bot_user_id="B", channel_id="C", user_id="U1",
                        response_url="")
    assert len(posted) == 2
    assert not any("<!" in t for t in posted)
    assert "<@U1>" in posted[0]
