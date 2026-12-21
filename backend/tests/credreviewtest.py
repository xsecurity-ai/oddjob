"""Standalone synthetic contract tests; no database or provider connections."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from app import credreview, deriveflow
from app.agent.providers import AgentError, Reply
from app.routers import agent


class ReviewTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        origin = "https://test.acme.example"
        login = origin + "/private-example-login"
        self.job = SimpleNamespace(state="done", recording_kind="signin", origin=origin)
        self.doc = {"kind": "signin", "origin": origin, "events": [
            {"kind": "navigation", "url": login},
            {"kind": "page", "url": login, "password_field": True,
             "selectors": ["#example-example-header", "#example-example-password"],
             "title": "PRIVATE-EXAMPLE-TITLE"},
            {"kind": "input", "url": login, "selector": "#example-example-password",
             "input_type": "password", "value": "PRIVATE-EXAMPLE-PASSWORD"},
            {"kind": "input", "url": login, "selector": "#example-example-otp",
             "autocomplete": "one-time-code", "value": "PRIVATE-EXAMPLE-OTP"},
            {"kind": "submit", "url": login},
            {"kind": "http", "url": login, "method": "POST", "status": 303,
             "response_headers": {"Set-Cookie": "PRIVATE-EXAMPLE-COOKIE"},
             "request_body": "PRIVATE-EXAMPLE-REQUEST", "response_body": "PRIVATE-EXAMPLE-RESPONSE"},
            {"kind": "page", "url": login,
             "selectors": ["#example-example-header", "#example-example-detail", "#example-example-signout"],
             "markers": ["#example-example-header", "#example-example-detail", "#example-example-signout"]},
        ]}
        self.refs = [{"navigation": 0}, {"fill": 2, "name": "account.password"},
                     {"human": 3}, {"submit": 4}, {"check": 6, "marker_index": 2}]
        self.open = self.enterContext(patch.object(credreview.recordertrace, "open_document",
                                                  return_value=self.doc))
        self.resolve = self.enterContext(patch.object(agent, "_resolve", AsyncMock(return_value=(
            "local", "", "example-model", "site", "http://provider.example/v1", {},
        ))))
        self.chat = self.enterContext(patch.object(credreview.providers, "openai_chat", AsyncMock()))

    def reply(self, steps):
        self.chat.return_value = Reply(text=json.dumps({"steps": steps}))

    async def test_projection_and_response(self):
        self.reply(self.refs)
        result = await credreview.review(None, None, self.job)
        self.assertEqual(self.refs, result["steps"])
        self.assertIn("check 6", result["summary"])
        _, _, _, messages, tools, _, rounds = self.chat.call_args.args
        self.assertEqual(([], 0), (tools, rounds))
        self.assertEqual("http://provider.example/v1", self.chat.call_args.kwargs["base_url"])
        self.assertEqual(1, len(messages))
        message = messages[0]["content"]
        for raw in ("PRIVATE-EXAMPLE", "example-example", "test.acme.example", "private-example"):
            self.assertNotIn(raw, message)
            self.assertNotIn(raw, json.dumps(result))
        http = json.loads(message)["events"][5]
        self.assertEqual({"index": 5, "kind": "http", "same_origin": True,
                          "page_index": 0, "method": "POST", "status": 303}, http)

    async def test_same_page_review_can_choose_among_new_markers(self):
        self.reply(self.refs)
        result = await credreview.review(None, None, self.job)
        message = self.chat.call_args.args[3][0]["content"]
        before, after = (json.loads(message)["events"][i] for i in (1, 6))
        self.assertEqual(before["page_index"], after["page_index"])
        self.assertEqual(after["markers"], [
            {"marker_index": 0, "marker_role": "other", "new_marker": False},
            {"marker_index": 1, "marker_role": "other", "new_marker": True},
            {"marker_index": 2, "marker_role": "sign-out", "new_marker": True},
        ])
        self.assertIn({"check": 6, "marker_index": 1}, after["refs"])
        self.assertNotIn({"check": 6, "marker_index": 0}, after["refs"])
        flow, _ = deriveflow.flow_from_trace(self.doc, result["steps"], origin=self.job.origin)
        self.assertEqual("#example-example-signout", flow["steps"][-1]["selector"])
        self.assertEqual(flow["steps"][-2], {"kind": "wait", "ms": 1200})
        self.assertEqual(1, sum(step["kind"] == "goto" for step in flow["steps"]))
        refs = self.refs[:-1] + [{"page": 6, "marker_index": 1}]
        flow, _ = deriveflow.flow_from_trace(self.doc, refs, origin=self.job.origin)
        self.assertEqual("#example-example-detail", flow["steps"][-1]["selector"])
        self.assertEqual("goto", flow["steps"][-2]["kind"])

    def test_derivation_enforces_marker_index_grammar(self):
        for bad_step in ({"check": 6, "marker_index": True},
                         {"check": 6, "marker_index": -1}, {"check": 6, "marker_index": 3},
                         {"check": 6, "marker_index": 2.0}, {"check": 6, "marker_index": "2"},
                         {"check": 6, "marker_index": None}, {"submit": 4, "marker_index": 0},
                         {"check": 6, "marker_index": 2, "selector": None},
                         {"page": 6, "marker_index": 2, "marker": ""}):
            with self.subTest(step=bad_step), self.assertRaisesRegex(deriveflow.DeriveError, "marker_index"):
                deriveflow.flow_from_trace(self.doc, [self.refs[0], bad_step], origin=self.job.origin)

    async def test_unoffered_steps_are_rejected(self):
        for bad_step in ({"check": 6, "selector": "PRIVATE-EXAMPLE-ANSWER"},
                         {"check": 6, "candidate": 0}, {"check": 5, "marker_index": 2},
                         {"check": True, "marker_index": 2}, {"check": 6, "marker_index": 0},
                         {"check": 6, "marker_index": True}, {"check": 6, "marker_index": 2.0},
                         {"check": 6, "marker_index": 3}, {"check": 6},
                         {"fill": 3, "name": "account.password"}):
            with self.subTest(step=bad_step):
                self.reply(self.refs[:-1] + [bad_step])
                with self.assertRaises(HTTPException) as caught:
                    await credreview.review(None, None, self.job)
                self.assertEqual(502, caught.exception.status_code)
                self.assertNotIn("PRIVATE-EXAMPLE", caught.exception.detail)

    async def test_signup_rejected_before_provider_resolution(self):
        self.job.recording_kind = "signup"
        with self.assertRaises(HTTPException) as caught:
            await credreview.review(None, None, self.job)
        self.assertEqual(409, caught.exception.status_code)
        self.open.assert_not_called()
        self.resolve.assert_not_awaited()
        self.chat.assert_not_awaited()

    async def test_provider_errors_are_safe(self):
        self.chat.side_effect = AgentError("PRIVATE-EXAMPLE-PROVIDER-RESPONSE")
        with self.assertRaises(HTTPException) as caught:
            await credreview.review(None, None, self.job)
        self.assertEqual(503, caught.exception.status_code)
        self.assertNotIn("PRIVATE-EXAMPLE", caught.exception.detail)
        self.resolve.return_value = ("anthropic", "", "example-model", "site", None, {})
        with self.assertRaises(HTTPException) as caught:
            await credreview.review(None, None, self.job)
        self.assertEqual(503, caught.exception.status_code)
        self.chat.assert_awaited_once()

    async def test_no_evidence_is_distinct_from_provider_failure(self):
        self.reply([])
        with self.assertRaises(HTTPException) as caught:
            await credreview.review(None, None, self.job)
        self.assertEqual(422, caught.exception.status_code)
        self.assertEqual("Review could not identify a sign-in sequence from this trace.", caught.exception.detail)
        self.chat.return_value.stop_reason = "length"
        with self.assertRaises(HTTPException) as caught:
            await credreview.review(None, None, self.job)
        self.assertEqual(502, caught.exception.status_code)


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    failures = len(result.errors) + len(result.failures)
    print(f"{result.testsRun - failures} passed, {failures} failed")
    raise SystemExit(int(not result.wasSuccessful()))
