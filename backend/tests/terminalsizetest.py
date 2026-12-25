"""PTY size relay, bounded startup state, and validation, with no Ghost."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import proxytunnel, shellhub  # noqa: E402


class TerminalSizeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.hub = shellhub.Hub()
        shellhub._pending_sizes.clear()
        self.sent = []

        async def send(data):
            self.sent.append(data)
        self.send = send
        self.hub.register(1, send, "0.13.5")

    def tearDown(self):
        shellhub._pending_sizes.clear()

    async def test_pending_latest_size_replays_on_pty_attach(self):
        await self.hub.resize(42, 40, 120)
        await self.hub.resize(42, 55, 132)
        self.hub.attach(1, 9, 42)
        self.assertEqual(self.hub.live(42).size, (55, 132))
        await self.hub.replay_size(42)
        self.assertEqual(len(self.sent), 1)
        frame = proxytunnel.decode(self.sent[0])
        self.assertEqual(proxytunnel.decode_resize(frame), (55, 132))
        self.assertIsNone(shellhub._pending_size(42))

    async def test_pending_size_expires_and_close_clears_it(self):
        await self.hub.resize(43, 40, 100)
        self.assertFalse(await self.hub.terminate(43))
        self.assertIsNone(shellhub._pending_size(43))
        await self.hub.resize(123, 55, 100)
        shellhub._pending_sizes[123] = ((55, 100), 0)
        self.assertIsNone(shellhub._pending_size(123))

    async def test_cache_is_bounded(self):
        for sid in range(shellhub.MAX_PENDING_SIZES + 10):
            await self.hub.resize(sid, 40, 80)
        self.assertEqual(len(shellhub._pending_sizes), shellhub.MAX_PENDING_SIZES)
        self.assertIsNone(shellhub._pending_size(0))
        self.assertEqual(shellhub._pending_size(shellhub.MAX_PENDING_SIZES + 9),
                         (40, 80))

    async def test_resize_and_data_remain_separate_on_the_same_stream(self):
        self.hub.attach(1, 12, 90)
        await self.hub.resize(90, 45, 130)
        await self.hub.write(90, b"stty size\r")
        frames = [proxytunnel.decode(b) for b in self.sent]
        self.assertEqual([f.kind for f in frames],
                         [proxytunnel.RESIZE, proxytunnel.DATA])
        self.assertEqual(frames[-1].payload, b"stty size\r")
        self.assertEqual(frames[0].stream, frames[-1].stream)

    async def test_an_older_ghost_is_never_sent_one(self):
        # It would drop the tunnel, and every shell on it.
        for version in ("0.13.4", "dev", None):
            self.hub.register(1, self.send, version)
            self.hub.attach(1, 12, 90)
            await self.hub.resize(90, 45, 130)
            await self.hub.replay_size(90)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    failures = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failures} passed, {failures} failed")
    raise SystemExit(int(not result.wasSuccessful()))
