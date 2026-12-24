"""A fetched asset with NUL bytes must be storable. No database."""
import httpx

from app.assetfetch import fetch


async def test_nul_is_stripped_from_everything_stored():
    body = b'var a="\x00";\n//# sourceMappingURL=a.js.map'
    smap = rb'{"sources":["s\u0000.ts"],"sourcesContent":["x\u0000y"]}'

    def serve(req):
        return httpx.Response(200, content=smap if req.url.path.endswith(".map") else body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        got = await fetch(client, "https://acme.example/a.js", user_agent="t")

    assert len(got.files) == 2
    assert not any("\x00" in path + text for _, path, text in got.files)
