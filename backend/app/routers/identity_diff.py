"""Identity-diff authz analyzer — the first slice of feat-05.

Compare the exchanges stored for one target under two identities and
bucket each shared endpoint into same / different / gated. The heavy
lifting (decoding, masking, bucketing) is `app.identitydiff`, which is
pure; this router is the project-scoped read in front of it.

An "identity" here is a capture-source label: a token in
`WebAddress.sources`. The replay route already writes `replay:<who>`, the
proxy writes `proxy`, importers write their tool name — and the
authenticated-capture extension in the Design section of the ticket tags
each identity's traffic with its own label. The analyzer groups on that
label; it adds no table and runs entirely on what is already stored.

**Scope.** Everything is read through `targetshare.in_project`, so a
readonly grant on one engagement never reveals another's traffic — the
same rule the Web view follows.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import identitydiff, trafficcrypto
from ..db import get_session
from ..hosts import normalise_host
from ..models import Project, Target, User, WebAddress
from ..security import get_current_user, visible_project_ids
from ..targetshare import in_project, visible_to

router = APIRouter(prefix="/api/identity-diff", tags=["web"])


def _tokens(sources: str | None) -> list[str]:
    """The comma-separated source labels on a row, trimmed and non-empty.

    One URL is routinely found by several tools, so `sources` is a list —
    see `weburl.merge_sources`. Each element is a candidate identity.
    """
    return [t.strip() for t in (sources or "").split(",") if t.strip()]


def _has_identity(sources: str | None, ident: str) -> bool:
    """True if `ident` is one of the row's source labels, case-folded.

    Exact token membership, not substring: `replay:bob` must not match a
    request for `bob`, and `proxy` must not match `proxyv2`. The SQL
    pre-filter is a loose LIKE; this is the exact check behind it.
    """
    want = ident.strip().lower()
    return any(t.lower() == want for t in _tokens(sources))


async def _target(session: AsyncSession, user: User,
                  project: str, host: str) -> Target:
    """Resolve project+host to a target the caller may see, or 404.

    Visibility first, exactly as the Web view does it: an id that is not
    yours must 404 the same as one that does not exist.
    """
    pr = (await session.execute(
        select(Project).where(Project.code == project.upper()))).scalar_one_or_none()
    vis = await visible_project_ids(session, user)
    if pr is None or (vis is not None and pr.id not in vis):
        raise HTTPException(404, "no such project")
    t = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == normalise_host(host)))).scalar_one_or_none()
    if t is None:
        raise HTTPException(404, f"no target {host!r} in {pr.code}")
    if vis is not None and not await visible_to(session, t, vis):
        raise HTTPException(404, f"no target {host!r} in {pr.code}")
    return t


class IdentityOut(BaseModel):
    """One capture label available on a target, and how much it carries."""
    label: str
    exchanges: int


class IdentitiesOut(BaseModel):
    project_code: str
    host: str
    identities: list[IdentityOut]


@router.get("/identities", response_model=IdentitiesOut)
async def identities(project: str = Query(...), host: str = Query(...),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """The capture labels present on a target, for the two selectors.

    Reads `sources` only — never a response body — so it is cheap to call
    on every target selection. A label with one exchange is still offered:
    whether two identities overlap is the diff's job to report, not this.
    """
    t = await _target(session, user, project, host)
    rows = (await session.execute(
        select(WebAddress.sources).where(WebAddress.target_id == t.id))).all()
    counts: dict[str, int] = {}
    for (sources,) in rows:
        for tok in _tokens(sources):
            counts[tok] = counts.get(tok, 0) + 1
    items = [IdentityOut(label=k, exchanges=v)
             for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    pr = await session.get(Project, t.project_id)
    return IdentitiesOut(project_code=pr.code if pr else project.upper(),
                         host=t.host, identities=items)


class DiffItem(BaseModel):
    method: str
    url: str
    path: str
    status_a: int | None
    status_b: int | None
    #: The exchange each side links to — `GET /api/web/{id}/packet`.
    web_id_a: int
    web_id_b: int
    bucket: str
    note: str


class DiffOut(BaseModel):
    project_code: str
    host: str
    identity_a: str
    identity_b: str
    #: The three buckets. `same` is the one a tester reads first: the
    #: server returned the same object to both identities.
    same: list[DiffItem]
    different: list[DiffItem]
    gated: list[DiffItem]
    #: How many shared endpoints were bucketed, and how many each identity
    #: hit alone — the overlap the buckets were drawn from.
    compared: int
    only_a: int
    only_b: int


def _item(p: identitydiff.DiffPair) -> DiffItem:
    return DiffItem(method=p.method, url=p.url, path=p.path,
                    status_a=p.status_a, status_b=p.status_b,
                    web_id_a=p.web_id_a, web_id_b=p.web_id_b,
                    bucket=p.bucket, note=p.note)


@router.get("", response_model=DiffOut)
async def identity_diff(project: str = Query(...), host: str = Query(...),
                        identity_a: str = Query(..., min_length=1),
                        identity_b: str = Query(..., min_length=1),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Diff a target's captures across two identities.

    Picks each identity's latest exchange per endpoint (keyed on method +
    URL), normalizes the responses (gzip/deflate decode, volatile-token
    masking — see `app.identitydiff`), and buckets every endpoint both
    identities hit.
    """
    if identity_a.strip().lower() == identity_b.strip().lower():
        raise HTTPException(422, "pick two different identities to compare")
    t = await _target(session, user, project, host)

    # Pre-filter in SQL to rows that could carry either label, then confirm
    # exact token membership in Python. The response body is selected here
    # — the diff needs it — but only for this one target's matching rows,
    # never for a listing.
    like_a = f"%{identity_a.strip()}%"
    like_b = f"%{identity_b.strip()}%"
    rows = (await session.execute(
        select(WebAddress.id, WebAddress.method, WebAddress.url,
               WebAddress.url_hash, WebAddress.path, WebAddress.status_code,
               WebAddress.sources, WebAddress.response,
               # The sealed body and how, so a response encrypted at rest can
               # be decrypted for the diff (`app/trafficcrypto.py`). All NULL
               # when no key is set, so this is the same data as before.
               WebAddress.response_enc, WebAddress.enc_alg, WebAddress.enc_key_id)
        .where(WebAddress.target_id == t.id,
               WebAddress.sources.ilike(like_a) | WebAddress.sources.ilike(like_b))
        .order_by(WebAddress.id))).all()

    by_a: dict[tuple[str, str], identitydiff.Capture] = {}
    by_b: dict[tuple[str, str], identitydiff.Capture] = {}
    for (wid, method, url, url_hash, path, status, sources, response,
         response_enc, enc_alg, enc_key_id) in rows:
        try:
            body = trafficcrypto.reveal_columns(
                response, response_enc, enc_alg, enc_key_id)
        except trafficcrypto.WebBodyDecryptError:
            # A response sealed under a key this instance no longer holds:
            # treated as no body for the diff rather than failing the request.
            body = None
        cap = identitydiff.Capture(web_id=wid, method=method or "", url=url,
                                   path=path or "/", status=status,
                                   response=body)
        key = ((method or "").upper(), url_hash)
        # Ordered by id, so the last write wins: the newest exchange is the
        # one a re-test of this identity most recently produced.
        if _has_identity(sources, identity_a):
            by_a[key] = cap
        if _has_identity(sources, identity_b):
            by_b[key] = cap

    res = identitydiff.diff(by_a, by_b)
    pr = await session.get(Project, t.project_id)
    return DiffOut(
        project_code=pr.code if pr else project.upper(), host=t.host,
        identity_a=identity_a, identity_b=identity_b,
        same=[_item(p) for p in res.same],
        different=[_item(p) for p in res.different],
        gated=[_item(p) for p in res.gated],
        compared=res.compared, only_a=res.only_a, only_b=res.only_b)
