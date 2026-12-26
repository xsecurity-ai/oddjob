"""Source code repositories in an engagement. The rules are in app/repos/."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, targetshare
from ..db import get_session
from ..hosts import InvalidHost, validate_host
from ..models import (
    ROLE_ORDER,
    Credential,
    KnownSoftware,
    Project,
    Repository,
    RepositoryDependency,
    RepositoryLead,
    RepositoryLink,
    RepositoryPull,
    RepositoryScan,
    Target,
    User,
    Vuln,
)
from ..repos import creds, paths, service, urls
from ..repos.work import worker
from ..scopegate import index_for
from ..security import effective_role, get_current_user, require_project


class _QuietRoute(APIRoute):
    """A body that fails validation is described without being repeated.

    FastAPI's 422 quotes the offending `input`, which for these routes can
    be a token pasted into the wrong field, straight into a log or a
    screenshot.
    """

    def get_route_handler(self):
        inner = super().get_route_handler()

        async def handler(request: Request):
            try:
                return await inner(request)
            except RequestValidationError as e:
                raise HTTPException(422, "; ".join(
                    f"{'.'.join(str(x) for x in err['loc'][1:]) or 'body'}: {err['msg']}"
                    for err in e.errors())[:600]) from None
        return handler


router = APIRouter(prefix="/api/repositories", tags=["repositories"],
                   route_class=_QuietRoute)

Access = Literal["public", "client_provided", "credential_found", "exposed_git"]
Tool = Literal["semgrep", "trufflehog", "osv"]
#: Who will read the answer; see `service.source_refusal`. Stated by the
#: caller, as the MCP server does: it is how an honest client says that a
#: model is on the other end, and not a permission.
Audience = Literal["person", "agent", "mcp"]


# --------------------------------------------------------------- shapes
class CredIn(BaseModel):
    """How to read it. Write-only: no response carries `secret` back."""
    model_config = ConfigDict(extra="forbid")
    kind: Literal["token", "deploy_key"]
    username: str | None = Field(None, max_length=255, pattern=r"^[^\s:]*$")
    secret: SecretStr | None = Field(None, max_length=20_000)
    #: A credential already stored in this project, used by reference.
    credential_id: int | None = None
    ssh_host_key: str | None = Field(None, max_length=2000)


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=1000)
    access: Access = "public"


class RepoIn(CheckIn):
    visibility: Literal["unknown", "public", "private", "internal"] = "unknown"
    notes: str | None = Field(None, max_length=20_000)
    ref: str | None = Field(None, max_length=255)
    credential: CredIn | None = None
    found_by_vuln_id: int | None = None
    #: "I confirm the engagement is authorized to read this repository."
    confirm_authorized: bool = False


class RepoEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    #: Where it moved to. A person's to change, like `credential`.
    url: str | None = Field(None, max_length=1000)
    visibility: Literal["unknown", "public", "private", "internal"] | None = None
    notes: str | None = Field(None, max_length=20_000)
    ref: str | None = Field(None, max_length=255)
    #: Sent as null to forget the stored one.
    credential: CredIn | None = None


class PullIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    #: auto: a Ghost when one is online, else this server.
    via: Literal["auto", "ghost", "server"] = "auto"
    agent_id: int | None = None
    ref: str | None = Field(None, max_length=255)
    full_history: bool = False
    then_scan: list[Tool] = Field(default_factory=list, max_length=3)


class ScanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: list[Tool] = Field(min_length=1, max_length=3)
    changed_only: bool = False
    #: trufflehog: earlier commits as well as the current files.
    history: bool = True


class LinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: int | None = None
    software_id: int | None = None
    #: A target by name, for a person typing one.
    host: str | None = Field(None, max_length=255)


class LeadIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["link", "queue", "dismiss", "reset"]
    target_id: int | None = None


class RepoOut(BaseModel):
    id: int
    project_code: str
    provider: str
    url: str
    owner: str | None
    name: str
    visibility: str
    default_branch: str | None
    access: str
    notes: str | None
    found_by_vuln_id: int | None
    authorized_basis: str | None
    authorized_by: str | None
    authorized_at: datetime | None
    credential: str | None
    credential_id: int | None
    ref: str | None
    full_history: bool
    status: str
    status_detail: str | None
    commit: str | None
    committed_at: datetime | None
    commits: int | None
    size_bytes: int
    file_count: int
    skipped: dict[str, int]
    pulled_at: datetime | None
    target_id: int | None
    created_by: str | None
    created_at: datetime
    findings: int = 0


# -------------------------------------------------------------- helpers
def _person(request: Request, what: str) -> None:
    """Refuse a key or the assistant: some answers have to be somebody's."""
    from ..toolrun import IN_TOOL
    if getattr(request.state, "api_key_name", None) is not None or \
            audit.current_actor() != "ui" or IN_TOOL.get():
        raise HTTPException(403, f"{what} needs a signed-in person in Oddjob; an "
                                 f"API key or the assistant cannot do it")


async def _load(session: AsyncSession, user: User, repo_id: int,
                minimum: str = "readonly") -> tuple[Repository, Project]:
    repo = await session.get(Repository, repo_id)
    role = await effective_role(session, user, repo.project_id) if repo else None
    if repo is None or role is None:
        raise HTTPException(404, "repository not found")
    if ROLE_ORDER[role] < ROLE_ORDER[minimum]:
        raise HTTPException(403, f"{minimum} access is required for this")
    return repo, await session.get(Project, repo.project_id)


def _out(r: Repository, code: str, findings: int = 0) -> RepoOut:
    own = {k: getattr(r, k) for k in RepoOut.model_fields
           if k not in ("project_code", "credential", "skipped", "findings")}
    return RepoOut(**own, project_code=code, credential=r.cred_kind,
                   skipped=json.loads(r.skipped or "{}"), findings=findings)


def _label(r: Repository) -> str:
    """owner/name for a prompt: one line, plain characters."""
    return "".join(c if c.isalnum() or c in "._/-" else "-"
                   for c in "/".join(x for x in (r.owner, r.name) if x))[:120]


def _parse(url: str, access: str) -> urls.Location:
    try:
        return urls.parse(url, access)
    except urls.BadLocation as e:
        raise HTTPException(422, str(e)) from None


def _ref(ref: str | None) -> str | None:
    try:
        return urls.check_ref(ref)
    except urls.BadLocation as e:
        raise HTTPException(422, str(e)) from None


async def _credential(request: Request, session: AsyncSession, repo: Repository,
                      c: CredIn | None) -> None:
    """Set or forget the way in. Needs `repo.id`. A person decides which
    server a credential is for, so nobody else may."""
    _person(request, "setting a repository's credential")
    creds.forget(repo)
    if c is None:
        return
    scheme = urls.parse(repo.url, repo.access).scheme
    if repo.access == "exposed_git":
        raise HTTPException(422, "an exposed .git directory is read without a credential")
    if (c.kind == "deploy_key") != (scheme == "ssh"):
        raise HTTPException(422, "a deploy key needs an ssh address and a token "
                                 "needs an https one")
    value = c.secret.get_secret_value().strip() if c.secret else ""
    if bool(value) == (c.credential_id is not None):
        raise HTTPException(422, "send either a secret or a stored credential")
    creds.bind(repo)
    if c.credential_id is not None:
        row = await session.get(Credential, c.credential_id)
        if row is None or row.project_id != repo.project_id:
            raise HTTPException(404, "no such credential in this project")
        repo.credential_id = row.id
    else:
        if c.kind == "deploy_key" and "PRIVATE KEY-----" not in value:
            raise HTTPException(422, "that is not a private key")
        if c.kind == "token" and any(ord(x) < 33 for x in value):
            raise HTTPException(422, "a token has no spaces or line breaks")
        creds.seal(repo, value + ("\n" if c.kind == "deploy_key" else ""))
    repo.cred_kind = c.kind
    repo.cred_username = (c.username or "").strip() or None
    repo.ssh_host_key = (c.ssh_host_key or "").strip() or None


async def _ghosts(session: AsyncSession, pr: Project) -> list[dict]:
    return [{"id": a.id, "name": a.name, "address": service.seen_as(a)}
            for a in await service.ghosts(session, pr.id)]


async def _commit(session: AsyncSession) -> None:
    try:
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise HTTPException(409, "this repository is already in the project") from e


def _refused(e: service.Refused) -> HTTPException:
    return HTTPException(e.status, str(e))


# --------------------------------------------------------------- records
@router.get("", response_model=list[RepoOut])
async def list_repositories(target_id: int | None = None, software_id: int | None = None,
                            pr: Project = Depends(require_project("readonly")),
                            session: AsyncSession = Depends(get_session)):
    """The project's repositories, or those linked to one target or record."""
    q = select(Repository).where(Repository.project_id == pr.id)
    if target_id is not None:
        q = q.where(or_(Repository.target_id == target_id, Repository.id.in_(
            select(RepositoryLink.repository_id).where(
                RepositoryLink.target_id == target_id))))
    if software_id is not None:
        q = q.where(Repository.id.in_(select(RepositoryLink.repository_id).where(
            RepositoryLink.software_id == software_id)))
    rows = (await session.execute(q.order_by(Repository.name, Repository.id))).scalars().all()
    counts = dict((await session.execute(
        select(Vuln.repository_id, func.count(Vuln.id))
        .where(Vuln.repository_id.in_([r.id for r in rows]))
        .group_by(Vuln.repository_id))).all()) if rows else {}
    return [_out(r, pr.code, counts.get(r.id, 0)) for r in rows]


@router.post("/check")
async def check_repository(body: CheckIn, pr: Project = Depends(require_project("user")),
                           session: AsyncSession = Depends(get_session)):
    """What adding this address would mean. Stores and fetches nothing."""
    loc = _parse(body.url, body.access)
    st = await service.standing(session, pr, loc)
    have = await session.scalar(select(Repository.id).where(
        Repository.project_id == pr.id, Repository.url_key == loc.key))
    return {"provider": loc.provider, "url": loc.url, "owner": loc.owner,
            "name": loc.name, "scheme": loc.scheme, "host": loc.host,
            "in_scope": st.ok, "confirmable": st.confirmable, "why": st.why,
            "existing_id": have, "ghosts": await _ghosts(session, pr),
            "server_can_fetch": loc.scheme == "https" and body.access != "exposed_git"}


async def _authorize(request: Request, session: AsyncSession, pr: Project,
                     repo: Repository, st: service.Standing, confirmed: bool,
                     user: User) -> None:
    if st.ok:
        service.confirm(repo, st.basis, user.username)
    elif confirmed:
        _person(request, "confirming that a repository is authorized")
        if not st.confirmable:
            raise HTTPException(403, st.why)
        service.confirm(repo, "confirmed", user.username)
        await audit.record(session, "ui", "repository.authorize", user=user,
                           project_code=pr.code,
                           detail=f"{user.username} confirmed that repository {repo.id} "
                                  f"({repo.url}) is authorized for this engagement")


@router.post("", response_model=RepoOut, status_code=201)
async def add_repository(body: RepoIn, request: Request,
                         pr: Project = Depends(require_project("user")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Record a repository. Fetches nothing.

    One that is neither in scope nor confirmed is still recorded, so a lead
    is not lost, and stays unreadable until a person confirms it.
    """
    loc = _parse(body.url, body.access)
    st = await service.standing(session, pr, loc)
    if not st.ok and not st.confirmable:
        raise HTTPException(403, st.why)
    if body.found_by_vuln_id is not None:
        v = await session.get(Vuln, body.found_by_vuln_id)
        if v is None or pr.id not in await targetshare.projects_of(session, v.target_id):
            raise HTTPException(404, "no such finding in this project")
    repo = Repository(
        project_id=pr.id, provider=loc.provider, url=loc.url, url_key=loc.key,
        owner=loc.owner, name=loc.name, visibility=body.visibility,
        access=body.access, notes=body.notes, ref=_ref(body.ref),
        found_by_vuln_id=body.found_by_vuln_id, created_by=user.username)
    session.add(repo)
    try:
        await session.flush()
    except IntegrityError as e:
        await session.rollback()
        raise HTTPException(409, "this repository is already in the project") from e
    if body.credential is not None:
        await _credential(request, session, repo, body.credential)
    await _authorize(request, session, pr, repo, st, body.confirm_authorized, user)
    await audit.record(session, audit.current_actor(), "repository.add", user=user,
                       project_code=pr.code,
                       detail=f"added repository {repo.id} ({repo.url}), access: "
                              f"{repo.access}, authorized: "
                              f"{repo.authorized_basis or 'not yet'}, credential: "
                              f"{repo.cred_kind or 'none'}")
    await _commit(session)
    await service.changed(pr.code)
    return _out(repo, pr.code)


@router.post("/upload", response_model=RepoOut, status_code=201)
async def upload_repository(request: Request, file: UploadFile = File(...),
                            name: Annotated[str, Form(max_length=200)] = "",
                            confirm_authorized: Annotated[bool, Form()] = False,
                            repository_id: Annotated[int | None, Form()] = None,
                            then_scan: Annotated[str, Form(max_length=64)] = "",
                            pr: Project = Depends(require_project("user")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """A zip or tar of the source instead of an address. Naming
    `repository_id` replaces the copy of one uploaded before."""
    _person(request, "uploading source code")
    tools = tuple(x for x in then_scan.split(",") if x)
    if any(x not in service.SCANNERS for x in tools):
        raise HTTPException(422, "unknown scanner")
    lim = await service.limits(session)
    if why := await service.quota_refusal(session, lim):
        raise HTTPException(507, why)
    if repository_id is not None:
        repo, own = await _load(session, user, repository_id, "user")
        if own.id != pr.id or repo.provider != "upload":
            raise HTTPException(409, "only an uploaded repository can be updated this way")
        if await service.live_pull(session, repo.id):
            raise HTTPException(409, "this repository is still being read")
    else:
        if not confirm_authorized:
            raise HTTPException(422, "confirm that this source code is authorized "
                                     "for the engagement")
        label = " ".join("".join(c for c in name if c.isprintable()).split())[:200]
        if not label:
            raise HTTPException(422, "name: a name is required")
        repo = Repository(project_id=pr.id, provider="upload", url="", name=label,
                          url_key="upload", access="client_provided",
                          visibility="private", created_by=user.username)
        # One upload is one repository; the name need not be unique.
        repo.url_key = urls.upload_key()
        session.add(repo)
        await session.flush()
        service.confirm(repo, "confirmed", user.username)
    pull = RepositoryPull(repository_id=repo.id, via="upload", status="fetching",
                          source=user.username[:255], requested_by=user.username,
                          then_scan=",".join(tools) or None)
    session.add(pull)
    await session.flush()
    dest = paths.incoming() / f"{pull.id}.archive"
    size = 0
    try:
        with open(dest, "xb") as fh:
            while buf := await file.read(1024 * 1024):
                size += len(buf)
                if size > lim["max_bytes"]:
                    raise HTTPException(413, f"the archive is over the "
                                             f"{lim['max_bytes'] >> 20} MB limit")
                await asyncio.to_thread(fh.write, buf)
        if not size:
            raise HTTPException(422, "the uploaded file is empty")
        pull.status, repo.status = "received", "queued"
        await audit.record(session, "ui", "repository.upload", user=user,
                           project_code=pr.code,
                           detail=f"uploaded {size} bytes of source as repository "
                                  f"{repo.id} ({repo.name})")
        await session.commit()
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    worker.wake()
    await service.changed(pr.code)
    return _out(repo, pr.code)


@router.get("/{repo_id}")
async def get_repository(repo_id: int, user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """One repository, with its pulls, scans and links."""
    repo, pr = await _load(session, user, repo_id)
    n = await session.scalar(select(func.count(Vuln.id)).where(
        Vuln.repository_id == repo.id))
    pulls = (await session.execute(select(RepositoryPull).where(
        RepositoryPull.repository_id == repo.id)
        .order_by(RepositoryPull.id.desc()).limit(20))).scalars().all()
    scans = (await session.execute(select(RepositoryScan).where(
        RepositoryScan.repository_id == repo.id)
        .order_by(RepositoryScan.id.desc()).limit(40))).scalars().all()
    links = (await session.execute(
        select(RepositoryLink, Target.host, KnownSoftware.name)
        .outerjoin(Target, Target.id == RepositoryLink.target_id)
        .outerjoin(KnownSoftware, KnownSoftware.id == RepositoryLink.software_id)
        .where(RepositoryLink.repository_id == repo.id)
        .order_by(RepositoryLink.id))).all()
    leads = dict((await session.execute(
        select(RepositoryLead.kind, func.count()).where(
            RepositoryLead.repository_id == repo.id,
            RepositoryLead.state != "dismissed")
        .group_by(RepositoryLead.kind))).all())
    deps = await session.scalar(select(func.count(RepositoryDependency.id)).where(
        RepositoryDependency.repository_id == repo.id))
    why = await service.refusal(session, pr, repo)
    st = None
    if why and repo.provider != "upload":
        st = await service.standing(session, pr, urls.parse(repo.url, repo.access))

    def row(x, *drop: str) -> dict:
        return {c.key: getattr(x, c.key) for c in x.__table__.columns
                if c.key not in ("repository_id", *drop)}
    return {
        **_out(repo, pr.code, n or 0).model_dump(),
        "web_url": f"https://{urls.parse(repo.url).host}{urls.parse(repo.url).path}"
        if repo.provider in ("github", "gitlab", "bitbucket") else None,
        "refusal": why, "confirmable": bool(st and st.confirmable),
        "pulls": [row(p) for p in pulls], "scans": [row(s) for s in scans],
        "links": [{"id": ln.id, "target_id": ln.target_id, "host": host,
                   "software_id": ln.software_id, "software": sw}
                  for ln, host, sw in links],
        "leads": leads, "dependencies": deps or 0,
        "ghosts": await _ghosts(session, pr),
        "source_model": await service.source_model(session, pr),
        "scanned_automatically": pr.auto_repo_scan,
    }


@router.get("/{repo_id}/map")
async def read_map(repo_id: int, user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """What is known of the code without reading its files."""
    repo, _ = await _load(session, user, repo_id)
    return await service.code_map(session, repo)


class TestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: int


@router.post("/{repo_id}/test", status_code=201)
async def test_from_source(repo_id: int, body: TestIn,
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Open an agentic session on a linked host that reads this repository.

    An ordinary session in every other way: the standing order must be on, the
    host in scope and its scans over, it waits for approval, and everything it
    sends goes through a Ghost.
    """
    from ..agent import sessions
    repo, pr = await _load(session, user, repo_id, "user")
    if why := (await service.source_refusal(session, "agent", pr)
               or await service.refusal(session, pr, repo)):
        raise HTTPException(403, why)
    if not repo.snapshot:
        raise HTTPException(409, "pull this repository first")
    linked = await session.scalar(select(RepositoryLink.id).where(
        RepositoryLink.repository_id == repo.id,
        RepositoryLink.target_id == body.target_id))
    target = await session.get(Target, body.target_id) if linked else None
    if target is None or target.kind != "host" or \
            pr.id not in await targetshare.projects_of(session, target.id):
        raise HTTPException(409, "link this repository to the host that runs it first")
    rid, code, host, label = repo.id, pr.code, target.host, _label(repo)
    try:
        made = await sessions.start_by_hand(session, pr, target, user,
                                            repo=(rid, label))
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    await audit.record(session, audit.current_actor(), "agentic.start", user=user,
                       project_code=code,
                       detail=f"session {made} on {host} from repository {rid}")
    await session.commit()
    return {"session_id": made, "host": host}


async def _move(request: Request, session: AsyncSession, pr: Project,
                repo: Repository, url: str, user: User) -> None:
    """Point the record at another address. It is authorized afresh, and a
    credential does not follow it to another host."""
    _person(request, "changing a repository's address")
    if repo.provider == "upload":
        raise HTTPException(422, "an uploaded repository has no address")
    loc = _parse(url, repo.access)
    if loc.url == repo.url:
        return
    if await service.live_pull(session, repo.id):
        raise HTTPException(409, "this repository is still being read")
    st = await service.standing(session, pr, loc)
    if not st.ok and not st.confirmable:
        raise HTTPException(403, st.why)
    if loc.key != repo.url_key:
        repo.authorized_basis = repo.authorized_by = repo.authorized_at = None
        await _authorize(request, session, pr, repo, st, False, user)
    repo.provider, repo.url, repo.url_key = loc.provider, loc.url, loc.key
    repo.owner, repo.name = loc.owner, loc.name
    if repo.cred_kind and repo.cred_host != loc.origin:
        creds.forget(repo)


@router.patch("/{repo_id}", response_model=RepoOut)
async def edit_repository(repo_id: int, body: RepoEdit, request: Request,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    repo, pr = await _load(session, user, repo_id, "user")
    sent = body.model_fields_set
    if body.url is not None:
        await _move(request, session, pr, repo, body.url, user)
    if body.visibility is not None:
        repo.visibility = body.visibility
    if "notes" in sent:
        repo.notes = body.notes
    if "ref" in sent:
        repo.ref = _ref(body.ref)
    if "credential" in sent:
        if repo.provider == "upload":
            raise HTTPException(422, "an uploaded repository is not fetched")
        await _credential(request, session, repo, body.credential)
    await audit.record(session, audit.current_actor(), "repository.edit", user=user,
                       project_code=pr.code,
                       detail=f"edited repository {repo.id}: {', '.join(sorted(sent))}")
    await _commit(session)
    await service.changed(pr.code)
    return _out(repo, pr.code)


@router.post("/{repo_id}/authorize", response_model=RepoOut)
async def authorize_repository(repo_id: int, request: Request,
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)):
    """Record that a person confirms this repository may be read."""
    repo, pr = await _load(session, user, repo_id, "user")
    _person(request, "confirming that a repository is authorized")
    if repo.provider == "upload":
        raise HTTPException(409, "it was confirmed when it was uploaded")
    st = await service.standing(session, pr, urls.parse(repo.url, repo.access))
    await _authorize(request, session, pr, repo, st, True, user)
    await session.commit()
    await service.changed(pr.code)
    return _out(repo, pr.code)


@router.delete("/{repo_id}")
async def delete_repository(repo_id: int, confirm: str = Query(
                                "", description="must equal the repository's name"),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """Delete the record, the copy and its history. Two steps: without
    `confirm` it answers 428 and says what would go. Findings are kept."""
    repo, pr = await _load(session, user, repo_id, "user")
    n = await session.scalar(select(func.count(Vuln.id)).where(
        Vuln.repository_id == repo.id)) or 0
    what = (f"the copy ({repo.file_count} files, {repo.size_bytes / 1048576:.1f} MB), "
            f"its pull and scan history, suggestions, dependencies, links"
            + (" and the stored credential" if repo.cred_sealed else ""))
    if confirm.strip() != repo.name:
        raise HTTPException(428, f"deleting {repo.name} removes {what}. Its {n} "
                                 f"findings are kept. Repeat with confirm={repo.name} "
                                 f"to proceed.")
    rid, name = repo.id, repo.name
    where = await service.delete(session, repo)
    await audit.record(session, audit.current_actor(), "repository.delete", user=user,
                       project_code=pr.code,
                       detail=f"deleted repository {rid} ({name}): {what}; {n} findings kept")
    await session.commit()
    await asyncio.to_thread(paths.remove, where)
    await service.changed(pr.code)
    return {"deleted": rid, "findings_kept": n}


# ---------------------------------------------------------- pull and scan
@router.post("/{repo_id}/pull", status_code=202)
async def pull_repository(repo_id: int, body: PullIn, request: Request,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Fetch it, shallow unless `full_history`. Read-only at the provider."""
    repo, pr = await _load(session, user, repo_id, "user")
    if repo.access == "exposed_git":
        _person(request, "pulling an exposed .git directory")
    try:
        pull = await service.request_pull(
            session, pr, repo, user=user, source=audit.current_actor(),
            via=body.via, agent_id=body.agent_id,
            ref=body.ref if "ref" in body.model_fields_set else None,
            full_history=body.full_history, then_scan=tuple(body.then_scan))
    except service.Refused as e:
        raise _refused(e) from None
    except urls.BadLocation as e:
        raise HTTPException(422, str(e)) from None
    await session.commit()
    worker.wake()
    await service.changed(pr.code)
    return {"id": pull.id, "via": pull.via, "source": pull.source,
            "source_ip": pull.source_ip, "task_id": pull.task_id,
            "status": pull.status}


@router.post("/{repo_id}/scan", status_code=202)
async def scan_repository(repo_id: int, body: ScanIn,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Run scanners over the pulled copy. Nothing is cloned again."""
    repo, pr = await _load(session, user, repo_id, "user")
    if not repo.snapshot:
        raise HTTPException(409, "pull this repository first")
    if why := await service.refusal(session, pr, repo):
        raise HTTPException(403, why)
    out = [await service.queue_scan(
        session, repo, t, by=user.username, changed_only=body.changed_only,
        history=body.history and t == "trufflehog") for t in dict.fromkeys(body.tools)]
    await audit.record(session, audit.current_actor(), "repository.scan", user=user,
                       project_code=pr.code,
                       detail=f"{', '.join(body.tools)} on repository {repo.id} "
                              f"at {repo.commit}")
    await session.commit()
    worker.wake()
    await service.changed(pr.code)
    return {"scans": [{"id": s.id, "tool": s.tool, "status": s.status} for s in out]}


# ------------------------------------------------------------ the files
#
# Contributor and up: source code carries credentials, and a reader's view
# of a finding is redacted for that reason.
async def _files(session: AsyncSession, user: User, repo_id: int,
                 audience: str) -> Repository:
    repo, pr = await _load(session, user, repo_id, "user")
    if why := (await service.source_refusal(session, audience, pr)
               or await service.refusal(session, pr, repo)):
        raise HTTPException(403, why)
    return repo


async def _read(fn, *args, **kw):
    try:
        return await asyncio.to_thread(fn, *args, **kw)
    except paths.Gone as e:
        raise HTTPException(404, str(e)) from None
    except OSError:
        raise HTTPException(404, "that file could not be read") from None


@router.get("/{repo_id}/files")
async def list_files(repo_id: int, path: str = Query("", max_length=1000),
                     audience: Audience = "person",
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """One directory of the pulled copy."""
    return await _read(paths.listing, await _files(session, user, repo_id, audience), path)


@router.get("/{repo_id}/file")
async def read_file(repo_id: int, path: str = Query(max_length=1000),
                    start: int = Query(1, ge=1), count: int = Query(2000, ge=1, le=5000),
                    audience: Audience = "person",
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Lines of one text file."""
    repo = await _files(session, user, repo_id, audience)
    out = await _read(paths.read, repo, path, start, count)
    rows = (await session.execute(select(
        Vuln.id, Vuln.line_number, Vuln.title, Vuln.severity).where(
        Vuln.repository_id == repo.id, Vuln.file_path == path,
        Vuln.repo_commit == repo.commit))).all()
    return {**out, "web_url": urls.web_link(repo.provider, repo.url, repo.commit, path),
            "findings": [{"id": i, "line": n, "title": t, "severity": s}
                         for i, n, t, s in rows]}


@router.get("/{repo_id}/search")
async def search_files(repo_id: int, q: str = Query(min_length=2, max_length=200),
                       path: str = Query("", max_length=1000),
                       limit: int = Query(200, ge=1, le=500),
                       audience: Audience = "person",
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Fixed text, in file names and contents. Not a pattern."""
    return await _read(paths.search, await _files(session, user, repo_id, audience), q,
                       under=path, limit=limit)


@router.get("/{repo_id}/findings")
async def list_findings(repo_id: int, limit: int = Query(500, ge=1, le=2000),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    repo, _ = await _load(session, user, repo_id)
    rows = (await session.execute(select(Vuln).where(Vuln.repository_id == repo.id)
                                  .order_by(Vuln.id.desc()).limit(limit))).scalars()
    return [{k: getattr(v, k) for k in (
        "id", "title", "severity", "status", "triage", "scanner", "file_path",
        "line_number", "repo_commit", "triage_commit", "recheck_commit",
        "first_seen_at", "last_seen_at")} for v in rows]


@router.get("/{repo_id}/dependencies")
async def list_dependencies(repo_id: int, limit: int = Query(5000, ge=1, le=20000),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    repo, _ = await _load(session, user, repo_id)
    rows = (await session.execute(select(RepositoryDependency).where(
        RepositoryDependency.repository_id == repo.id)
        .order_by(RepositoryDependency.name, RepositoryDependency.version)
        .limit(limit))).scalars()
    return [{"id": d.id, "ecosystem": d.ecosystem, "name": d.name, "version": d.version,
             "file_path": d.file_path,
             "advisories": json.loads(d.advisories) if d.advisories else None}
            for d in rows]


# ---------------------------------------------------------- suggestions
@router.get("/{repo_id}/leads")
async def list_leads(repo_id: int, kind: Literal["route", "host", "spec"] | None = None,
                     limit: int = Query(5000, ge=1, le=5000),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """What the code says it serves and talks to. Suggestions only."""
    repo, pr = await _load(session, user, repo_id)
    q = select(RepositoryLead).where(RepositoryLead.repository_id == repo.id)
    if kind:
        q = q.where(RepositoryLead.kind == kind)
    rows = (await session.execute(q.order_by(
        RepositoryLead.kind, RepositoryLead.value).limit(limit))).scalars().all()
    idx = await index_for(session, pr.id)
    hosts = {r.value for r in rows if r.kind == "host"}
    known = dict((await session.execute(select(Target.host, Target.id).where(
        targetshare.in_project(pr.id), Target.host.in_(hosts)))).all()) if hosts else {}

    def scope(r: RepositoryLead) -> str | None:
        if r.kind != "host":
            return None
        ruling = idx.check(r.value)
        return "in" if idx.defined and ruling.allowed else "out"
    return [{"id": r.id, "kind": r.kind, "value": r.value, "detail": r.detail,
             "file_path": r.file_path, "line_number": r.line_number,
             "state": r.state, "target_id": r.target_id or known.get(r.value),
             "scope": scope(r), "decided_by": r.decided_by} for r in rows]


@router.post("/{repo_id}/leads/{lead_id}")
async def decide_lead(repo_id: int, lead_id: int, body: LeadIn,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Link a suggestion to a target that exists, queue it, or dismiss it.

    Queued means "worth testing", for a person or the assistant to pick up.
    It creates no target and starts nothing, whatever the scope says.
    """
    repo, pr = await _load(session, user, repo_id, "user")
    r = await session.get(RepositoryLead, lead_id)
    if r is None or r.repository_id != repo.id:
        raise HTTPException(404, "no such suggestion")
    if body.action == "link":
        tid = body.target_id
        if tid is None and r.kind == "host":
            try:
                host = validate_host(r.value)
            except InvalidHost:
                host = r.value
            tid = await session.scalar(select(Target.id).where(
                targetshare.in_project(pr.id), Target.host == host).limit(1))
        if tid is None:
            raise HTTPException(409, "there is no target for it in this project; add "
                                     "the target first, or name one")
        await _link(session, repo, pr, user, target_id=tid)
        r.state, r.target_id = "linked", tid
    else:
        r.state = {"queue": "queued", "dismiss": "dismissed", "reset": "new"}[body.action]
        r.target_id = None
    r.decided_by = user.username
    await session.commit()
    await service.changed(pr.code)
    return {"id": r.id, "state": r.state, "target_id": r.target_id}


# ---------------------------------------------------------------- links
async def _link(session: AsyncSession, repo: Repository, pr: Project, user: User, *,
                target_id: int | None = None, software_id: int | None = None
                ) -> RepositoryLink:
    if (target_id is None) == (software_id is None):
        raise HTTPException(422, "name a target or a software record, one of them")
    if target_id is not None:
        if await session.get(Target, target_id) is None or \
                pr.id not in await targetshare.projects_of(session, target_id):
            raise HTTPException(404, "no such target in this project")
    else:
        sw = await session.get(KnownSoftware, software_id)
        if sw is None or sw.project_id != pr.id:
            raise HTTPException(404, "no such software record in this project")
    have = (await session.execute(select(RepositoryLink).where(
        RepositoryLink.repository_id == repo.id,
        RepositoryLink.target_id == target_id if target_id is not None
        else RepositoryLink.software_id == software_id))).scalars().first()
    if have is None:
        have = RepositoryLink(repository_id=repo.id, target_id=target_id,
                              software_id=software_id, created_by=user.username)
        session.add(have)
        await session.flush()
    return have


@router.post("/{repo_id}/links", status_code=201)
async def add_link(repo_id: int, body: LinkIn, user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Say that a target runs this code, or a software record is it."""
    repo, pr = await _load(session, user, repo_id, "user")
    tid = body.target_id
    if tid is None and body.host:
        tid = await session.scalar(select(Target.id).where(
            targetshare.in_project(pr.id),
            Target.host == body.host.strip().lower()).limit(1))
        if tid is None:
            raise HTTPException(404, "no such target in this project")
    ln = await _link(session, repo, pr, user, target_id=tid,
                     software_id=body.software_id)
    await session.commit()
    await service.changed(pr.code)
    return {"id": ln.id}


@router.delete("/{repo_id}/links/{link_id}", status_code=204)
async def remove_link(repo_id: int, link_id: int,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    repo, pr = await _load(session, user, repo_id, "user")
    ln = await session.get(RepositoryLink, link_id)
    if ln is None or ln.repository_id != repo.id:
        raise HTTPException(404, "no such link")
    await session.delete(ln)
    await session.commit()
    await service.changed(pr.code)
