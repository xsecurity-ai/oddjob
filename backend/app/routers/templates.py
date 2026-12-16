"""Engagement templates: reusable presets that seed a new project.

    GET    /api/templates            every template (preset omitted from the list)
    GET    /api/templates/{id}       one template, with its full preset
    POST   /api/templates            create one
    PATCH  /api/templates/{id}       rename / redescribe / replace the preset
    DELETE /api/templates/{id}       remove one

A template carries a validated JSON preset (`app/engagementtemplates`):
scope conventions, standing-order and noise defaults, categories and a
default description. Applying one happens at project-create time --
`POST /api/projects` with `template` set -- not here; this is just the
library. Any authenticated user may read and write templates: a
template is a saved form, not an authorisation.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..engagementtemplates import slugify, validate_body
from ..events import broker
from ..models import ProjectTemplate, User
from ..schemas import TemplateIn, TemplateOut, TemplateUpdate
from ..security import get_current_user

router = APIRouter(prefix="/api/templates", tags=["templates"])


def _decode(t: ProjectTemplate) -> dict:
    """The stored preset as a dict. Never raises: a row whose JSON got
    corrupted still lists, as an empty preset, rather than 500-ing the
    whole endpoint."""
    try:
        v = json.loads(t.body or "{}")
        return v if isinstance(v, dict) else {}
    except (ValueError, TypeError):
        return {}


def _out(t: ProjectTemplate, with_body: bool = True) -> TemplateOut:
    return TemplateOut(id=t.id, name=t.name, slug=t.slug,
                       description=t.description,
                       body=_decode(t) if with_body else {})


async def resolve_template(session: AsyncSession, ref: str) -> ProjectTemplate | None:
    """A template by slug, name or numeric id. None if no match. Shared
    with the project create-from-template path."""
    ref = (ref or "").strip()
    if not ref:
        return None
    slug = slugify(ref)
    t = (await session.execute(
        select(ProjectTemplate).where(ProjectTemplate.slug == slug))
    ).scalar_one_or_none()
    if t is None and ref.isdigit():
        t = await session.get(ProjectTemplate, int(ref))
    return t


@router.get("", response_model=list[TemplateOut])
async def list_templates(_: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Every template. The preset is omitted from the list -- it can be
    large -- and fetched per template with the detail route."""
    rows = list((await session.execute(
        select(ProjectTemplate).order_by(ProjectTemplate.name))).scalars().all())
    return [_out(t, with_body=False) for t in rows]


async def _get(session: AsyncSession, template_id: int) -> ProjectTemplate:
    t = await session.get(ProjectTemplate, template_id)
    if t is None:
        raise HTTPException(404, f"no template {template_id}")
    return t


@router.get("/{template_id}", response_model=TemplateOut)
async def get_template(template_id: int,
                       _: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    return _out(await _get(session, template_id))


@router.post("", response_model=TemplateOut, status_code=201)
async def create_template(body: TemplateIn,
                          _: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Create a template. The preset is validated now, so a template
    that would break a create can never be stored."""
    name = body.name.strip()
    slug = slugify(name)
    if not slug:
        raise HTTPException(422, "template name must contain a letter or digit")
    try:
        preset = validate_body(body.body)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    dup = (await session.execute(
        select(ProjectTemplate).where(ProjectTemplate.slug == slug))
    ).scalar_one_or_none()
    if dup:
        raise HTTPException(409, f"template {dup.name!r} already exists")
    t = ProjectTemplate(name=name, slug=slug, description=body.description,
                        body=json.dumps(preset))
    session.add(t)
    try:
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise HTTPException(409, f"template {name!r} already exists") from e
    await broker.publish("templates", action="create")
    return _out(t)


@router.patch("/{template_id}", response_model=TemplateOut)
async def update_template(template_id: int, body: TemplateUpdate,
                          _: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Rename, redescribe, or replace the preset. The preset is
    re-validated whenever it is supplied."""
    t = await _get(session, template_id)
    data = body.model_dump(exclude_unset=True)
    if "name" in data and data["name"] is not None:
        name = data["name"].strip()
        slug = slugify(name)
        if not slug:
            raise HTTPException(422, "template name must contain a letter or digit")
        clash = (await session.execute(
            select(ProjectTemplate).where(ProjectTemplate.slug == slug,
                                          ProjectTemplate.id != t.id))
        ).scalar_one_or_none()
        if clash:
            raise HTTPException(409, f"template {clash.name!r} already exists")
        t.name, t.slug = name, slug
    if "description" in data:
        t.description = (data["description"] or None)
    if "body" in data and data["body"] is not None:
        try:
            t.body = json.dumps(validate_body(data["body"]))
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
    await session.commit()
    await broker.publish("templates", action="update")
    return _out(t)


@router.delete("/{template_id}", status_code=204)
async def delete_template(template_id: int,
                          _: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Remove a template. Projects already created from it are untouched
    -- a template seeds at create time and holds no link afterwards."""
    t = await _get(session, template_id)
    await session.delete(t)
    await session.commit()
    await broker.publish("templates", action="delete")
