"""Engagement categories: group projects for filtering and rollups.

    GET    /api/categories              every category, with a visible-project rollup
    POST   /api/categories              create one
    PATCH  /api/categories/{id}         rename / recolor / redescribe
    DELETE /api/categories/{id}         remove one (its links cascade away)

A category is site-level vocabulary shared across the instance. Reading
and creating is open to any authenticated user -- a category is a
lightweight label, like a tag -- while editing and deleting one, which
reaches across everyone's engagements, is site-admin. A project's own
membership is managed under `/api/projects/{project}/categories` (see
routers/projects.py) and is gated on the PROJECT, not the site.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import categorize
from ..db import get_session
from ..engagementtemplates import slugify
from ..events import broker
from ..models import Category, User
from ..schemas import CategoryIn, CategoryOut, CategoryUpdate
from ..security import get_current_user, require_site_admin, visible_project_ids

router = APIRouter(prefix="/api/categories", tags=["categories"])


def _out(cat: Category, count: int = 0) -> CategoryOut:
    return CategoryOut(id=cat.id, name=cat.name, slug=cat.slug,
                       color=cat.color, description=cat.description,
                       project_count=count)


@router.get("", response_model=list[CategoryOut])
async def list_categories(user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Every category, each with how many VISIBLE projects are in it.

    The rollup only counts projects the caller can see, so a category's
    number never discloses engagements they have no access to.
    """
    cats = list((await session.execute(
        select(Category).order_by(Category.name))).scalars().all())
    counts = await categorize.counts(session, await visible_project_ids(session, user))
    return [_out(c, counts.get(c.id, 0)) for c in cats]


@router.post("", response_model=CategoryOut, status_code=201)
async def create_category(body: CategoryIn,
                          _: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Create a category. Any authenticated user may: it is a label."""
    name = body.name.strip()
    slug = slugify(name)
    if not slug:
        raise HTTPException(422, "category name must contain a letter or digit")
    dup = (await session.execute(
        select(Category).where(Category.slug == slug))).scalar_one_or_none()
    if dup:
        raise HTTPException(409, f"category {dup.name!r} already exists")
    cat = Category(name=name, slug=slug,
                   color=(body.color or None), description=body.description)
    session.add(cat)
    try:
        await session.commit()
    except IntegrityError as e:          # raced another create of the same name
        await session.rollback()
        raise HTTPException(409, f"category {name!r} already exists") from e
    await broker.publish("categories", action="create")
    return _out(cat)


async def _get(session: AsyncSession, category_id: int) -> Category:
    cat = await session.get(Category, category_id)
    if cat is None:
        raise HTTPException(404, f"no category {category_id}")
    return cat


@router.patch("/{category_id}", response_model=CategoryOut)
async def update_category(category_id: int, body: CategoryUpdate,
                          _: User = Depends(require_site_admin),
                          session: AsyncSession = Depends(get_session)):
    """Rename, recolor or redescribe. Site-admin: it is shared vocabulary.

    Renaming re-derives the slug, so the category stays addressable by
    its new name. Templates store the slug, so an existing template that
    named this category by its old slug no longer resolves it -- the
    deliberate, auditable cost of a rename, not a silent rewrite of
    every template.
    """
    cat = await _get(session, category_id)
    data = body.model_dump(exclude_unset=True)
    if "name" in data and data["name"] is not None:
        name = data["name"].strip()
        slug = slugify(name)
        if not slug:
            raise HTTPException(422, "category name must contain a letter or digit")
        clash = (await session.execute(
            select(Category).where(Category.slug == slug,
                                   Category.id != cat.id))).scalar_one_or_none()
        if clash:
            raise HTTPException(409, f"category {clash.name!r} already exists")
        cat.name, cat.slug = name, slug
    if "color" in data:
        cat.color = (data["color"] or None)
    if "description" in data:
        cat.description = (data["description"] or None)
    await session.commit()
    await broker.publish("categories", action="update")
    return _out(cat)


@router.delete("/{category_id}", status_code=204)
async def delete_category(category_id: int,
                          _: User = Depends(require_site_admin),
                          session: AsyncSession = Depends(get_session)):
    """Remove a category. Its project links cascade away; the projects
    themselves are untouched."""
    cat = await _get(session, category_id)
    await session.delete(cat)
    await session.commit()
    await broker.publish("categories", action="delete")
