"""Engagement categories: the shared logic the router and the project
create-from-template path both lean on, kept out of either so neither
imports the other.

A category is site-level vocabulary (see `models.Category`). A project
belongs to zero or more, through `project_category_links`. Links are
queried directly rather than through a relationship on Project, so
nothing on the hot project-listing path changes and a project in no
category -- every existing one -- is untouched.
"""
from __future__ import annotations

from sqlalchemy import delete, func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from .engagementtemplates import slugify
from .models import Category
from .models import project_category_links as _LINK


async def get_or_create(session: AsyncSession, name: str) -> Category | None:
    """The category with this name, made if it does not exist.

    Matched on the derived slug, so "Red Team" and "red team" are the
    same category rather than two. Returns None for a name that slugs
    to nothing (all punctuation), which the caller skips.
    """
    name = (name or "").strip()
    slug = slugify(name)
    if not slug:
        return None
    cat = (await session.execute(
        select(Category).where(Category.slug == slug))).scalar_one_or_none()
    if cat is None:
        cat = Category(name=name, slug=slug)
        session.add(cat)
        await session.flush()
    return cat


async def resolve(session: AsyncSession, ref: str) -> Category | None:
    """A category by slug, name or numeric id. None if no match."""
    ref = (ref or "").strip()
    if not ref:
        return None
    slug = slugify(ref)
    cat = (await session.execute(
        select(Category).where(Category.slug == slug))).scalar_one_or_none()
    if cat is None and ref.isdigit():
        cat = await session.get(Category, int(ref))
    return cat


async def categories_for(session: AsyncSession, project_id: int) -> list[Category]:
    """The categories a project is in, by name."""
    return list((await session.execute(
        select(Category)
        .join(_LINK, _LINK.c.category_id == Category.id)
        .where(_LINK.c.project_id == project_id)
        .order_by(Category.name))).scalars().all())


async def link(session: AsyncSession, project_id: int, category_id: int) -> bool:
    """Put a project in a category. A link it already has is a no-op.
    Returns True when a row was actually added."""
    exists = (await session.execute(
        select(_LINK.c.id).where(_LINK.c.project_id == project_id,
                                 _LINK.c.category_id == category_id))
    ).scalar_one_or_none()
    if exists is not None:
        return False
    await session.execute(insert(_LINK).values(
        project_id=project_id, category_id=category_id))
    return True


async def seed(session: AsyncSession, project_id: int,
               names: list[str]) -> list[Category]:
    """Get-or-create each named category and link it to the project.

    Used when a template seeds categories at create time. Returns the
    categories now on the project (the ones named, deduplicated).
    """
    out: list[Category] = []
    seen: set[int] = set()
    for name in names:
        cat = await get_or_create(session, name)
        if cat is None or cat.id in seen:
            continue
        seen.add(cat.id)
        await link(session, project_id, cat.id)
        out.append(cat)
    return out


async def set_categories(session: AsyncSession, project_id: int,
                         refs: list[str]) -> list[Category]:
    """Replace a project's categories with exactly those named.

    Each ref is an existing category's slug, name or id -- this does NOT
    create new ones (that is `seed`, used by templates). Unknown refs
    are skipped. Returns the categories the project is now in.
    """
    wanted: dict[int, Category] = {}
    for ref in refs:
        cat = await resolve(session, ref)
        if cat is not None:
            wanted[cat.id] = cat
    await session.execute(
        delete(_LINK).where(_LINK.c.project_id == project_id))
    for cid in wanted:
        await session.execute(insert(_LINK).values(
            project_id=project_id, category_id=cid))
    return sorted(wanted.values(), key=lambda c: c.name)


async def counts(session: AsyncSession,
                 visible_ids: list[int] | None) -> dict[int, int]:
    """Projects per category id, counting only VISIBLE projects.

    `visible_ids` None means a site admin who sees everything; a list
    restricts the count to those projects, so a category's rollup never
    leaks the existence of engagements the caller cannot see.
    """
    stmt = (select(_LINK.c.category_id, func.count())
            .group_by(_LINK.c.category_id))
    if visible_ids is not None:
        if not visible_ids:
            return {}
        stmt = stmt.where(_LINK.c.project_id.in_(visible_ids))
    return dict((await session.execute(stmt)).all())


async def project_ids_in(session: AsyncSession, category_id: int) -> list[int]:
    """Every project id in a category, for filtering the project list."""
    return list((await session.execute(
        select(_LINK.c.project_id).where(_LINK.c.category_id == category_id))
    ).scalars().all())
