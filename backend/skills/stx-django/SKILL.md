---
name: Django application testing
description: Tests REST framework permissions, serializers, raw queries, debug pages and host header trust in Django. Use when csrftoken cookies or Django errors appear.
category: Platforms and frameworks
keywords: [DRF, Django REST framework, Python, ORM, "SECRET_KEY", "ALLOWED_HOSTS", Channels, "csrf_exempt", "mark_safe"]
triggers:
  - fingerprint:django
  - fingerprint:wsgiserver
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# Django application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
Responses set `csrftoken` and `sessionid` cookies, `/admin/` shows the Django sign-in page, or an error page names Django.

## Identify
- Request a path that does not exist. A yellow page that lists URL patterns means `DEBUG=True`.
- Look for `/api/schema/`, `/swagger.json` and the browsable REST framework pages.
- With source, read `settings.py`, `urls.py` and each view's permission classes.
- Record that `/admin/` is reachable. Do not guess passwords there.

## What to test
### View permissions
- REST framework view sets often protect `list` and forget `retrieve`, `update`, `destroy` or a custom `@action`.
- A permission class that checks only for a signed-in user allows access to other users' objects. Swap identifiers between two test accounts.
- With source, look for `queryset = Model.objects.all()` without a filter on the user.
- Compare API versions, and WebSocket consumers with the matching REST route.

### Serializers
`fields = '__all__'` can make `is_staff` or an owner field writable. Add one to your own test record and read it back. Check nested objects for links to another tenant.

### Queries
- Look in source for `raw()`, `extra()`, `RawSQL` and strings built with input. Ordinary ORM filters are parameterized.
- Test `?ordering=` and filter parameters for fields that should not be searchable, such as `user__password`.
- For a live input, compare a true and a false condition before anything stronger.

### Templates and files
- `mark_safe` and `|safe` on user input lead to script injection. `Template(user_input)` leads to template injection.
- Check downloads that use a supplied path, and uploaded SVG or HTML served from the main origin.

### Settings
- A leaked `SECRET_KEY` allows forged signed values. It leads to code execution only when a pickle serializer reads them, and password reset tokens use a different format. File the key with `add_secret_finding`; do not forge another user's session.
- `ALLOWED_HOSTS = ['*']` lets the Host header reach password reset links. Test with your own account.
- Check `@csrf_exempt` on views that change state with a session cookie.

### Static tools
With source, queue `semgrep` for the tree and `osv` for the requirements file, and confirm each result by hand.

## Verify
Show paired requests from two accounts. For injection, show a repeatable true and false difference. Name the view, serializer or permission class at fault.

## False positives
- `DEBUG` off with a plain 404 page.
- `mark_safe` on text the server built itself.
- A list that is empty for the second user: the filter worked.
