#!/usr/bin/env python3
"""Every route that changes something, and the tool a model has for it.

A route is here in one of three ways: a tool of app/tooldefs.py names it, an
older tool covers it (`COVERED`), or no model may have it (`EXCLUDED`, with the
reason). `check()` fails for a route in none of them, so a new one has to be
decided about, and for an entry whose route is gone.

    uv run python tests/toolcoverage.py --write    # refresh docs/reference.md

Read by tests/toolcrudtest.py.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app import tooldefs  # noqa: E402
from app.agent import guard  # noqa: E402

#: "METHOD route" -> the tools for it, as the catalog names them.
COVERED = {
    # Without the password: a model that set one could sign in as a person.
    "POST /api/users": "invite_user",
    "POST /api/projects": "create_project",
    "POST /api/projects/{project}/scope": "add_scope",
    "POST /api/projects/{project}/target-colors/apply": "set_target_flags",
    "POST /api/targets": "add_target",
    "POST /api/targets/{project}/{host}/waf-observations": "add_waf_observation",
    "PATCH /api/targets/{project}/{host}/waf-observations/{obs_id}": "edit_waf_observation",
    "POST /api/targets/{project}/{host}/timeline": "add_note",
    "POST /api/targets/{project}/{host}/logbook": "add_logbook_entry",
    "POST /api/services": "add_service",
    "PUT /api/services": "add_service",
    "PATCH /api/services/{service_id}": "edit_service",
    "POST /api/services/{service_id}/actions": "task_ghost",
    "POST /api/vulns": "add_finding",
    "PATCH /api/vulns/{vuln_id}": "edit_finding",
    "PATCH /api/vulns/{vuln_id}/triage": "triage_findings",
    "POST /api/vulns/triage": "triage_findings",
    "PATCH /api/vulns/{vuln_id}/severity": "set_finding_severity",
    "POST /api/vulns/{vuln_id}/secret/validate": "validate_finding_secret",
    "POST /api/secrets/finding": "add_secret_finding",
    "POST /api/vulns/poc/request": "request_poc",
    "POST /api/validation/triage": "triage_untriaged",
    "POST /api/software": "register_software",
    "POST /api/software/import-inventory": "import_software_inventory",
    "POST /api/software/fingerprints/run": "run_fingerprints",
    "POST /api/software/register": "register_software",
    "PATCH /api/software/{software_id}/intel": "update_software_intel",
    "PUT /api/software/{software_id}": "update_software_intel",
    "POST /api/skills/upload": "create_skill",
    "POST /api/skills/{slug}/run": "run_skill",
    "POST /api/facts": "record_fact",
    "POST /api/campaign/run": "run_campaign",
    "POST /api/campaign/confirm": "confirm_campaign",
    "POST /api/bulk": "bulk_import",
    "POST /api/scans/import": "import_report",
    "POST /api/scans/import/upload": "import_report",
    "POST /api/scans/nmap": "import_nmap",
    "POST /api/web/mark-login": "mark_login_page",
    "POST /api/web/{web_id}/replay": "replay_request",
    "POST /api/web/replay": "replay_request",
    "POST /api/web/browse": "browse_page",
    "POST /api/domains/enumerate": "enumerate_domains",
    "POST /api/domains/candidates/promote": "promote_domain_candidates",
    "POST /api/domains/candidates/reject": "reject_domain_candidates",
    "POST /api/enumerate/auto": "apply_lookup_results",
    "POST /api/ghosts": "enroll_ghost",
    "POST /api/ghosts/{agent_id}/kill": "kill_ghost",
    "POST /api/ghosts/kill-batch": "kill_ghosts",
    "POST /api/ghosts/{agent_id}/tasks": "task_ghost",
    "POST /api/ghosts/tasks": "task_ghost",
    "POST /api/ghosts/tasks/bulk": "enumerate_ghosts",
    # Reads: a POST because the list of ids goes in the body.
    "POST /api/ghosts/tasks/detail": "get_ghost_tasks",
    # The agent's tool uses the older one-cloud route, which follows this policy.
    "PUT /api/ghosts/cloud/autoscale-policy": "set_cloud_autoscale",
    "PUT /api/ghosts/routing": "set_ghost_routing",
    "DELETE /api/ghosts/tasks/{task_id}": "cancel_ghost_task",
    "POST /api/ghosts/tasks/{task_id}/cancel": "cancel_ghost_task",
    "POST /api/ghosts/tasks/cancel": "cancel_ghost_tasks",
    "POST /api/ghosts/tasks/{task_id}/retry": "retry_ghost_task",
    "POST /api/ghosts/tasks/retry": "retry_ghost_tasks",
    "POST /api/ghosts/tasks/{task_id}/order": "move_ghost_task",
    "POST /api/ghosts/tasks/{task_id}/unpin": "unpin_ghost_task",
    "POST /api/ghosts/tasks/priority": "set_ghost_task_priority",
    "POST /api/ghosts/tasks/{task_id}/priority": "set_ghost_task_priority",
    "POST /api/ghosts/tasks/{task_id}/launch": "set_ghost_task_priority",
    "POST /api/ghosts/{agent_id}/tasks/{task_id}/import": "import_ghost_task",
    "PATCH /api/ghosts/{agent_id}/proxy": "set_ghost_proxy",
    "POST /api/ghosts/{agent_id}/proxy/grants": "create_proxy_grant",
    "DELETE /api/ghosts/{agent_id}/proxy/grants/{grant_id}": "revoke_proxy_grant",
    "POST /api/agentic-sessions": "start_agentic_session",
    "POST /api/exploration/steps": "add_exploration_step",
    "POST /api/reports/draft": "report_create",
    "POST /api/reports": "report_push",
    "POST /api/reports/bulk/preview": "report_bulk_preview",
    "POST /api/reports/bulk": "report_bulk_create",
    "PUT /api/reports/{report_id}": "report_save",
    "POST /api/reports/{report_id}/files": "report_attach",
    "POST /api/reports/{report_id}/lint": "report_lint",
    "POST /api/reports/packs": "pack_create",
    "POST /api/reports/packs/{pack_id}/clone": "pack_create",
    "POST /api/reports/packs/import": "pack_create",
    "POST /api/reports/packs/{pack_id}/revisions": "pack_edit",
    "POST /api/intel/find": "intel_find",
    "POST /api/intel/grep": "intel_grep",
    "POST /api/intel/{target_id}/changes": "intel_change",
    "POST /api/tags": "tag_items",
    "POST /api/tags/remove": "untag_items",
    "POST /api/research/web-search": "web_research",
    "POST /api/credentials/accounts/{account_id}/renew": "get_test_session",
    "POST /api/credentials/accounts/{account_id}/session": "get_test_session",
    "POST /api/credentials/accounts/recordings/{recording_id}/signin": "save_test_signin_flow",
    "POST /api/repositories": "add_repository",
    # Stores nothing: what adding an address would mean.
    "POST /api/repositories/check": "add_repository",
    "POST /api/repositories/{repo_id}/pull": "pull_repository",
    "POST /api/repositories/{repo_id}/scan": "scan_repository",
    "POST /api/repositories/{repo_id}/test": "test_from_source",
    "DELETE /api/repositories/{repo_id}": "delete_repository",
    "POST /api/source-checks/runs": "estimate_source_checks",
}

EXCLUDED: dict[str, tuple[str, ...]] = {
    # Over MCP `answer_question` suggests one, which a person sends.
    "A person's answer to an AI task": (
        "POST /api/questions/{question_id}/answer", "POST /api/questions/{question_id}/dismiss"),
    "Releases a model's own calls, or decides which wait": (
        "POST /api/approvals/{approval_id}/decide", "POST /api/approvals/bulk",
        "POST /api/approvals/turbo", "POST /api/approval-rules",
        "PATCH /api/approval-rules/{rule_id}", "DELETE /api/approval-rules/{rule_id}",
        "PATCH /api/tools/{name}", "PATCH /api/auth/keys/{key_id}"),
    "Skips the wait between launches that failed, so a model could launch in a loop": (
        "POST /api/ghosts/cloud/autoscale-try",),
    "Decides which outside servers a model may use, and what may be sent there": (
        "POST /api/mcp-servers", "PATCH /api/mcp-servers/{server_id}",
        "DELETE /api/mcp-servers/{server_id}", "POST /api/mcp-servers/{server_id}/check",
        "PATCH /api/mcp-servers/{server_id}/tools/{name}",
        "PUT /api/mcp-servers/{server_id}/allow"),
    "How the MCP server runs tools": ("POST /api/tools/run", "POST /api/tools/gate"),
    "A person's own sign-in and profile": (
        "POST /api/auth/setup", "POST /api/auth/login", "POST /api/auth/logout",
        "PATCH /api/auth/me", "POST /api/auth/magic-link",
        "POST /api/projects/{project}/slack/me", "POST /api/projects/{project}/slack/me/adopt",
        "POST /api/projects/{project}/slack/me/decline"),
    "Answers with a new secret": (
        "POST /api/auth/keys", "POST /api/ghosts/{agent_id}/reenroll",
        "PUT /api/projects/{project}/decepticon"),
    "A person's sign-off on text or a result a model may have written": (
        "POST /api/pocs/{poc_id}/approve", "POST /api/pocs/{poc_id}/confirm",
        "POST /api/validation/findings/{vuln_id}/publish",
        "POST /api/reports/{report_id}/review",
        "POST /api/credentials/accounts/recordings/{recording_id}/review"),
    "Sends the client's data out of Oddjob, or renders a file for a person": (
        "POST /api/reports/{report_id}/share", "POST /api/reports/{report_id}/download",
        "POST /api/exports/pdf", "POST /api/exports/email"),
    "Shows one engagement's data to another": (
        "POST /api/targets/{project}/{host}/share", "POST /api/targets/{project}/{host}/unshare"),
    "Typing into a live shell or browser, which a person does": (
        "POST /api/c2/sessions/{sid}/input", "POST /api/c2/sessions/{sid}/resize",
        "POST /api/c2/sessions/{sid}/target", "POST /api/c2/ghosts/{agent_id}/shell",
        "POST /api/c2/targets/{target_id}/shell", "POST /api/c2/listeners",
        "POST /api/browser-sessions", "POST /api/credentials/accounts/record",
        "POST /api/credentials/accounts/session/redeem",
        "POST /api/ghosts/tasks/{task_id}/browser-session"),
    "Holds, steers or restarts a model's work: a person's call": (
        "POST /api/jobs/{job_id}/cancel", "POST /api/jobs/{job_id}/pause",
        "POST /api/jobs/{job_id}/resume", "POST /api/jobs/{job_id}/steer",
        "POST /api/jobs/{job_id}/retry", "POST /api/jobs/{job_id}/goals",
        "PATCH /api/jobs/{job_id}/goals/{goal_id}"),
    "Decides which model sees the engagements, and holds its key": (
        "POST /api/llm-connections", "PATCH /api/llm-connections/{connection_id}",
        "DELETE /api/llm-connections/{connection_id}"),
    "The model's own conversation or run": (
        "POST /api/agent/chat", "POST /api/agent/session/new",
        "POST /api/agent/session/{thread}/rename", "POST /api/agent/session/{thread}/close",
        "POST /api/agent/target-session", "POST /api/agent/missions",
        "POST /api/planner/plan", "POST /api/planner/step"),
    "Called by a Ghost with its own credential": (
        "POST /api/ghosts/enroll", "POST /api/ghosts/register", "POST /api/ghosts/retired",
        "POST /api/ghosts/heartbeat", "POST /api/ghosts/debug-lines",
        "POST /api/ghosts/tasks/{task_id}/start", "POST /api/ghosts/assets/held",
        "POST /api/ghosts/callback/probe", "POST /api/ghosts/tasks/{task_id}/result",
        "POST /api/ghosts/tasks/{task_id}/repository/part"),
    "Called by Slack or Decepticon with their own credential": (
        "POST /api/slack/events", "POST /api/slack/commands", "POST /api/slack/interactive",
        "POST /api/decepticon/ingest"),
    "Says which source code may be read, from where and with what credential": (
        "PATCH /api/repositories/{repo_id}", "POST /api/repositories/{repo_id}/authorize",
        "POST /api/repositories/upload"),
    "Takes in, or removes for good, a program people collected": (
        "POST /api/binaries", "DELETE /api/binaries/{binary_id}"),
    "Called by the Ghidra worker with its own secret": (
        "POST /api/ghidra/next", "POST /api/ghidra/result"),
    "Ties a repository to a host, which a person confirms from a suggestion": (
        "POST /api/repositories/{repo_id}/leads/{lead_id}",
        "POST /api/repositories/{repo_id}/links",
        "DELETE /api/repositories/{repo_id}/links/{link_id}"),
    "Spends tokens on source code, or writes the instructions that do": (
        "POST /api/source-checks", "POST /api/source-checks/draft",
        "PUT /api/source-checks/check/{slug}", "DELETE /api/source-checks/check/{slug}",
        "POST /api/source-checks/runs/{run_id}/start",
        "POST /api/source-checks/runs/{run_id}/stop",
        "POST /api/source-checks/runs/{run_id}/file/{candidate_id}"),
    "Turns certificate checks off for an account: a person's call": (
        "PATCH /api/credentials/accounts/{account_id}/tls",),
    "Takes a whole table at once; the tools take lists of ids": (
        "POST /api/bulk/delete",
        "POST /api/projects/{project}/scope/apply",
        "POST /api/projects/{project}/scope/conflicts/resolve"),
    "Which credentials are tried on many hosts at once; `set_target_credentials` "
    "does one": ("PUT /api/credentials/targets",),
    "A site admin's one-time repair, after reading what it would remove": (
        "POST /api/software/cleanup", "POST /api/software/cleanup/runs/{run}/restore"),
    "Picks one of several answers a person was asked about": (
        "POST /api/enumerate/resolve",),
    "Upkeep Oddjob also runs by itself": (
        "POST /api/enumerate/geolocate", "POST /api/web/assets/fetch",
        "POST /api/web/pages/scan", "POST /api/web/assets/scan",
        "POST /api/web/assets/recheck-locations",
        "POST /api/web/takeovers/refresh", "POST /api/domains/candidates/archived-urls",
        "POST /api/domains/candidates/ct", "POST /api/vulnfeeds/sync",
        "POST /api/vulnfeeds/version-match", "POST /api/settings/geoip/refresh",
        "POST /api/projects/slack/refresh", "POST /api/intel/{target_id}/backfill",
        "POST /api/ghosts/{agent_id}/reach", "POST /api/ghosts/{agent_id}/set-ip-hold",
        "POST /api/ghosts/{agent_id}/clear-ip-hold"),
    "Layout or versioning choices of the person writing the report": (
        "POST /api/reports/{report_id}/move", "POST /api/reports/{report_id}/upgrade",
        "POST /api/reports/packs/{pack_id}/archive"),
    "Destroys evidence that could still be restored: a person's call": (
        "POST /api/projects/{project}/trash/purge",
        "PUT /api/projects/{project}/trash/retention"),
    "Limits on proxied traffic for the whole site, set by its operator": (
        "PUT /api/ghosts/traffic/policy",),
    "Which clouds may spend money by default, and going back to that default": (
        "PUT /api/site/cloud/autoscale-policy", "DELETE /api/site/cloud/autoscale-policy",
        "DELETE /api/ghosts/cloud/autoscale-policy"),
}

def _shape(path: str) -> str:
    return "/".join("{}" if p.startswith("{") else p for p in path.split("/"))


def _key(route: str) -> tuple[str, str]:
    method, path = route.split(" ", 1)
    return method, _shape(path)


def check(spec: dict, tools: set[str]) -> list[str]:
    """What is wrong, in words."""
    real = {(verb.upper(), _shape(path)): f"{verb.upper()} {path}"
            for path, verbs in spec["paths"].items() for verb in verbs if verb != "get"}
    out = [route for group in EXCLUDED.values() for route in group]
    known = [*COVERED, *out]
    named = {(op.method, _shape(op.path)) for op in tooldefs.OPS if op.method != "GET"}
    listed = {_key(r) for r in known}
    bad = [f"{route}: no tool, and no reason why not"
           for key, route in real.items() if key not in named | listed]
    bad += [f"{r}: no such route" for r in known if _key(r) not in real]
    bad += [f"{r}: listed twice" for r in known
            if known.count(r) > 1 or _key(r) in named]
    bad += [f"{t}: no such tool" for t in set(COVERED.values()) - tools]
    return bad


# --------------------------------------------------------------------- docs
#: entity -> tools to list, read, create, change, delete, as the catalog has
#: them.
MATRIX = (
    ("Projects", "list_projects", "get_project project_overview", "create_project",
     "edit_project set_engagement_rules clear_engagement_dates set_standing_orders "
     "set_ghost_startup_script set_target_color_legend", "delete_project"),
    ("Project LLM and Slack", "list_project_llm_profiles",
     "get_project_llm get_project_slack", "",
     "edit_project_llm set_project_llm_profiles clear_project_llm_token "
     "edit_project_slack clear_project_slack_token", ""),
    ("Project access", "list_project_access", "", "grant_project_access",
     "grant_project_access", "revoke_project_access"),
    ("Users", "list_users", "", "invite_user", "edit_user resend_invite", "delete_users"),
    ("Groups", "list_groups", "", "create_group", "add_group_member remove_group_member",
     "delete_groups"),
    ("API keys (your own)", "list_api_keys", "", "", "", "revoke_api_keys"),
    ("Site settings", "", "get_site_settings", "", "edit_site_settings test_site_settings",
     "reset_site_settings"),
    ("Cloud accounts", "", "get_cloud_account get_site_cloud_account",
     "set_cloud_account set_site_cloud_account",
     "set_cloud_account set_site_cloud_account test_cloud_account test_site_cloud_account",
     "delete_cloud_account delete_site_cloud_account"),
    ("Scope", "list_scope", "", "add_scope",
     "edit_scope_entry update_scope_entries move_to_collateral move_from_collateral",
     "delete_scope_entries"),
    ("Targets", "list_targets", "get_host", "add_target",
     "edit_target update_targets set_target_flags merge_targets", "delete_targets"),
    ("Trash", "list_trash", "", "", "restore_from_trash", ""),
    ("Services", "list_services", "", "add_service", "edit_service update_services",
     "delete_services"),
    ("Findings", "list_findings", "get_finding", "add_finding add_secret_finding",
     "edit_finding update_findings set_finding_severity reset_finding_severity triage_findings "
     "set_finding_secret link_finding_traffic",
     "delete_findings unlink_finding_traffic"),
    ("Questions of AI tasks", "list_questions", "", "", "", ""),
    ("PoCs", "list_pocs", "get_poc", "create_poc request_poc", "edit_poc run_poc",
     "delete_pocs"),
    ("Timeline", "host_timeline project_timeline", "", "add_note", "edit_timeline_entry",
     "delete_timeline_entries"),
    ("Log book", "list_logbook", "", "add_logbook_entry", "edit_logbook_entry update_logbook_entries",
     "delete_logbook_entries"),
    ("Working memory", "read_facts", "", "record_fact", "edit_fact", "delete_facts"),
    ("Web pages", "list_web_addresses", "get_web_packet", "add_web_page",
     "edit_web_page update_web_pages mark_login_page", "delete_web_pages"),
    ("Takeovers", "list_takeovers", "", "", "edit_takeover", ""),
    ("WAF observations", "get_waf_observations", "", "add_waf_observation",
     "edit_waf_observation", "delete_waf_observation"),
    ("Credentials", "list_credentials", "", "add_credential",
     "edit_credential update_credentials set_target_credentials", "delete_credentials"),
    ("Test accounts", "list_test_accounts", "", "", "retire_test_account",
     "delete_test_accounts"),
    ("Known Software", "list_known_software", "get_software_intel", "register_software",
     "update_software_intel", "delete_software"),
    ("Repositories", "list_repositories", "get_repository list_repository_files "
     "read_repository_file search_repository", "add_repository",
     "pull_repository scan_repository test_from_source", "delete_repository"),
    ("Binaries", "list_binaries", "binary_overview binary_functions read_function "
     "binary_strings", "analyze_binary", "", ""),
    ("AI source checks", "", "get_source_checks", "estimate_source_checks", "", ""),
    ("Target intel", "intel_ls", "intel_read", "intel_change", "intel_change",
     "delete_intel_files"),
    ("Tags", "list_tags", "tagged_items", "tag_items", "", "untag_items"),
    ("Reports", "reports_list", "report_read", "report_create report_push report_bulk_create",
     "report_save archive_report unarchive_report restore_report_revision", "delete_reports"),
    ("Report files", "", "", "report_attach", "", "delete_report_file"),
    ("Report types", "pack_index", "pack_read", "pack_create", "pack_edit", "pack_delete"),
    ("Contacts", "list_contacts", "", "add_contact", "edit_contact", "delete_contacts"),
    ("Categories", "list_categories", "", "create_category",
     "edit_category set_project_categories", "delete_categories"),
    ("Engagement templates", "list_engagement_templates", "", "create_engagement_template",
     "edit_engagement_template", "delete_engagement_templates"),
    ("Skills", "list_skills", "get_skill", "create_skill", "edit_skill set_skill_visibility",
     "delete_skill"),
    ("Ghosts", "list_ghost", "", "enroll_ghost deploy_cloud_ghosts",
     "edit_ghost pause_ghost resume_ghost cycle_ghost_ip kill_ghost terminate_cloud_ghost",
     "delete_ghosts"),
    ("Held imports", "", "", "", "resume_import", "discard_held_import"),
    ("Browser sessions", "list_browser_sessions", "", "", "", "close_browser_sessions"),
    ("Listeners and shells", "list_listeners list_shell_sessions", "", "",
     "edit_listener label_shell_session close_shell_session", "delete_listeners"),
    ("Exploration graph", "list_untested_targets get_exploration_graph",
     "get_exploration_step", "add_exploration_step link_exploration_steps", "", ""),
    ("External MCP servers", "list_mcp_servers", "", "", "", ""),
    ("AI threads", "list_ai_threads", "read_ai_threads", "", "", ""),
    ("Missions, agentic sessions", "list_missions list_agentic_sessions",
     "get_mission get_agentic_session", "start_agentic_session",
     "stop_mission stop_agentic_session", ""),
)
BEGIN, END = "<!-- tool coverage: begin (tests/toolcoverage.py) -->", "<!-- tool coverage: end -->"


def render(catalog: list[dict]) -> str:
    """The section of docs/reference.md. A name with * waits for a person by
    default; one with (MCP) or (agent) is on that surface only."""
    rows = {r["name"]: r for r in catalog}

    def cell(names: str) -> str:
        out = []
        for n in names.split():
            r = rows[n]
            mark = "\\*" if tooldefs.default_approval(n) or guard.covers(n) else ""
            only = " (agent)" if not r["mcp"] else " (MCP)" if not r["agent"] else ""
            out.append(f"`{n}`{mark}{only}")
        return ", ".join(out)

    lines = [BEGIN, "",
             "| | List | Read | Create | Change | Delete |",
             "|---|---|---|---|---|---|"]
    lines += [f"| {row[0]} | " + " | ".join(cell(c) for c in row[1:]) + " |" for row in MATRIX]
    lines += ["", "No model has a tool for these routes:", "", "| Why | Routes |", "|---|---|"]
    lines += [f"| {why} | " + ", ".join(f"`{r}`" for r in routes) + " |"
              for why, routes in EXCLUDED.items()]
    return "\n".join([*lines, "", END])


def main() -> None:
    from app.routers.toolcatalog import catalog
    path = ROOT / "docs" / "reference.md"
    text = path.read_text()
    head, rest = text.split(BEGIN)
    path.write_text(head + render(catalog()) + rest.split(END)[1])


if __name__ == "__main__":
    main()
