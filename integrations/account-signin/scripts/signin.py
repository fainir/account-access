"""Sign in via this host's approved Account Access operations. No vault or browser access."""

import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

ACCESS = Path(__file__).resolve().parents[2] / "account-access/scripts/access"
TASK_ID = re.compile("[0-9a-f]{32}")
HANDLE = re.compile("[a-z][a-z0-9_-]{0,63}")
DOMAIN = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}")
# The signed 0.8.0 service exposes handles, without website metadata. Use only
# its built-in status operations. Require their complete public descriptions.
LEGACY = {
    "personal-betterloop": ("betterloopai.com",),
    "personal-lemonsqueezy": ("lemonsqueezy.com", "www.lemonsqueezy.com", "app.lemonsqueezy.com", "auth.lemonsqueezy.com"),
    "personal-pypi": ("pypi.org",),
    "personal-readthedocs": ("readthedocs.org", "app.readthedocs.org"),
    "personal-namecheap": ("www.namecheap.com", "ap.www.namecheap.com"),
    "personal-harel": ("www.harel-group.co.il",),
    "personal-harel-sms-login": ("www.harel-group.co.il",),
}
NAMES = {"betterloop": "betterloopai.com", "lemon squeezy": "lemonsqueezy.com",
         "lemonsqueezy": "lemonsqueezy.com", "pypi": "pypi.org", "namecheap": "www.namecheap.com",
         "read the docs": "readthedocs.org", "harel": "www.harel-group.co.il"}
USERNAME_STATUS = {"personal-namecheap", "personal-pypi", "personal-readthedocs"}
PROFILE = {
    "personal-betterloop": ("Betterloop", "Confirm your Betterloop sign-in status"),
    "personal-lemonsqueezy": ("Lemon Squeezy · authenticator", "Confirm your Lemon Squeezy sign-in status"),
    "personal-namecheap": ("Namecheap", "Confirm your signed-in Namecheap username"),
    "personal-pypi": ("PyPI", "Confirm your signed-in PyPI username"),
    "personal-readthedocs": ("Read the Docs · authenticator", "Confirm your signed-in Read the Docs username"),
    "personal-harel": ("Harel · email", "Confirm your Harel sign-in status"),
    "personal-harel-sms-login": ("Harel · sms", "Confirm your Harel sign-in status"),
}
CALL_ERRORS = (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError)


def call(*args):
    proc = subprocess.run([ACCESS, *args], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=90, cwd=ACCESS.parent)
    if proc.returncode not in (0, 2):
        raise ValueError()
    obj = json.loads(proc.stdout)
    if not isinstance(obj, dict) or (proc.returncode and obj.get("status") not in {"NEEDS_USER", "DENIED", "RETRYABLE"}):
        raise ValueError()
    return obj


def failure(reason, status="DENIED", **fields):
    return {"status": status, "reason": reason, **fields}


def stopped(task, account):
    """Say why this one task stopped, using only the service's own short reason."""
    blocked = task.get("blocked") if task.get("status") == "NEEDS_USER" else None
    reason = blocked.get("reason") if isinstance(blocked, dict) and blocked.get("account") == account else None
    return {"stopped_because": reason} if isinstance(reason, str) and HANDLE.fullmatch(reason) else {}


def routes(discovery):
    """Project only operation-backed routes. A discovery lookup never logs in."""
    for row in discovery["accounts"]:
        account = row["account"]
        if not HANDLE.fullmatch(account) or row.get("route") != "browser":
            continue
        if row.get("environment_source") != "connector-configuration":
            continue
        operations = [op.get("name") for op in row["operations"]]
        operation = row.get("session_operation", "status")
        if not isinstance(operation, str) or not HANDLE.fullmatch(operation) or operations.count(operation) != 1:
            continue
        if "session_operation" in row and ("status" in operations or row.get("sign_in_proof") != "authenticated"):
            continue
        if "sign_in_origins" in row or "sign_in_proof" in row or "session_operation" in row:
            # Never fall back from an explicit service decision to legacy routing.
            origins = row.get("sign_in_origins")
            if not isinstance(origins, list) or not origins:
                continue
            hosts = [url[8:] for url in origins if isinstance(url, str) and url.startswith("https://")
                     and len(url) <= 261 and DOMAIN.fullmatch(url[8:])]
            if not hosts and row.get("environment") != "controlled-demo":
                continue
            proof = row.get("sign_in_proof")
            if proof != "authenticated" and not (proof == "username" and account in USERNAME_STATUS):
                continue
        else:
            if (discovery.get("service_version") != "0.8.0" or row.get("environment") != "live"
                    or account not in LEGACY):
                continue
            label, description = PROFILE[account]
            if row.get("label") != label or row["operations"] != [{"name": "status", "description": description}]:
                continue
            proof = "username" if account in USERNAME_STATUS else "authenticated"
            hosts = list(LEGACY[account])
        yield {**row, "hosts": hosts, "sign_in_proof": proof}


def match(site, discovery, *, directory=None):
    rows = routes(discovery) if directory is None else directory
    candidates = [row for row in rows if site == row["account"] or site in row["hosts"]]
    # Harel provides two separately enrolled methods for the same service.
    # Prefer the owner's email route. Never send a second challenge as fallback.
    if (site == "www.harel-group.co.il" and len(candidates) == 2
            and {r["account"] for r in candidates} == {"personal-harel", "personal-harel-sms-login"}):
        return [r for r in candidates if r["account"] == "personal-harel"]
    return candidates


def discover():
    # Only repeat the read-only directory lookup, never a submission. An
    # explicit denial, pause or owner challenge is already a final answer.
    for attempt in range(2):
        try:
            discovery = call("accounts")
        except subprocess.TimeoutExpired:
            if attempt:
                raise
            continue
        if discovery.get("status") != "RETRYABLE" or discovery.get("reason") != "service_unavailable":
            break
    if discovery.get("status") != "OK":
        status = discovery.get("status")
        return failure("account_access_unavailable", status if status in {"DENIED", "NEEDS_USER"} else "RETRYABLE")
    return discovery


def sites(*, available=False):
    discovery = discover()
    if discovery["status"] != "OK":
        return discovery
    approved = []
    directory = list(routes(discovery))
    for row in directory:
        if row.get("environment") not in {"live", "public-example", "controlled-demo"}:
            continue
        state = row.get("connection_state")
        if state == "login_recovery_ready" and row.get("automatic_recovery_available") is not True:
            continue
        # For everyday requests, keep unrelated challenges and test accounts
        # out of the suggestions. Explicit lookups still use the full directory.
        if available and (row["environment"] != "live" or state == "needs_attention"):
            continue
        if state in {"saved_access", "login_recovery_ready", "needs_attention"}:
            hosts = row["hosts"]
            if available:
                # Resolve against every approved route, including paused ones.
                # Never suggest a shared hostname that would select a different
                # method or require guessing between two accounts.
                hosts = [host for host in hosts if match(host, discovery, directory=directory) == [row]]
                if not hosts and match(NAMES.get(row["account"], row["account"]), discovery, directory=directory) != [row]:
                    continue
            approved.append({"account": row["account"], "hosts": hosts,
                             "environment": row["environment"], "connection_state": state})
    websites = [row for row in approved if row["account"].startswith("website-")]
    if len(websites) <= 20:
        return {"status": "OK", "verified_now": False, "sites": approved}
    # A whole browser export: exact names by state, instead of one entry for each website.
    names = {}
    for row in websites:
        names.setdefault(row["connection_state"], []).extend(row["hosts"][:1])
    return {"status": "OK", "verified_now": False, "sites": [row for row in approved if row not in websites],
            "websites": {"count": len(websites), "hosts_by_state": {state: sorted(hosts) for state, hosts in sorted(names.items())}}}


def check(site, resume=None, *, wait=True):
    if not site.isascii() or len(site) > 253 or (resume is not None and not TASK_ID.fullmatch(resume)):
        return failure("invalid_request")
    literal = site.lower()
    site = NAMES.get(literal, literal)
    if not DOMAIN.fullmatch(site) and not HANDLE.fullmatch(site):
        return failure("use_website_name_only")
    discovery = discover()
    if discovery["status"] != "OK":
        return discovery
    rows = match(site, discovery)
    if site != literal and HANDLE.fullmatch(literal):
        # A configured handle can have the same spelling as a built-in name.
        # Do not silently switch accounts, including when one is paused.
        explicit = [row for row in discovery["accounts"] if row.get("account") == literal]
        if explicit and (len(rows) != 1 or rows[0]["account"] != literal):
            return failure("multiple_approved_accounts")
    if len(rows) != 1:
        return failure("multiple_approved_accounts" if rows else "no_approved_sign_in")
    row = rows[0]
    account = row["account"]
    environment = row["environment"]
    if environment not in {"live", "public-example", "controlled-demo"}:
        return failure("unclassified_connection")
    context = {"account": account, "environment": environment}
    state = row["connection_state"]
    if state == "needs_attention":
        why = {}
        if resume is not None:
            try:
                task = call("task", "get", resume)
                why = stopped(task, account) if task.get("task_id") == resume else {}
            except CALL_ERRORS:
                pass  # The stop itself is already known.
        return failure("existing_challenge", "NEEDS_USER", **why, **context)
    if state not in {"saved_access", "login_recovery_ready"}:
        return failure("connection_unavailable", **context)
    if state == "login_recovery_ready" and row.get("automatic_recovery_available") is not True:
        return failure("connection_unavailable", **context)
    previous = resume is not None
    operation = row.get("session_operation", "status")
    reduced = "session_operation" in row
    if not previous:
        try:
            task = call("task", "submit", "--key", "signin-" + secrets.token_hex(16),
                        "--steps", account + ":" + operation, *(["--session-site", site] if reduced else []))
        except CALL_ERRORS:
            return failure("submission_unconfirmed", "RETRYABLE", **context)
        resume = task.get("task_id")
        if task.get("status") in ("DENIED", "NEEDS_USER"):
            if isinstance(resume, str) and TASK_ID.fullmatch(resume):
                context["task_id"] = resume
            return failure("submission_refused", task["status"], **context)
        if not isinstance(resume, str) or not TASK_ID.fullmatch(resume):
            return failure("task_unconfirmed", "RETRYABLE", **context)
    context["task_id"] = resume
    # Short-lived tools can receive the original handle before the first
    # wait. A later poll can only read that handle, never resubmit the login.
    if not wait and not previous:
        return result_for(task, context, row, site, previous)
    recovered = False
    windows = 3 if wait else 1
    for window in range(windows):
        try:
            task = (call("task", "wait", resume, "--timeout", "60") if wait
                    else call("task", "get", resume))
        except subprocess.TimeoutExpired:
            task = None
        except CALL_ERRORS:
            return failure("wait_interrupted", "RETRYABLE", **context)
        # A lost read does not cancel the accepted task. Spend at most one
        # remaining window reconnecting. Never retry the submission above.
        if task is None or task == {"status": "RETRYABLE", "reason": "service_unavailable"}:
            if recovered or window == windows - 1:
                return failure("wait_interrupted", "RETRYABLE", **context)
            recovered = True
            time.sleep(0.25 + secrets.randbelow(250) / 1000)
            continue
        answer = result_for(task, context, row, site, previous)
        if (answer.get("reason") or answer["status"] not in {"QUEUED", "RUNNING", "RETRYABLE"}
                or task.get("wait_timed_out") is not True or window == windows - 1):
            return answer


def result_for(task, context, row, site, previous):
    """Validate the same service proof for synchronous and short tool calls."""
    account, environment = context["account"], context["environment"]
    operation = row.get("session_operation", "status")
    reduced = "session_operation" in row
    if not isinstance(task.get("status"), str):
        return failure("task_mismatch", **context)
    if task.get("status") == "DENIED":
        return failure("permission_denied", **context)
    if task.get("status") == "NEEDS_USER" and not task.get("task_id"):
        return failure("account_access_unavailable", "NEEDS_USER", **context)
    if task.get("status") == "RETRYABLE" and not task.get("task_id"):
        return failure("wait_interrupted", "RETRYABLE", **context)
    if task.get("task_id") != context["task_id"] or type(task.get("total")) is not int or task["total"] != 1:
        return failure("task_mismatch", **context)
    status = task.get("status")
    if status in {"QUEUED", "RUNNING", "RETRYABLE"}:
        health = task.get("background_recovery")
        if isinstance(health, dict) and health.get("status") == "STOPPED":
            return failure("background_worker_stopped", "RETRYABLE", **context)
        return {"status": status, **context}
    blocked = task.get("blocked")
    if status == "NEEDS_USER" and isinstance(blocked, dict) and blocked.get("account") == account:
        return failure("existing_challenge", "NEEDS_USER", **stopped(task, account), **context)
    results = task.get("results")
    if (status != "COMPLETED" or type(task.get("progress")) is not int or task["progress"] != 1
            or not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict)):
        return failure("sign_in_unconfirmed", **context)
    result = results[0]
    if (result.get("account") != account or result.get("operation") != operation
            or result.get("session_site") != (site if reduced else None)
            or result.get("status") != "COMPLETED" or result.get("environment") != environment
            or result.get("environment_source") != "connector-configuration"):
        return failure("task_mismatch", **context)
    data = result.get("data")
    if not isinstance(data, dict):
        return failure("sign_in_unconfirmed", **context)
    if reduced:
        confirmed = set(data) == {"authenticated"} and data["authenticated"] is True
    elif row["sign_in_proof"] == "username":
        confirmed = (set(data) == {"username"} and isinstance(data["username"], str)
                     and bool(data["username"].strip()))
    else:
        confirmed = data.get("authenticated") is True
    if not confirmed:
        return failure("sign_in_unconfirmed", **context)
    if previous:
        return {"status": "COMPLETED", "verified_now": False, "authenticated_during_task": True, **context}
    return {"status": "COMPLETED", "authenticated": True, **context}


def main(args):
    start = len(args) == 2 and args[1] == "--start"
    follow = len(args) == 3 and args[1] in ("--resume", "--poll")
    if len(args) != 1 and not start and not follow:
        return failure("expected_website_and_optional_task_id")
    try:
        if args in (["--sites"], ["--available"]):
            return sites(available=args[0] == "--available")
        result = check(args[0], args[2] if follow else None, wait=len(args) == 1 or args[1] == "--resume")
    except CALL_ERRORS:
        result = failure("account_access_unavailable", "RETRYABLE")
    if follow and result.get("status") == "RETRYABLE" and TASK_ID.fullmatch(args[2]):
        # If discovery itself failed, the ticket is all we can preserve.
        # Do not infer that the website or grant still matches.
        result["task_id"] = args[2]
    return result


if __name__ == "__main__":
    response = main(sys.argv[1:])
    print(json.dumps(response))
    accepted = len(sys.argv) == 3 and sys.argv[2] == "--start" and response["status"] in {"QUEUED", "RUNNING"}
    sys.exit(0 if accepted or response["status"] in {"OK", "COMPLETED"} else 2)
