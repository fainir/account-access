"""Sign in via this host's approved Account Access operations. No vault or browser access."""

import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

ACCESS = Path(__file__).resolve().parents[2] / "account-access/scripts/access"
TASK_ID = re.compile("[0-9a-f]{32}")
HANDLE = re.compile("[a-z][a-z0-9_-]{0,63}")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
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


def match(site, discovery):
    candidates = []
    for row in discovery["accounts"]:
        account = row["account"]
        if not HANDLE.fullmatch(account) or row.get("route") != "browser":
            continue
        if row.get("environment_source") != "connector-configuration":
            continue
        if not any(op.get("name") == "status" for op in row["operations"]):
            continue
        if "sign_in_origins" in row or "sign_in_proof" in row:
            # Never fall back from an explicit service decision to legacy routing.
            origins = row.get("sign_in_origins")
            if not isinstance(origins, list) or not origins:
                continue
            if site != account and "https://" + site not in origins:
                continue
            proof = row.get("sign_in_proof")
            if proof != "authenticated" and not (proof == "username" and account in USERNAME_STATUS):
                continue
        else:
            if (discovery.get("service_version") != "0.8.0" or row.get("environment") != "live"
                    or site not in LEGACY.get(account, ())):
                continue
            label, description = PROFILE[account]
            if row.get("label") != label or row["operations"] != [{"name": "status", "description": description}]:
                continue
            proof = "username" if account in USERNAME_STATUS else "authenticated"
        candidates.append({**row, "sign_in_proof": proof})
    # Harel provides two separately enrolled methods for the same service.
    # Prefer the owner's email route. Never send a second challenge as fallback.
    if (site == "www.harel-group.co.il" and len(candidates) == 2
            and {r["account"] for r in candidates} == {"personal-harel", "personal-harel-sms-login"}):
        return [r for r in candidates if r["account"] == "personal-harel"]
    return candidates


def check(site, resume=None):
    if not site.isascii() or len(site) > 253 or (resume is not None and not TASK_ID.fullmatch(resume)):
        return failure("invalid_request")
    site = NAMES.get(site.lower(), site.lower())
    if not DOMAIN.fullmatch(site) and not HANDLE.fullmatch(site):
        return failure("use_website_name_only")
    discovery = call("accounts")
    if discovery.get("status") != "OK":
        status = discovery.get("status")
        return failure("account_access_unavailable", status if status in {"DENIED", "NEEDS_USER"} else "RETRYABLE")
    rows = match(site, discovery)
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
        return failure("existing_challenge", "NEEDS_USER", **context)
    if state not in {"saved_access", "login_recovery_ready"}:
        return failure("connection_unavailable", **context)
    if state == "login_recovery_ready" and row.get("automatic_recovery_available") is not True:
        return failure("connection_unavailable", **context)
    previous = resume is not None
    if not previous:
        try:
            task = call("task", "submit", "--key", "signin-" + secrets.token_hex(16),
                        "--steps", account + ":status")
        except CALL_ERRORS:
            return failure("submission_unconfirmed", "RETRYABLE", **context)
        if task.get("status") in {"DENIED", "NEEDS_USER"} and not task.get("task_id"):
            return failure("submission_refused", task["status"], **context)
        resume = task.get("task_id")
        if not isinstance(resume, str) or not TASK_ID.fullmatch(resume):
            return failure("task_unconfirmed", "RETRYABLE", **context)
    context["task_id"] = resume
    try:
        task = call("task", "wait", resume, "--timeout", "60")
    except CALL_ERRORS:
        return failure("wait_interrupted", "RETRYABLE", **context)
    if task.get("status") == "DENIED":
        return failure("permission_denied", **context)
    if task.get("status") == "RETRYABLE" and not task.get("task_id"):
        return failure("wait_interrupted", "RETRYABLE", **context)
    if task.get("task_id") != resume or task.get("total") != 1:
        return failure("task_mismatch")
    status = task.get("status")
    if status in {"QUEUED", "RUNNING", "RETRYABLE"}:
        return {"status": status, **context}
    if status == "NEEDS_USER" and (task.get("blocked") or {}).get("account") == account:
        return failure("existing_challenge", "NEEDS_USER", **context)
    if status != "COMPLETED" or task.get("progress") != 1 or len(task["results"]) != 1:
        return failure("sign_in_unconfirmed", **context)
    result = task["results"][0]
    if (result.get("account") != account or result.get("operation") != "status"
            or result.get("status") != "COMPLETED" or result.get("environment") != environment
            or result.get("environment_source") != "connector-configuration"):
        return failure("task_mismatch")
    data = result["data"]
    if row["sign_in_proof"] == "username":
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
    if len(args) not in (1, 3) or (len(args) == 3 and args[1] != "--resume"):
        return failure("expected_website_and_optional_resume_id")
    try:
        return check(args[0], args[2] if len(args) == 3 else None)
    except CALL_ERRORS:
        return failure("account_access_unavailable", "RETRYABLE")


if __name__ == "__main__":
    response = main(sys.argv[1:])
    print(json.dumps(response))
    sys.exit(0 if response["status"] == "COMPLETED" else 2)
