"""Owner-only Google Authenticator transfer import, with bounded protobuf parsing.

Interoperability format: the original research linked from google/google-
authenticator-android#118. Google does not publish a supported migration API.
Complete single- or multi-image exports are accepted. Only standard SHA-1, six-digit
TOTP keys can be connected. Other keys are named and left out.
"""

import base64
import binascii
import hashlib
import re
import secrets
import time
from contextlib import ExitStack
from urllib.parse import parse_qs, urlsplit

from .errors import AccessError
from .models import BrowserAccount

MAX_PARTS = 16
MAX_EXPORT_BYTES = 60000
MAX_ACCOUNTS = 100
WEBSITE_SOURCE = re.compile(r"(website-[a-f0-9]{24})-totp")


def _bindings(config, source_id):
    return {key: config.fingerprint(key) for key, spec in config.accounts.items()
            if isinstance(spec, BrowserAccount) and spec.login and source_id in spec.login.sources()}


def _login_revisions(db, bindings):
    # Connector fingerprints survive login edits and removal. Each saved login
    # is sealed anew, so even restoring the same login invalidates an old review.
    revisions = {}
    for account in bindings:
        row = db.execute("SELECT value FROM records WHERE id=?", ("credential:" + account,)).fetchone()
        revisions[account] = hashlib.sha256(row[0]).hexdigest() if row else None
    return revisions


def _login_selected(store, config, bindings):
    # A new standard profile only describes a form. It cannot be a transfer
    # target until an actual login has been selected for this domain.
    for key in bindings:
        spec = config.accounts[key]
        if spec.login_challenge in {"standard-v1", "website-v1"} and not spec.login.credential_ready(store.get("credential:" + key) or {}):
            return False
    return True


def _commit(store, ident, staged, chosen, *, previous=None, updated=None, websites=()):
    from .factors import replace_source
    with (store.db() if updated is None else store.configuring(updated)) as db:
        # Login edits need not take the source lock. Serialize this last check
        # with those writers and validate the entire selection before any write.
        db.execute("BEGIN IMMEDIATE")
        for source_id in chosen:
            snapshot = staged["sources"][source_id] if staged.get("batch") else staged
            if snapshot.get("login_revisions") != _login_revisions(db, snapshot["bindings"]):
                raise AccessError("DENIED", "authenticator_selection_changed")
        if staged["expires"] <= time.time():
            raise AccessError("DENIED", "authenticator_preview_expired")
        for source_id, seed in chosen.items():
            replace_source(store, source_id, {"seed": seed}, db=db)
        for account in websites:
            from .website import _publish
            _publish(store, previous, updated, account, db)
        store.put("authenticator-import:" + ident, None, db=db)


def _fields(data):
    offset = 0

    def varint():
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            if offset >= len(data):
                raise ValueError()
            byte = data[offset]
            offset += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                if value > (1 << 64) - 1:
                    raise ValueError()
                return value
        raise ValueError()

    fields = {}
    while offset < len(data):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        if not 1 <= number < 1 << 29:
            raise ValueError()
        if wire == 0:
            value = varint()
        elif wire in {1, 2, 5}:
            length = varint() if wire == 2 else 8 if wire == 1 else 4
            if length > 16384 or offset + length > len(data):
                raise ValueError()
            value = data[offset:offset + length]
            offset += length
        else:
            raise ValueError()
        fields.setdefault(number, []).append(value)
    return fields


def _one(fields, number, default=None):
    values = fields.get(number, [default])
    if len(values) != 1:
        raise ValueError()
    return values[0]


def _label(value, seed):
    label = "".join(c for c in value.decode("utf-8") if c.isprintable())[:120].strip()
    # A shorter key is never used, and replacing one or two letters would only garble the name.
    return label.replace(seed, "[hidden]") if len(seed) >= 16 else label


def _parse_part(uri):
    try:
        if not isinstance(uri, str) or len(uri) > 32000:
            raise ValueError()
        url = urlsplit(uri)
        query = parse_qs(url.query, strict_parsing=True)
        if (url.scheme != "otpauth-migration" or url.netloc != "offline" or url.path
                or url.fragment or set(query) != {"data"} or len(query["data"]) != 1):
            raise ValueError()
        payload = _fields(base64.b64decode(query["data"][0], validate=True))
        # A later app version may add fields. Protocol Buffers readers skip the ones they do not know.
        if _one(payload, 2, 1) not in {1, 2}:
            raise ValueError()
        size, index, batch_id = _one(payload, 3, 1), _one(payload, 4, 0), _one(payload, 5)
        if (type(size) is not int or not 0 <= size <= MAX_PARTS
                or type(index) is not int or not 0 <= index < max(size, 1)
                or (batch_id is not None and type(batch_id) is not int)
                or (size > 1 and batch_id is None)):
            raise ValueError()
        parameters = payload.get(1, [])
        if not 1 <= len(parameters) <= MAX_ACCOUNTS:
            raise ValueError()
        result = []
        for parameter in parameters:
            item = _fields(parameter)
            secret = _one(item, 1)
            if not isinstance(secret, bytes) or not secret:
                raise ValueError()
            supported = (10 <= len(secret) <= 128 and _one(item, 4) == 1 and _one(item, 5) == 1
                         and _one(item, 6) == 2 and _one(item, 7, 0) == 0)
            seed = base64.b32encode(secret).decode().rstrip("=")
            issuer, name = (_label(_one(item, field, b""), seed) for field in (3, 2))
            result.append({"seed": seed, "label": " · ".join(dict.fromkeys(filter(None, [issuer, name]))) or "Authenticator account",
                           "issuer": issuer, "name": name, "supported": supported})
        return {"size": max(size, 1), "index": index, "batch_id": batch_id, "items": result}
    except AccessError:
        raise
    except (ValueError, TypeError, AttributeError, UnicodeError, binascii.Error):
        raise AccessError("DENIED", "invalid_authenticator_export") from None


def parse_many(uris):
    if (type(uris) is not list or not 1 <= len(uris) <= MAX_PARTS
            or any(type(uri) is not str or not uri.isascii() or len(uri) > 32000 for uri in uris)
            or sum(len(uri) for uri in uris) > MAX_EXPORT_BYTES):
        raise AccessError("DENIED", "invalid_authenticator_export")
    parts = [_parse_part(uri) for uri in uris]
    first = parts[0]
    if len(parts) != first["size"]:
        raise AccessError("DENIED", "authenticator_export_incomplete")
    if (any(part["size"] != first["size"] or part["batch_id"] != first["batch_id"] for part in parts)
            or {part["index"] for part in parts} != set(range(first["size"]))):
        raise AccessError("DENIED", "authenticator_export_mismatch")
    result = [item for part in sorted(parts, key=lambda part: part["index"]) for item in part["items"]]
    if len(result) > MAX_ACCOUNTS:
        raise AccessError("DENIED", "invalid_authenticator_export")
    if not any(item["supported"] for item in result):
        raise AccessError("DENIED", "unsupported_authenticator_settings")
    return result


def parse(uri):
    return parse_many([uri])


def _usable(items):
    """Keys this app can use, and the names of the others. One unusual key must not block the rest."""
    return ([{"seed": item["seed"], "label": item["label"]} for item in items if item["supported"]],
            [item["label"] for item in items if not item["supported"]])


def preview(store, source_id, uri):
    source = store.config().code_sources.get(source_id) if isinstance(source_id, str) else None
    if not source or source.kind != "totp":
        raise AccessError("DENIED", "unknown_authenticator_source")
    items, unsupported = _usable(parse_many(uri) if type(uri) is list else parse(uri))
    ident = secrets.token_hex(24)
    with store.lock("catalog"), store.lock("authenticator-import"), store.lock("source:" + source_id):
        config = store.config()
        current = config.code_sources.get(source_id)
        if current is None or current.model_dump() != source.model_dump():
            raise AccessError("DENIED", "authenticator_selection_changed")
        generation = store.get("source-generation:" + source_id)
        bindings = _bindings(config, source_id)
        if not _login_selected(store, config, bindings):
            raise AccessError("DENIED", "unknown_authenticator_source")
        with store.db() as db:
            db.execute("BEGIN IMMEDIATE")
            live = 0
            for row in db.execute("SELECT id,value FROM records WHERE id LIKE 'authenticator-import:%'").fetchall():
                staged = store.unseal(row["id"], row["value"])
                if not staged or staged["expires"] <= time.time():
                    db.execute("DELETE FROM records WHERE id=?", (row["id"],))
                else:
                    live += 1
            if live >= 8:
                raise AccessError("DENIED", "too_many_import_previews")
            store.put("authenticator-import:" + ident, {"source": source_id,
                      "source_config": source.model_dump(), "items": items,
                      "bindings": bindings, "login_revisions": _login_revisions(db, bindings),
                      "source_generation": generation,
                      "expires": time.time() + 600}, db=db)
    return {"status": "PREVIEW", "id": ident, "expires_in": 600, "unsupported": unsupported,
            "accounts": [{"index": i, "label": item["label"]} for i, item in enumerate(items)]}


def apply(store, ident, index):
    if (not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{48}", ident)
            or type(index) is not int or not 0 <= index < 100):
        raise AccessError("DENIED", "invalid_authenticator_selection")
    from .factors import source_mutation, totp_seed
    with store.lock("catalog"), store.lock("authenticator-import"):
        staged = store.get("authenticator-import:" + ident)
        if not staged or staged["expires"] <= time.time():
            raise AccessError("DENIED", "authenticator_preview_expired")
        if staged.get("batch"):
            raise AccessError("DENIED", "invalid_authenticator_selection")
        source_id = staged["source"]
        with source_mutation(store, source_id):
            if staged["expires"] <= time.time():
                raise AccessError("DENIED", "authenticator_preview_expired")
            config = store.config()
            source = config.code_sources.get(source_id)
            if (not source or source.model_dump() != staged["source_config"] or index >= len(staged["items"])
                    or _bindings(config, source_id) != staged["bindings"]
                    or store.get("source-generation:" + source_id) != staged.get("source_generation")):
                raise AccessError("DENIED", "authenticator_selection_changed")
            seed = totp_seed(staged["items"][index]["seed"])
            _commit(store, ident, staged, {source_id: seed})
        store.audit("owner", "", "", "factor_enrolled", "totp")
    _continue(store, [source_id])
    return {"status": "ENROLLED", "source": source_id, "kind": "totp"}


def _continue(store, sources):
    """A website that waits for this key signs in without another step by its owner."""
    from .website import authenticator_ready
    authenticator_ready(store, [match[1] for match in map(WEBSITE_SOURCE.fullmatch, sources) if match])


def discard(store, ident):
    if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{48}", ident):
        raise AccessError("DENIED", "invalid_authenticator_selection")
    with store.lock("authenticator-import"):
        store.put("authenticator-import:" + ident, None)
    return {"status": "DISCARDED"}


def _websites(store, config):
    """Added websites with a saved login and no authenticator yet. One transfer can connect any of them."""
    from .website import POLICY
    with store.reading():
        return {account + "-totp": account for account, spec in config.accounts.items()
                if isinstance(spec, BrowserAccount) and spec.login_challenge == POLICY
                and "totp" not in spec.login.factors and account + "-totp" not in config.code_sources
                and spec.login.credential_ready(store.get("credential:" + account) or {})}


def _plain(value):
    return re.sub(r"[\W_]", "", value.casefold())


def _names(login_url):
    """How a key's label can name this website: github, github.com or its full host."""
    from .website_network import shared
    host = urlsplit(login_url).hostname or ""
    names = {_plain(host)}
    while not shared(parent := host.partition(".")[2]):
        host = parent
        names.add(_plain(host))
    return names | {_plain(host.partition(".")[0])}


def _suggest(items, targets, saved):
    """The one website that each key's own label names. A suggestion only: the owner reviews every match.

    When several logins or keys fit, the saved username decides. Without exactly one answer there is no suggestion.
    A website that already has a key is only suggested for that same key. Only the owner replaces a working one.
    """
    owners = {}
    for target, seed in saved.items():
        owners.setdefault(seed, []).append(target)
    result = {}
    for index, item in enumerate(items):
        if len(owners.get(item["seed"], [])) == 1:
            result.setdefault(index, owners.pop(item["seed"])[0])
    found, known = {}, set(saved.values())
    for index, item in enumerate(items):
        if item["seed"] in known:
            continue
        service, separator, user = item["name"].partition(":")
        service, user = item["issuer"] or (service if separator else ""), (user if separator else item["name"]).strip().casefold()
        fits = [target for target, (names, _) in targets.items() if service and _plain(service) in names]
        same = [target for target in fits if user and targets[target][1] == user]
        for target in same if len(same) == 1 else fits if len(fits) == 1 else []:
            found.setdefault(target, []).append((index, targets[target][1] == user))
    for target, keys in found.items():
        keys = keys if len(keys) == 1 else [key for key in keys if key[1]]
        # A connected website still counts above, so its key is never offered to a similar one instead.
        if len(keys) == 1 and target not in saved:
            result[keys[0][0]] = target
    return result


def batch_preview(store, uris):
    """One complete transfer for every website with a saved login.

    Public labels only suggest a match for owner review, they never decide it. No source,
    account, credential or grant is created by the preview.
    """
    parsed = parse_many(uris)
    items, unsupported = _usable(parsed)
    ident = secrets.token_hex(24)
    with store.lock("catalog"), store.lock("authenticator-import"):
        config = store.config()
        candidates = {key: source for key, source in config.code_sources.items()
                      if source.kind == "totp" and (bindings := _bindings(config, key))
                      and _login_selected(store, config, bindings)}
        websites = _websites(store, config)
        if not candidates and not websites:
            raise AccessError("DENIED", "unknown_authenticator_source")
        snapshots = {}
        public_sources = []
        from .password_import import _allow_open_files
        _allow_open_files(len(candidates))
        with ExitStack() as held:
            for key in sorted(candidates):
                held.enter_context(store.lock("source:" + key))
            current = store.config()
            for key, source in candidates.items():
                bindings = _bindings(config, key)
                if current.code_sources.get(key) != source or _bindings(current, key) != bindings:
                    raise AccessError("DENIED", "authenticator_selection_changed")
                snapshots[key] = {"source_config": source.model_dump(), "bindings": bindings,
                                  "source_generation": store.get("source-generation:" + key)}
            # These have no authenticator source yet. Importing a key creates it.
            for key, account in websites.items():
                snapshots[key] = {"website": account, "bindings": {account: config.fingerprint(account)},
                                  "source_generation": None}
            targets, saved = {}, {}
            with store.reading():
                for key, snapshot in snapshots.items():
                    accounts = list(snapshot["bindings"])
                    if seed := (store.get("source:" + key) or {}).get("seed"):
                        saved[key] = seed
                    public_sources.append({"id": key, "accounts": accounts, "connected": key in saved,
                                           "label": ", ".join(config.accounts[account].label for account in accounts)})
                    credential = store.get("credential:" + accounts[0]) or {}
                    targets[key] = (_names(config.accounts[accounts[0]].login_url), str(credential.get("username", "")).casefold())
                    if "website" in snapshot:
                        snapshot["source_generation"] = store.get("source-generation:" + key)
            suggested = _suggest([item for item in parsed if item["supported"]], targets, saved)
            with store.db() as db:
                db.execute("BEGIN IMMEDIATE")
                live = 0
                for row in db.execute("SELECT id,value FROM records WHERE id LIKE 'authenticator-import:%'").fetchall():
                    staged = store.unseal(row["id"], row["value"])
                    if not staged or staged["expires"] <= time.time():
                        db.execute("DELETE FROM records WHERE id=?", (row["id"],))
                    else:
                        live += 1
                if live >= 8:
                    raise AccessError("DENIED", "too_many_import_previews")
                for snapshot in snapshots.values():
                    snapshot["login_revisions"] = _login_revisions(db, snapshot["bindings"])
                store.put("authenticator-import:" + ident,
                          {"batch": True, "items": items, "sources": snapshots,
                           "expires": time.time() + 600}, db=db)
    return {"status": "PREVIEW", "id": ident, "expires_in": 600, "unsupported": unsupported,
            "accounts": [{"index": i, "label": item["label"], **({"suggested": suggested[i]} if i in suggested else {})}
                         for i, item in enumerate(items)],
            "sources": public_sources}


def batch_apply(store, ident, selections):
    """Validate every selected binding before atomically saving any key."""
    if (not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{48}", ident)
            or type(selections) is not list or not 1 <= len(selections) <= MAX_ACCOUNTS):
        raise AccessError("DENIED", "invalid_authenticator_selection")
    if any(type(selection) is not dict or set(selection) != {"source", "index"} or not isinstance(selection["source"], str)
           for selection in selections):
        raise AccessError("DENIED", "invalid_authenticator_selection")
    from .factors import source_mutation, totp_seed
    from .password_import import _allow_open_files
    from .website import with_authenticator
    _allow_open_files(3 * len(selections))
    with ExitStack() as held:
        # A website's own lock comes before the catalog, as for every other change to it.
        for account in sorted({match[1] for selection in selections if (match := WEBSITE_SOURCE.fullmatch(selection["source"]))}):
            held.enter_context(store.lock("account:" + account))
        held.enter_context(store.lock("catalog"))
        held.enter_context(store.lock("authenticator-import"))
        staged = store.get("authenticator-import:" + ident)
        if not staged or staged["expires"] <= time.time():
            raise AccessError("DENIED", "authenticator_preview_expired")
        if staged.get("batch") is not True:
            raise AccessError("DENIED", "invalid_authenticator_selection")
        chosen = {}
        indices = set()
        for selection in selections:
            source_id, index = selection["source"], selection["index"]
            if (source_id not in staged["sources"] or source_id in chosen
                    or type(index) is not int or not 0 <= index < len(staged["items"]) or index in indices):
                raise AccessError("DENIED", "invalid_authenticator_selection")
            indices.add(index)
            chosen[source_id] = totp_seed(staged["items"][index]["seed"])
        for source_id in sorted(chosen):
            held.enter_context(source_mutation(store, source_id))
        config = store.config()
        websites = []
        for source_id in chosen:
            snapshot = staged["sources"][source_id]
            source, account = config.code_sources.get(source_id), snapshot.get("website")
            if account is not None:
                websites.append(account)
                same = source is None and account in config.accounts and config.fingerprint(account) == snapshot["bindings"][account]
            else:
                same = (source is not None and source.kind == "totp" and source.model_dump() == snapshot["source_config"]
                        and _bindings(config, source_id) == snapshot["bindings"])
            if not same or store.get("source-generation:" + source_id) != snapshot["source_generation"]:
                raise AccessError("DENIED", "authenticator_selection_changed")
        _commit(store, ident, staged, chosen, previous=config, websites=websites,
                updated=with_authenticator(config, websites) if websites else None)
        for source_id in chosen:
            store.audit("owner", "", "", "factor_enrolled", "totp")
    _continue(store, chosen)
    return {"status": "ENROLLED", "sources": list(chosen), "kind": "totp"}
