"""Informational network changes from retained, credential-attributed evidence.

No login assessment or access decision depends on these observations.
"""

from datetime import timedelta

from .network import ip_scope
from .security import parse_time, safe_ip, utcnow


def source_observations(history):
    """Read existing coverage; never infer a connection IP from another request."""
    for row in history.records:
        kind = row["kind"]
        if kind in ("rest_request", "rest_action", "login_success"):
            yield row.get("user_id"), row.get("token_id"), row.get("source_ip"), row["timestamp"], kind
        elif kind in ("token_baseline", "new_token", "token_updated"):
            token = row.get("metadata") or {}
            yield (row.get("user_id"), token.get("token_id"), token.get("last_used_ip"),
                   token.get("last_used_at") or row["timestamp"], "ha_inventory")
    for row in history.sessions:
        yield row.get("user_id"), row.get("token_id"), row.get("source_ip"), row.get("first_observed_at"), "websocket"
    for row in (history.previous or {}).values():
        yield row.get("user_id"), row.get("token_id"), row.get("last_used_ip"), row.get("last_used_at"), "ha_inventory"


def pending_ips(history):
    """Include retained evidence outside the dashboard's latest 100 records."""
    result = set()
    for uid, tid, ip, stamp, source in source_observations(history):
        observed = parse_time(stamp)
        if not uid or not tid or ip_scope(ip) != "public" or not observed:
            continue
        state = history.network_activity.get(tid, {})
        last_stamp = parse_time(state.get("observed_at"))
        if last_stamp and (observed < last_stamp or (
                observed == last_stamp and f"{ip}|{source}" in state.get("sources_at_timestamp", []))):
            continue
        result.add(ip)
    return list(result)


def observe_network_activity(history, now=None):
    """Compare resolved networks per credential; seed existing history quietly.

    A failed/missing lookup supplies no evidence. If an older source resolves
    after newer evidence was assessed, do not rewrite the network timeline.
    """
    now = now or utcnow()
    cutoff = now - timedelta(days=history.retention_days)
    initial = not history.network_baseline_initialized
    if initial:
        history.network_tracking_started_at = now.isoformat()
    observations = sorted(
        ((parse_time(stamp), uid, tid, safe_ip(ip), source)
         for uid, tid, ip, stamp, source in source_observations(history)
         if uid and tid and ip_scope(ip) == "public" and parse_time(stamp)),
        key=lambda row: row[0],
    )
    for stamp, uid, tid, ip, source in observations:
        if not cutoff <= stamp <= now:
            continue
        context = history.ip_context.get(ip, {})
        if context.get("lookup_status") != "available":
            continue
        network = context.get("asn") or (context.get("organisation") or "").casefold()
        country = context.get("country_code") or (context.get("country") or "").casefold()
        if not network and not country:
            continue
        state = history.network_activity.setdefault(tid, {
            "user_id": uid, "seen_networks": {}, "seen_countries": {}, "recent_notices": {},
        })
        if state["user_id"] != uid:
            continue
        last_stamp = parse_time(state.get("observed_at")) or cutoff - timedelta(seconds=1)
        source_key = f"{ip}|{source}"
        if stamp < last_stamp or (stamp == last_stamp and source_key in state.get("sources_at_timestamp", [])):
            continue
        for collection in ("seen_networks", "seen_countries", "recent_notices"):
            state[collection] = {key: value for key, value in state[collection].items()
                                 if (parse_time(value) or cutoff - timedelta(seconds=1)) >= cutoff}
        previous = state.get("last", {})
        def changed(primary, fallback):
            for field in (primary, fallback):
                old, new = previous.get(field), context.get(field)
                if old and new:
                    return str(old).casefold() != str(new).casefold()
            return False

        network_changed = changed("asn", "organisation")
        country_changed = changed("country_code", "country")
        network_keys = [str(context[key]).casefold() for key in ("asn", "organisation") if context.get(key)]
        country_keys = [str(context[key]).casefold() for key in ("country_code", "country") if context.get(key)]
        unfamiliar_network = bool(network_changed and not any(key in state["seen_networks"] for key in network_keys))
        unfamiliar_country = bool(country_changed and not any(key in state["seen_countries"] for key in country_keys))
        current = {"source_ip": ip, "network": network, "country_key": country,
                   **{key: context.get(key) for key in ("asn", "organisation", "country", "country_code")}}
        # Repeated switches between concurrent clients should not flood history.
        signature = "|".join(str(value or "") for value in (
            previous.get("network"), network, previous.get("country_key"), country))
        last_notice = parse_time(state["recent_notices"].get(signature))
        if (not initial and stamp >= (parse_time(history.network_tracking_started_at) or now)
                and (network_changed or country_changed)
                and (not last_notice or stamp - last_notice >= timedelta(hours=24))):
            messages = []
            if network_changed:
                messages.append("ISP / network not previously seen for this credential" if unfamiliar_network
                                else "Different previously seen ISP / network")
            if country_changed:
                messages.append("Different country for this credential")
            history.add("network_notice", uid, now=stamp, token_id=tid, source_ip=ip,
                        observed_via=source, notice_level="information", messages=messages,
                        network_changed=network_changed, country_changed=country_changed,
                        unfamiliar_network=unfamiliar_network, unfamiliar_country=unfamiliar_country,
                        previous_network=previous.copy(), current_network=current.copy(),
                        assessed_at=now.isoformat(),
                        meaning="Network context changed; this is not a security assessment. ISP is approximated by ASN / organisation; IP locations are approximate.")
            state["recent_notices"][signature] = stamp.isoformat()
        for collection, keys in (("seen_networks", network_keys), ("seen_countries", country_keys)):
            for value in keys:
                state[collection][value] = stamp.isoformat()
        # Missing fields must not erase the last known value for that dimension.
        if network:
            if network_changed:
                for key in ("network", "asn", "organisation"):
                    previous.pop(key, None)
            previous.update({key: current[key] for key in ("network", "asn", "organisation") if current[key]})
        if country:
            if country_changed:
                for key in ("country_key", "country", "country_code"):
                    previous.pop(key, None)
            previous.update({key: current[key] for key in ("country_key", "country", "country_code") if current[key]})
        previous["source_ip"] = ip
        same_timestamp = state.get("sources_at_timestamp", []) if stamp == last_stamp else []
        state.update(last=previous, observed_at=stamp.isoformat(),
                     sources_at_timestamp=(same_timestamp + [source_key])[-100:])
        for collection in ("seen_networks", "seen_countries", "recent_notices"):
            while len(state[collection]) > 100:
                del state[collection][next(iter(state[collection]))]
        while len(history.network_activity) > 1000:
            del history.network_activity[next(iter(history.network_activity))]
    history.network_baseline_initialized = True


def notices(history, user_id=None, token_id=None, limit=100):
    rows = [history.describe_record(row) for row in reversed(history.records)
            if row["kind"] == "network_notice"
            and (not user_id or row["user_id"] == user_id)
            and (not token_id or row.get("token_id") == token_id)]
    rows.sort(key=lambda row: row["timestamp"], reverse=True)
    return {"network_notices": rows[:limit], "network_notices_total": len(rows),
            "network_notices_truncated": len(rows) > limit}
