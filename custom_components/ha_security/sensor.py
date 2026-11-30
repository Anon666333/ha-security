"""Read-only per-user security observation entities."""

from homeassistant.components.sensor import SensorEntity, SensorDeviceClass
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import device_registry as dr

from .const import DOMAIN
from .risk import summary as login_summary, parse_time
from .network_activity import notices

LOGIN_METRICS = ("successful_logins_24h", "last_successful_login", "correlated_failed_attempts_24h", "security_status")

METRICS = ("refresh_tokens", "last_token_use", "last_service_call",
           "recently_observed", "known_ip_count", "new_observation_count",
           "recently_used_tokens", "active_websocket_connections", "session_history_count") + LOGIN_METRICS


async def async_setup_entry(hass, entry, async_add_entities):
    """Discover users on successful snapshots and reconcile removed users."""
    monitor = hass.data[DOMAIN]
    entities = {}
    registry = er.async_get(hass)
    devices = dr.async_get(hass)
    overview = SecurityOverviewSensor(monitor)
    global_entities = [GlobalLoginSensor(monitor, metric) for metric in ("successful_logins_24h", "failed_login_attempts_24h", "security_status")]
    async_add_entities([overview, *global_entities])

    async def reconcile():
        if monitor.last_scan_success:
            users = {row["user_id"]: row for row in monitor.snapshot["users"]}
            for uid, user in users.items():
                devices.async_get_or_create(
                    config_entry_id=entry.entry_id,
                    identifiers={(DOMAIN, f"user_{uid}")},
                    name=user["name"] or uid,
                    manufacturer="Home Assistant",
                    model="User account",
                    entry_type=dr.DeviceEntryType.SERVICE,
                )
            expected = {f"{DOMAIN}_{uid}_{metric}" for uid in users for metric in METRICS}
            expected.update(entity._attr_unique_id for entity in global_entities)
            for record in er.async_entries_for_config_entry(registry, entry.entry_id):
                if (
                    record.domain == "sensor"
                    and record.platform == DOMAIN
                    and record.unique_id.startswith(f"{DOMAIN}_")
                    and any(record.unique_id.endswith("_" + metric) for metric in METRICS)
                    and record.unique_id not in expected
                    and record.entity_id not in {
                        entity.entity_id for entity in entities.values()
                    }
                ):
                    registry.async_remove(record.entity_id)
            for key in list(entities):
                if key[0] in users:
                    continue
                entity = entities.pop(key)
                await entity.async_remove()
                if entity.entity_id and registry.async_get(entity.entity_id):
                    registry.async_remove(entity.entity_id)
            additions = []
            for user_id in users:
                for metric in METRICS:
                    key = (user_id, metric)
                    if key not in entities:
                        entity = UserTokenSensor(monitor, user_id, metric)
                        entities[key] = entity
                        additions.append(entity)
            if additions:
                async_add_entities(additions)
            expected_devices = {(DOMAIN, f"user_{uid}") for uid in users}
            for device in dr.async_entries_for_config_entry(devices, entry.entry_id):
                owned = {identifier for identifier in device.identifiers
                         if identifier[0] == DOMAIN and identifier[1].startswith("user_")}
                if owned and not owned.intersection(expected_devices):
                    if hasattr(devices, "async_remove_device"):
                        devices.async_remove_device(device.id)
                    else:
                        # Older HA registries permit devices shared by config entries.
                        devices.async_update_device(device.id, remove_config_entry_id=entry.entry_id)
        for entity in (*entities.values(), overview, *global_entities):
            if entity.hass is not None:
                entity.async_write_ha_state()

    entry.async_on_unload(monitor.subscribe(reconcile))
    await reconcile()


class UserTokenSensor(SensorEntity):
    """Expose observations and optional network metadata, never secrets."""

    _attr_should_poll = False
    _attr_icon = "mdi:account-key"
    # Dashboard payloads remain live; retained detail belongs in AuditStore,
    # not in Recorder's repeated state attribute snapshots.
    _unrecorded_attributes = frozenset({
        "active_connections", "session_history", "tokens", "connections",
        "ip_observations", "login_events",
    })

    def __init__(self, monitor, user_id, metric="refresh_tokens"):
        self.monitor = monitor
        self.user_id = user_id
        self.metric = metric
        self._attr_unique_id = f"{DOMAIN}_{user_id}_{metric}"
        if metric in ("last_token_use", "last_service_call", "last_successful_login"):
            self._attr_device_class = SensorDeviceClass.TIMESTAMP
        if metric in ("refresh_tokens", "recently_used_tokens"):
            self._attr_native_unit_of_measurement = "tokens"

    @property
    def _user(self):
        snapshot = self.monitor.snapshot or {"users": []}
        return next((u for u in snapshot["users"] if u["user_id"] == self.user_id), None)

    @property
    def name(self):
        user = self._user
        label = (user and user["name"]) or self.user_id
        return f"HA Security {label} {self.metric.replace('_', ' ').capitalize()}"

    @property
    def device_info(self):
        """Group all metrics by stable HA auth user ID, including after rename."""
        user = self._user
        return dr.DeviceInfo(
            identifiers={(DOMAIN, f"user_{self.user_id}")},
            name=(user and user["name"]) or self.user_id,
            manufacturer="Home Assistant",
            model="User account",
            entry_type=dr.DeviceEntryType.SERVICE,
        )

    @property
    def available(self):
        if self.metric in LOGIN_METRICS:
            return self.monitor.login_status == "observing" and self._user is not None
        if self.metric == "active_websocket_connections":
            return self.monitor.sessions.status == "observing" and self._user is not None
        return self.monitor.last_scan_success and self._user is not None

    @property
    def native_value(self):
        if not self.available:
            return None
        if self.metric in LOGIN_METRICS:
            value = login_summary(self.monitor.history, self.user_id, self.monitor.login_status, include_events=False)[self.metric]
            return parse_time(value) if self.metric == "last_successful_login" else value
        if self.metric == "recently_used_tokens":
            return self.monitor.history.token_activity(
                self.user_id, [row for row in self.monitor.snapshot["tokens"] if row["user_id"] == self.user_id],
                self.monitor.recent_minutes, include_details=False,
            )["recently_used_token_count"]
        if self.metric in ("active_websocket_connections", "session_history_count"):
            detail = self.monitor.sessions.view(self.user_id)
            return detail["active_connection_count"] if self.metric == "active_websocket_connections" else detail["session_history_total"]
        if self.metric != "refresh_tokens":
            value = self.monitor.user_summary(self.user_id)[self.metric]
            if self.metric == "recently_observed":
                return "recently_observed" if value else "not_recently_observed"
            return value
        return sum(
            token["user_id"] == self.user_id
            for token in self.monitor.snapshot["tokens"]
        )

    @property
    def _activity(self):
        tokens = [row for row in self.monitor.snapshot["tokens"]
                  if row["user_id"] == self.user_id]
        return self.monitor.history.token_activity(
            self.user_id, tokens, self.monitor.recent_minutes,
        )

    @property
    def extra_state_attributes(self):
        user = self._user
        if user is None:
            return {}
        attributes = {
            "is_active": user["is_active"],
            "is_owner": user["is_owner"],
            "system_generated": user["system_generated"],
            "last_successful_scan": self.monitor.last_successful_scan,
            "ha_security_metric": self.metric,
            "recent_window_minutes": self.monitor.recent_minutes,
            "user_id": self.user_id,
            "user_name": user["name"] or self.user_id,
        }
        if self.metric in LOGIN_METRICS:
            attributes.update(login_summary(self.monitor.history, self.user_id, self.monitor.login_status, network=self.monitor.expose_network, include_events=self.metric == "security_status"))
            attributes.update(login_tracking_reason=self.monitor.login_reason, login_tracking_started_at=self.monitor.login_started_at)
        if self.metric in ("active_websocket_connections", "session_history_count"):
            attributes.update(self.monitor.sessions.view(self.user_id, self.monitor.expose_network))
        if self.metric == "recently_used_tokens":
            attributes.update({
                "meaning": "Credentials used within the recent window; live connections are not observed",
                "retention_days": self.monitor.history.retention_days,
            })
            if self.monitor.expose_network:
                attributes.update(self._activity)
        if self.metric == "refresh_tokens":
            summary = self.monitor.user_summary(self.user_id)
            attributes.update({
                "recently_observed": summary["recently_observed"],
                "recent_llt_token_count": summary["recent_llt_token_count"],
                "last_token_use": summary["last_token_use"].isoformat() if summary["last_token_use"] else None,
                "last_service_call": summary["last_service_call"].isoformat() if summary["last_service_call"] else None,
                "new_observation_count": summary["new_observation_count"],
                "known_ip_count": summary["known_ip_count"],
            })
            if self.monitor.expose_network:
                attributes.update({
                    "latest_ip": summary["latest_ip"],
                    "latest_client": summary["latest_client"],
                })
        return attributes


class SecurityOverviewSensor(SensorEntity):
    """One entity supplies dashboard totals and session coverage."""

    _attr_should_poll = False
    _attr_name = "HA Security Overview"
    _attr_unique_id = f"{DOMAIN}_overview"
    _attr_icon = "mdi:shield-account"
    _unrecorded_attributes = frozenset({"network_notices"})

    def __init__(self, monitor):
        self.monitor = monitor

    @property
    def available(self):
        return self.monitor.last_scan_success

    @property
    def native_value(self):
        return len((self.monitor.snapshot or {}).get("users", []))

    @property
    def extra_state_attributes(self):
        users = (self.monitor.snapshot or {}).get("users", [])
        return {
            "login_tracking_status": self.monitor.login_status,
            "login_tracking_reason": self.monitor.login_reason,
            "login_tracking_started_at": self.monitor.login_started_at,
            "ha_security_metric": "overview",
            "users": len(users),
            "connected_websockets": sum(row["state"] == "connected" for row in self.monitor.history.sessions)
                if self.monitor.sessions.status == "observing" else None,
            "recently_observed_users": sum(self.monitor.user_summary(user["user_id"])["recently_observed"] for user in users),
            "retained_sessions": sum(row["state"] != "connected" for row in self.monitor.history.sessions),
            "new_observations": sum(row["kind"] in ("new_ip", "new_client", "new_token") for row in self.monitor.history.records),
            "tracking_status": self.monitor.sessions.status,
            "websocket_action_status": self.monitor.sessions.action_status,
            "websocket_action_reason": self.monitor.sessions.action_reason,
            "tracking_reason": self.monitor.sessions.reason,
            "tracking_started_at": self.monitor.sessions.started_at,
            "network_details_enabled": self.monitor.expose_network,
            "network_notice_status": "observing" if self.monitor.enricher else "disabled",
            **(notices(self.monitor.history) if self.monitor.expose_network else {}),
            "last_successful_scan": self.monitor.last_successful_scan,
        }


class GlobalLoginSensor(SensorEntity):
    """Keep unattributed login failures at integration scope."""
    _attr_should_poll = False
    _attr_icon = "mdi:shield-alert"
    _unrecorded_attributes = frozenset({"login_events"})

    def __init__(self, monitor, metric):
        self.monitor, self.metric = monitor, metric
        self._attr_unique_id = f"{DOMAIN}_global_{metric}"
        self._attr_name = f"HA Security {metric.replace('_', ' ').capitalize()}"

    @property
    def available(self):
        return self.monitor.login_status == "observing"

    @property
    def native_value(self):
        return login_summary(self.monitor.history, status=self.monitor.login_status, include_events=False)[self.metric] if self.available else None

    @property
    def extra_state_attributes(self):
        return {"ha_security_metric": "global_" + self.metric,
                **login_summary(self.monitor.history, status=self.monitor.login_status, network=self.monitor.expose_network, include_events=self.metric == "successful_logins_24h"),
                "login_tracking_reason": self.monitor.login_reason,
                "login_tracking_started_at": self.monitor.login_started_at}
