"""Sensor behavior and discovery tests with a stub HA entity platform."""

import importlib
from datetime import datetime, timezone
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from test_auth_monitor import user, token
from ha_security_unit.monitor import AuthMonitor


class Entity:
    hass = None
    entity_id = None

    async def async_remove(self):
        self.removed = True

    def async_write_ha_state(self):
        self.writes = getattr(self, "writes", 0) + 1


class SensorTests(unittest.IsolatedAsyncioTestCase):
    async def test_network_notices_exposure_is_separate_from_login_assessment(self):
        await self.monitor.async_refresh()
        self.monitor.history.add("network_notice", self.account.id, token_id="record",
                                 source_ip="8.8.8.8", notice_level="information",
                                 previous_network={"source_ip": "1.1.1.1"})
        overview = self.module.SecurityOverviewSensor(self.monitor)
        self.assertNotIn("network_notices", overview.extra_state_attributes)
        self.monitor.expose_network = True
        self.assertEqual(overview.extra_state_attributes["network_notices_total"], 1)
        self.assertEqual(overview.extra_state_attributes["network_notice_status"], "disabled")
        self.monitor.enricher = AsyncMock()
        self.assertEqual(overview.extra_state_attributes["network_notice_status"], "observing")
        self.assertIn("network_notices", overview._unrecorded_attributes)

    def setUp(self):
        modules = {}
        for name in (
            "homeassistant", "homeassistant.components",
            "homeassistant.components.sensor", "homeassistant.helpers",
            "homeassistant.helpers.entity_registry",
            "homeassistant.helpers.device_registry",
        ):
            modules[name] = ModuleType(name)
        modules["homeassistant.components.sensor"].SensorEntity = Entity
        modules["homeassistant.components.sensor"].SensorDeviceClass = SimpleNamespace(TIMESTAMP="timestamp")
        self.registry = SimpleNamespace(
            async_get=Mock(return_value=None), async_remove=Mock(),
        )
        er = modules["homeassistant.helpers.entity_registry"]
        er.async_get = lambda hass: self.registry
        self.registry_entries = []
        er.async_entries_for_config_entry = lambda registry, entry_id: self.registry_entries
        self.devices = SimpleNamespace(async_get_or_create=Mock(), async_update_device=Mock(), async_remove_device=Mock())
        self.device_entries = []
        dr = modules["homeassistant.helpers.device_registry"]
        dr.async_get = lambda hass: self.devices
        dr.async_entries_for_config_entry = lambda registry, entry_id: self.device_entries
        dr.DeviceInfo = dict
        dr.DeviceEntryType = SimpleNamespace(SERVICE="service")
        with patch.dict(sys.modules, modules):
            self.module = importlib.import_module("ha_security_unit.sensor")
        self.account = user({"record": token()})
        self.auth = SimpleNamespace(async_get_users=AsyncMock(return_value=[self.account]))
        self.monitor = AuthMonitor(self.auth)

    async def test_reconciliation_preserves_global_login_entities(self):
        await self.monitor.async_refresh()
        self.registry_entries = [SimpleNamespace(domain="sensor", platform="ha_security",
            unique_id=f"ha_security_global_{metric}", entity_id=f"sensor.global_{metric}")
            for metric in ("successful_logins_24h", "failed_login_attempts_24h", "security_status")]
        self.registry_entries.append(SimpleNamespace(domain="sensor", platform="ha_security",
            unique_id="ha_security_removed_user_security_status", entity_id="sensor.removed_user_status"))
        cleanups = []
        await self.module.async_setup_entry(SimpleNamespace(data={"ha_security": self.monitor}),
            SimpleNamespace(entry_id="test", async_on_unload=cleanups.append), lambda entities: None)
        await self.monitor.async_refresh()
        self.assertTrue(all(call.args[0] == "sensor.removed_user_status" for call in self.registry.async_remove.call_args_list))
        self.assertEqual(self.registry.async_remove.call_count, 2)
        cleanups[0]()

    async def test_login_entities_counts_privacy_and_disabled_coverage(self):
        from ha_security_unit.risk import record_login
        await self.monitor.async_refresh()
        self.monitor.login_status = "observing"
        record_login(self.monitor.history, "failure", "8.8.8.8")
        record_login(self.monitor.history, "success", "8.8.8.8", self.account.id, "new")
        success = self.module.UserTokenSensor(self.monitor, self.account.id, "successful_logins_24h")
        stamp = self.module.UserTokenSensor(self.monitor, self.account.id, "last_successful_login")
        risk = self.module.UserTokenSensor(self.monitor, self.account.id, "security_status")
        self.assertEqual(success.native_value, 1)
        self.assertIsInstance(stamp.native_value, datetime)
        self.assertEqual(risk.native_value, "review")
        self.assertNotIn("source_ip", risk.extra_state_attributes["login_events"][0])
        self.assertEqual(success.extra_state_attributes["login_events"], [])
        global_failures = self.module.GlobalLoginSensor(self.monitor, "failed_login_attempts_24h")
        self.assertEqual(global_failures.native_value, 1)
        self.monitor.login_status = "unsupported"
        self.assertFalse(success.available)
        self.assertIsNone(global_failures.native_value)
        self.assertEqual(risk.extra_state_attributes["security_status"], "unknown")

    async def test_counts_attributes_identity_and_failure_recovery(self):
        await self.monitor.async_refresh()
        entity = self.module.UserTokenSensor(self.monitor, self.account.id)
        identity = entity._attr_unique_id
        self.assertEqual(entity.native_value, 1)
        self.assertTrue(entity.available)
        self.assertNotIn("latest_ip", entity.extra_state_attributes)
        self.assertNotIn("latest_client", entity.extra_state_attributes)
        self.assertIn("recently_observed", entity.extra_state_attributes)
        self.account.name = "Renamed"
        self.account.refresh_tokens.clear()
        await self.monitor.async_refresh()
        self.assertEqual(entity._attr_unique_id, identity)
        self.assertIn("Renamed", entity.name)
        self.assertEqual(entity.native_value, 0)
        self.auth.async_get_users.side_effect = RuntimeError("secret")
        with self.assertLogs("ha_security_unit.monitor", level="ERROR"):
            await self.monitor.async_refresh()
        self.assertFalse(entity.available)
        self.assertIsNone(entity.native_value)
        self.auth.async_get_users.side_effect = None
        await self.monitor.async_refresh()
        self.assertTrue(entity.available)

    async def test_discovery_deletion_and_subscription_cleanup(self):
        await self.monitor.async_refresh()
        entities = []
        cleanups = []
        entry = SimpleNamespace(entry_id="test", async_on_unload=cleanups.append)
        hass = SimpleNamespace(data={"ha_security": self.monitor})
        def add(new):
            for entity in new:
                entity.hass = hass
                entity.entity_id = "sensor." + getattr(entity, "user_id", "overview") + "_" + getattr(entity, "metric", "overview")
                entities.append(entity)
        await self.module.async_setup_entry(hass, entry, add)
        self.assertEqual(len(entities), 17)
        identifiers = entities[4].device_info["identifiers"]
        self.assertTrue(all(entity.device_info["identifiers"] == identifiers for entity in entities[4:]))
        self.device_entries = [SimpleNamespace(id="first-device", identifiers=identifiers)]
        self.account.name = "Renamed account"
        await self.monitor.async_refresh()
        self.assertEqual(self.devices.async_get_or_create.call_args.kwargs["name"], "Renamed account")
        extra = user()
        extra.id = "second"
        self.auth.async_get_users.return_value = [self.account, extra]
        await self.monitor.async_refresh()
        self.assertEqual(len(entities), 30)
        self.assertEqual(entities[17].native_value, 0)
        self.auth.async_get_users.return_value = [extra]
        await self.monitor.async_refresh()
        self.assertTrue(entities[4].removed)
        self.devices.async_remove_device.assert_called_once_with("first-device")
        cleanups[0]()
        self.assertEqual(self.monitor.listeners, [])

    async def test_network_opt_in_and_timestamp_sensor(self):
        self.account.refresh_tokens["record"].last_used_at = datetime.now(timezone.utc)
        self.account.refresh_tokens["record"].last_used_ip = "192.0.2.1"
        await self.monitor.async_refresh()
        self.monitor.expose_network = True
        entity = self.module.UserTokenSensor(self.monitor, self.account.id)
        self.assertEqual(entity.extra_state_attributes["latest_ip"], "192.0.2.1")
        recent = self.module.UserTokenSensor(self.monitor, self.account.id, "recently_observed")
        self.assertEqual(recent.native_value, "recently_observed")
        stamp = self.module.UserTokenSensor(self.monitor, self.account.id, "last_token_use")
        self.assertIsNotNone(stamp.native_value.tzinfo)
        activity = self.module.UserTokenSensor(self.monitor, self.account.id, "recently_used_tokens")
        self.assertEqual(activity.native_value, 1)
        self.assertEqual(activity.extra_state_attributes["tokens"][0]["last_used_ip"], "192.0.2.1")
        self.monitor.expose_network = False
        self.assertNotIn("tokens", activity.extra_state_attributes)

    async def test_recorder_exclusions_keep_live_details_and_summary_history(self):
        import json
        await self.monitor.async_refresh()
        self.monitor.expose_network = True
        self.monitor.sessions.start()
        connection = SimpleNamespace(user=self.account, refresh_token_id="record", remote="192.0.2.1")
        self.monitor.sessions.observe(connection, newly_connected=True)
        self.monitor.sessions.close(connection)
        original = dict(self.monitor.history.sessions[0])
        self.monitor.history.sessions.extend(dict(original, session_id=str(i)) for i in range(9999))
        entity = self.module.UserTokenSensor(self.monitor, self.account.id, "session_history_count")
        with patch.object(self.monitor.history, "with_user_names", wraps=self.monitor.history.with_user_names) as expand:
            attributes = entity.extra_state_attributes
            # Recursive calls include fields; only 100 session dictionaries are expanded.
            session_rows = [call for call in expand.call_args_list
                            if isinstance(call.args[0], dict) and "session_id" in call.args[0]]
            self.assertEqual(len(session_rows), 100)
        self.assertGreater(len(json.dumps(attributes).encode()), 16384)
        recorded = {key: value for key, value in attributes.items() if key not in type(entity)._unrecorded_attributes}
        self.assertLess(len(json.dumps(recorded).encode()), 16384)
        self.assertEqual(recorded["session_history_total"], 10000)
        self.assertEqual(entity.native_value, 10000)
        self.assertEqual(len(attributes["session_history"]), 100)
        self.assertEqual(len(self.monitor.history.serialize()["sessions"]), 10000)
        self.assertTrue({"tokens", "connections", "ip_observations", "login_events", "active_connections"}.issubset(type(entity)._unrecorded_attributes))
        self.assertEqual(self.module.GlobalLoginSensor._unrecorded_attributes, frozenset({"login_events"}))
