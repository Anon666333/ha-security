"""Credential network notices are factual context, never login risk scores."""

from datetime import timedelta
import json
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock

from test_auth_monitor import token, user
from ha_security_unit.security import SecurityHistory, utcnow
from ha_security_unit.network_activity import observe_network_activity, notices, pending_ips
from ha_security_unit.risk import summary
from ha_security_unit.monitor import AuthMonitor
from ha_security_unit.sessions import SessionTracker


class NetworkActivityTests(unittest.TestCase):
    def setUp(self):
        self.history = SecurityHistory()
        self.now = utcnow() - timedelta(hours=2)
        self.history.ip_context = {
            "8.8.8.8": self.context("AS1", "Home ISP", "Canada", "CA"),
            "8.8.4.4": self.context("AS1", "Home ISP", "Canada", "CA"),
            "1.1.1.1": self.context("AS2", "Other ISP", "Canada", "CA"),
            "9.9.9.9": self.context("AS3", "Third ISP", "United States", "US"),
        }

    def context(self, asn, org, country, code):
        return {"lookup_status": "available", "looked_up_at": utcnow().isoformat(),
                "asn": asn, "organisation": org, "country": country, "country_code": code}

    def observe(self, ip, tid="llt", uid="u", kind="rest_request"):
        self.now += timedelta(seconds=1)
        self.history.add(kind, uid, now=self.now, token_id=tid, source_ip=ip)
        observe_network_activity(self.history, self.now)

    def test_dynamic_ip_same_isp_country_is_quiet_and_new_isp_is_information(self):
        self.observe("8.8.8.8")
        self.observe("8.8.4.4")
        self.assertEqual(notices(self.history)["network_notices_total"], 0)
        self.observe("1.1.1.1")
        notice = notices(self.history)["network_notices"][0]
        self.assertTrue(notice["network_changed"])
        self.assertTrue(notice["unfamiliar_network"])
        self.assertFalse(notice["country_changed"])
        self.assertEqual(notice["previous_network"]["source_ip"], "8.8.4.4")
        self.assertEqual(notice["notice_level"], "information")
        self.assertNotIn("security_level", notice)
        self.assertEqual(summary(self.history, "u", now=self.now)["security_status"], "normal")
        self.assertEqual(summary(self.history, "u", now=self.now)["successful_logins_24h"], 0)

    def test_country_changes_and_return_to_familiar_isp_survive_restart(self):
        self.observe("8.8.8.8")
        self.observe("9.9.9.9")
        notice = notices(self.history)["network_notices"][0]
        self.assertTrue(notice["country_changed"])
        self.assertTrue(notice["unfamiliar_country"])
        self.history = SecurityHistory(data=json.loads(json.dumps(self.history.serialize())))
        self.observe("8.8.8.8")
        notice = notices(self.history)["network_notices"][0]
        self.assertTrue(notice["network_changed"])
        self.assertFalse(notice["unfamiliar_network"])
        self.assertFalse(notice["unfamiliar_country"])
        self.assertEqual(notices(self.history)["network_notices_total"], 2)

    def test_country_only_change_and_credential_isolation(self):
        self.history.ip_context["9.9.9.9"]["asn"] = "AS1"
        self.history.ip_context["9.9.9.9"]["organisation"] = "Home ISP"
        self.observe("8.8.8.8")
        self.observe("9.9.9.9", tid="other")
        self.assertEqual(notices(self.history)["network_notices_total"], 0)
        self.observe("9.9.9.9")
        notice = notices(self.history, user_id="u", token_id="llt")["network_notices"][0]
        self.assertFalse(notice["network_changed"])
        self.assertTrue(notice["country_changed"])
        self.assertEqual(notices(self.history, user_id="other")["network_notices_total"], 0)

    def test_initial_history_is_seeded_without_backfill_notices(self):
        self.history.add("rest_request", "u", now=self.now-timedelta(minutes=1), token_id="llt", source_ip="8.8.8.8")
        self.history.add("rest_request", "u", now=self.now, token_id="llt", source_ip="1.1.1.1")
        observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices_total"], 0)
        self.observe("8.8.8.8")
        self.assertFalse(notices(self.history)["network_notices"][0]["unfamiliar_network"])

    def test_failure_private_missing_and_delayed_lookup(self):
        self.observe("8.8.8.8")
        self.history.ip_context["1.1.1.1"] = {"lookup_status": "unavailable"}
        self.observe("1.1.1.1")
        for ip in ("192.168.1.2", None, "bad IP"):
            self.observe(ip)
        self.assertEqual(notices(self.history)["network_notices_total"], 0)
        self.assertIn("1.1.1.1", pending_ips(self.history))
        self.history.ip_context["1.1.1.1"] = self.context("AS2", "Other ISP", "Canada", "CA")
        observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices_total"], 1)
        self.assertNotIn("1.1.1.1", pending_ips(self.history))
        self.assertNotIn("192.168.1.2", pending_ips(self.history))

    def test_partial_provider_fields_do_not_invent_changes(self):
        self.observe("8.8.8.8")
        context = self.history.ip_context["8.8.4.4"]
        del context["asn"]
        del context["country_code"]
        self.observe("8.8.4.4")
        self.observe("8.8.8.8")
        self.assertEqual(notices(self.history)["network_notices_total"], 0)

    def test_distinct_sources_with_identical_timestamps_are_not_lost(self):
        self.observe("8.8.8.8")
        for ip in ("1.1.1.1", "9.9.9.9"):
            self.history.add("rest_request", "u", now=self.now, token_id="llt", source_ip=ip)
            observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices_total"], 2)
        observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices_total"], 2)

    def test_old_delayed_lookup_does_not_reverse_newer_network_evidence(self):
        self.observe("8.8.8.8")
        context = self.history.ip_context.pop("1.1.1.1")
        self.observe("1.1.1.1")
        self.observe("9.9.9.9")
        self.history.ip_context["1.1.1.1"] = context
        observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices_total"], 1)
        self.assertEqual(self.history.network_activity["llt"]["last"]["source_ip"], "9.9.9.9")
        self.assertNotIn("1.1.1.1", pending_ips(self.history))

    def test_repeated_transition_grouping_does_not_hide_other_transitions(self):
        self.observe("8.8.8.8")
        for _ in range(3):
            self.observe("1.1.1.1")
            self.observe("8.8.8.8")
        self.assertEqual(notices(self.history)["network_notices_total"], 2)
        self.observe("9.9.9.9")
        self.assertEqual(notices(self.history)["network_notices_total"], 3)
        self.now += timedelta(days=1)
        self.observe("8.8.8.8")
        self.observe("1.1.1.1")
        self.assertEqual(notices(self.history)["network_notices_total"], 5)
        self.history.prune(self.now + timedelta(days=31))
        self.assertEqual(notices(self.history)["network_notices_total"], 0)
        self.assertEqual(self.history.network_activity, {})

    def test_inventory_and_websocket_sources_are_credential_attributed(self):
        self.observe("8.8.8.8")
        self.now += timedelta(seconds=1)
        self.history.add("token_updated", "u", now=self.now,
                         metadata={"token_id": "llt", "user_id": "u", "last_used_ip": "1.1.1.1",
                                   "last_used_at": self.now.isoformat()})
        observe_network_activity(self.history, self.now)
        self.assertEqual(notices(self.history)["network_notices"][0]["observed_via"], "ha_inventory")
        tracker = SessionTracker(self.history)
        connection = SimpleNamespace(user=SimpleNamespace(id="u", name="User", refresh_tokens={}),
                                     refresh_token_id="llt", remote="9.9.9.9")
        tracker.observe(connection, newly_connected=True)
        observe_network_activity(self.history)
        self.assertEqual(notices(self.history)["network_notices"][0]["observed_via"], "websocket")


class MonitorNetworkTests(unittest.IsolatedAsyncioTestCase):
    async def test_existing_llt_requests_are_assessed_after_enrichment_without_login(self):
        record = token()
        record.token_type = "long_lived_access_token"
        monitor = AuthMonitor(SimpleNamespace(async_get_users=AsyncMock(return_value=[user({record.id: record})])), expose_network=True)
        contexts = {"8.8.8.8": {"lookup_status": "available", "asn": "AS1", "country_code": "CA"},
                    "1.1.1.1": {"lookup_status": "available", "asn": "AS2", "country_code": "US"}}
        async def enricher(history, ips):
            for ip in ips:
                if ip in contexts:
                    history.ip_context[ip] = contexts[ip]
        monitor.enricher = enricher
        monitor.history.add("rest_request", "user-1", token_id=record.id, source_ip="8.8.8.8")
        await monitor.async_refresh()
        monitor.history.add("rest_request", "user-1", token_id=record.id, source_ip="1.1.1.1")
        await monitor.async_refresh()
        self.assertEqual(notices(monitor.history)["network_notices_total"], 1)
        self.assertEqual(monitor.login_status, "disabled")
        monitor.enricher = None
        monitor.history.add("rest_request", "user-1", token_id=record.id, source_ip="8.8.8.8")
        await monitor.async_refresh()
        self.assertEqual(notices(monitor.history)["network_notices_total"], 1)
        await monitor.async_close()
