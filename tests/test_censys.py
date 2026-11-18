"""
Tests for the Censys tool and collector.
All HTTP calls are mocked — no real Censys credentials required.
"""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest


# ── Fixtures ───────────────────────────────────────────────────────────────────

def _mock_settings(with_creds: bool = True):
    s = MagicMock()
    s.censys_pat = "censys_test_pat_abc123" if with_creds else None
    s.censys_org_id = "test-org-id" if with_creds else None
    return s


def _host_payload(ip: str = "8.8.8.8") -> dict:
    return {
        "code": 200,
        "status": "OK",
        "result": {
            "ip": ip,
            "services": [
                {"port": 53, "transport_protocol": "UDP", "service_name": "DNS"},
                {"port": 443, "transport_protocol": "TCP", "extended_service_name": "HTTPS"},
            ],
            "location": {
                "country": "United States",
                "country_code": "US",
                "city": "Mountain View",
            },
            "autonomous_system": {
                "asn": 15169,
                "description": "GOOGLE",
                "bgp_prefix": "8.8.8.0/24",
                "country_code": "US",
                "name": "GOOGLE",
            },
            "labels": ["cloud", "google"],
            "last_updated_at": "2024-06-01T00:00:00Z",
        },
    }


def _search_payload(ips: list[str] = None) -> dict:
    ips = ips or ["1.2.3.4", "5.6.7.8"]
    return {
        "code": 200,
        "status": "OK",
        "result": {
            "query": "services.port=22",
            "total": len(ips),
            "hits": [
                {
                    "ip": ip,
                    "services": [{"port": 22, "transport_protocol": "TCP", "service_name": "SSH"}],
                    "location": {"country": "Germany", "city": "Berlin"},
                    "autonomous_system": {"asn": 24940, "description": "HETZNER", "name": "HETZNER"},
                    "labels": ["cloud"],
                    "last_updated_at": "2024-06-01T00:00:00Z",
                }
                for ip in ips
            ],
        },
    }


def _mock_response(payload: dict, status: int = 200, headers: dict | None = None) -> MagicMock:
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status
    resp.json.return_value = payload
    resp.text = json.dumps(payload)
    resp.headers = httpx.Headers(headers or {"X-Censys-Remaining-Queries": "249"})
    resp.raise_for_status = MagicMock()
    if status >= 400:
        resp.raise_for_status.side_effect = httpx.HTTPStatusError(
            "error", request=MagicMock(), response=resp
        )
    return resp


# ── CensysTool ────────────────────────────────────────────────────────────────

class TestCensysToolHostLookup:
    @pytest.fixture
    def tool(self):
        from osint_api.tools.censys_tool import CensysTool
        t = CensysTool()
        t.settings = _mock_settings(with_creds=True)
        return t

    @pytest.mark.asyncio
    async def test_ip_triggers_host_lookup(self, tool):
        mock_resp = _mock_response(_host_payload("8.8.8.8"))
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="8.8.8.8", target_type="ip")

        assert result.success
        assert len(result.hits) == 1
        assert result.hits[0].entity == "8.8.8.8"
        assert result.metadata["lookup_type"] == "host"

    @pytest.mark.asyncio
    async def test_host_hit_contains_org(self, tool):
        mock_resp = _mock_response(_host_payload("8.8.8.8"))
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="8.8.8.8", target_type="ip")

        hit = result.hits[0]
        assert "GOOGLE" in hit.summary

    @pytest.mark.asyncio
    async def test_host_hit_contains_services(self, tool):
        mock_resp = _mock_response(_host_payload("8.8.8.8"))
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="8.8.8.8", target_type="ip")

        assert "53" in result.hits[0].summary or "DNS" in result.hits[0].summary

    @pytest.mark.asyncio
    async def test_source_url_points_to_censys(self, tool):
        mock_resp = _mock_response(_host_payload("8.8.8.8"))
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="8.8.8.8", target_type="ip")

        assert result.hits[0].source_url == "https://search.censys.io/hosts/8.8.8.8"

    @pytest.mark.asyncio
    async def test_404_returns_empty_hits_success(self, tool):
        mock_resp = _mock_response({}, status=404)
        mock_resp.raise_for_status = MagicMock()  # 404 is handled before raise_for_status
        mock_resp.status_code = 404
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="1.2.3.4", target_type="ip")

        assert result.success
        assert result.hits == []
        assert "No Censys host record" in result.metadata.get("note", "")

    @pytest.mark.asyncio
    async def test_missing_credentials_returns_error(self):
        from osint_api.tools.censys_tool import CensysTool
        tool = CensysTool()
        tool.settings = _mock_settings(with_creds=False)

        result = await tool.run(target="8.8.8.8", target_type="ip")

        assert not result.success
        assert any("credentials" in e.lower() or "pat" in e.lower() for e in result.errors)

    @pytest.mark.asyncio
    async def test_http_error_returns_failure(self, tool):
        mock_resp = _mock_response({}, status=429)
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="8.8.8.8", target_type="ip")

        assert not result.success
        assert result.errors


class TestCensysToolSearch:
    @pytest.fixture
    def tool(self):
        from osint_api.tools.censys_tool import CensysTool
        t = CensysTool()
        t.settings = _mock_settings(with_creds=True)
        return t

    @pytest.mark.asyncio
    async def test_domain_triggers_search(self, tool):
        mock_resp = _mock_response(_search_payload())
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="example.com", target_type="domain", max_results=5)

        assert result.success
        assert result.metadata["lookup_type"] == "search"

    @pytest.mark.asyncio
    async def test_domain_query_uses_parsed_names(self, tool):
        mock_resp = _mock_response(_search_payload())
        captured_body = {}

        async def capture_post(url, **kwargs):
            captured_body.update(kwargs.get("json", {}))
            return mock_resp

        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(side_effect=capture_post)
            MockClient.return_value = mock_client

            await tool.run(target="evil.example.com", target_type="domain")

        assert "parsed.names" in captured_body.get("query", "")
        assert "evil.example.com" in captured_body.get("query", "")

    @pytest.mark.asyncio
    async def test_search_respects_max_results(self, tool):
        mock_resp = _mock_response(_search_payload(["1.1.1.1", "2.2.2.2", "3.3.3.3"]))
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="example.com", target_type="domain", max_results=2)

        assert len(result.hits) <= 2

    @pytest.mark.asyncio
    async def test_free_text_query_passed_through(self, tool):
        mock_resp = _mock_response(_search_payload())
        captured_body = {}

        async def capture_post(url, **kwargs):
            captured_body.update(kwargs.get("json", {}))
            return mock_resp

        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(side_effect=capture_post)
            MockClient.return_value = mock_client

            await tool.run(target="services.port=6379", target_type="query")

        assert captured_body.get("query") == "services.port=6379"

    @pytest.mark.asyncio
    async def test_hit_confidence_is_in_range(self, tool):
        mock_resp = _mock_response(_search_payload())
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="example.com", target_type="domain")

        for hit in result.hits:
            assert 0.0 <= hit.confidence <= 1.0

    @pytest.mark.asyncio
    async def test_lookup_type_in_metadata(self, tool):
        mock_resp = _mock_response(_search_payload())
        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            result = await tool.run(target="example.com", target_type="domain")

        assert result.metadata.get("lookup_type") == "search"


# ── Tool registry registration ─────────────────────────────────────────────────

class TestToolRegistryIntegration:
    def test_censys_in_registry(self):
        from osint_api.services.tool_registry import ToolRegistry
        registry = ToolRegistry()
        tool = registry.get("censys")
        assert tool is not None
        assert tool.info.name == "censys"

    def test_censys_listed_in_tools(self):
        from osint_api.services.tool_registry import ToolRegistry
        registry = ToolRegistry()
        names = registry.names()
        assert "censys" in names

    def test_censys_tool_info_complete(self):
        from osint_api.services.tool_registry import ToolRegistry
        registry = ToolRegistry()
        info = registry.get("censys").info
        assert info.requires_api_key is True
        assert "ip" in info.supported_target_types
        assert "domain" in info.supported_target_types

    def test_orchestrator_selects_censys_for_ip(self):
        from unittest.mock import patch, MagicMock
        with (
            patch("osint_api.services.orchestrator.get_model_service"),
            patch("osint_api.services.orchestrator.get_rag_service"),
        ):
            from osint_api.services.orchestrator import OSINTOrchestrator
            from osint_api.schemas import InvestigationRequest
            orch = OSINTOrchestrator()
            req = InvestigationRequest(target="8.8.8.8", target_type="ip", objective="test")
            tools = orch.select_tools(req)
            assert "censys" in tools

    def test_orchestrator_selects_censys_for_domain(self):
        from unittest.mock import patch
        with (
            patch("osint_api.services.orchestrator.get_model_service"),
            patch("osint_api.services.orchestrator.get_rag_service"),
        ):
            from osint_api.services.orchestrator import OSINTOrchestrator
            from osint_api.schemas import InvestigationRequest
            orch = OSINTOrchestrator()
            req = InvestigationRequest(target="example.com", target_type="domain", objective="test")
            tools = orch.select_tools(req)
            assert "censys" in tools


# ── Data pipeline collector ────────────────────────────────────────────────────

class TestCensysCollector:
    @pytest.mark.asyncio
    async def test_collect_returns_empty_without_credentials(self):
        from data_pipeline.collectors.censys_collector import collect_all
        with patch.dict("os.environ", {}, clear=True):
            # Remove env vars if set
            import os
            os.environ.pop("OSINT_CENSYS_API_ID", None)
            os.environ.pop("CENSYS_API_ID", None)
            records = await collect_all()
        assert records == []

    @pytest.mark.asyncio
    async def test_collect_by_query_formats_records(self):
        from data_pipeline.collectors.censys_collector import collect_by_query

        mock_resp = MagicMock(spec=httpx.Response)
        mock_resp.status_code = 200
        mock_resp.json.return_value = _search_payload(["10.0.0.1"])
        mock_resp.headers = httpx.Headers({"X-Censys-Remaining-Queries": "249"})
        mock_resp.raise_for_status = MagicMock()

        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            records = await collect_by_query(
                query="services.port=22",
                query_label="cloud SSH",
                per_page=5,
                auth=("fake_id", "fake_secret"),
            )

        assert len(records) >= 1
        rec = records[0]
        assert rec["source"] == "censys"
        assert rec["domain"] == "cybersecurity"
        assert "instruction" in rec
        assert "output" in rec
        assert "10.0.0.1" in rec["instruction"]

    @pytest.mark.asyncio
    async def test_record_output_contains_services(self):
        from data_pipeline.collectors.censys_collector import collect_by_query

        mock_resp = MagicMock(spec=httpx.Response)
        mock_resp.status_code = 200
        mock_resp.json.return_value = _search_payload(["10.0.0.2"])
        mock_resp.headers = httpx.Headers({"X-Censys-Remaining-Queries": "248"})
        mock_resp.raise_for_status = MagicMock()

        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            records = await collect_by_query(
                "services.port=22", "test", per_page=5, auth=("id", "secret")
            )

        assert records
        assert "22" in records[0]["output"] or "SSH" in records[0]["output"]

    @pytest.mark.asyncio
    async def test_collect_by_query_handles_http_error(self):
        from data_pipeline.collectors.censys_collector import collect_by_query

        mock_resp = MagicMock(spec=httpx.Response)
        mock_resp.status_code = 429
        mock_resp.text = "rate limited"
        mock_resp.raise_for_status.side_effect = httpx.HTTPStatusError(
            "429", request=MagicMock(), response=mock_resp
        )

        with patch("httpx.AsyncClient") as MockClient:
            mock_client = AsyncMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.post = AsyncMock(return_value=mock_resp)
            MockClient.return_value = mock_client

            records = await collect_by_query(
                "services.port=22", "test", per_page=5, auth=("id", "secret")
            )

        # Should return empty list, not raise
        assert records == []
