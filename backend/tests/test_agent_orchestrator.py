"""Tests for AgentOrchestrator wiring A01-A16 and registry enablement."""

from threading import Event

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.orchestrator import (
    AgentOrchestrator,
    build_default_agent_implementations,
)
from app.scanners.registry import AGENT_REGISTRY, get_enabled_agents


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context():
    return AgentExecutionContext(
        scan_id="scan-orch",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=60,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )


def test_all_17_agents_enabled_and_mapped():
    enabled = get_enabled_agents()
    assert len(enabled) == 17
    assert {a.agent_id for a in enabled} == set(AGENT_REGISTRY.keys())

    impls = build_default_agent_implementations()
    assert set(impls.keys()) == set(AGENT_REGISTRY.keys())

    orchestrator = AgentOrchestrator(implementations=impls)
    assert set(orchestrator.executor.implementations.keys()) == set(AGENT_REGISTRY.keys())


def test_orchestrator_runs_in_dependency_order_and_propagates_assets():
    execution_order = []

    class RecordingAgent:
        def __init__(self, agent_id, candidate=None, finding=None):
            self.agent_id = agent_id
            self.candidate = candidate
            self.finding = finding

        def execute(self, context: AgentExecutionContext) -> AgentResult:
            execution_order.append((self.agent_id, len(context.discovered_assets)))
            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=(self.candidate,) if self.candidate else (),
                findings=(self.finding,) if self.finding else (),
            )

    impls = {
        "A01": RecordingAgent("A01", candidate=AssetCandidate("app.example.com", "subdomain")),
        "A02": RecordingAgent("A02"),
        "A03": RecordingAgent("A03", candidate=AssetCandidate("https://app.example.com/", "live_host")),
        "A11": RecordingAgent(
            "A11",
            finding=ScanFinding(
                title="Missing CSP",
                severity="low",
                description="Missing Content-Security-Policy.",
            ),
        ),
    }

    orchestrator = AgentOrchestrator(implementations=impls, max_workers=2)
    result = orchestrator.run(make_context(), agent_ids=("A01", "A02", "A03", "A11"))

    assert set(result.results.keys()) == {"A01", "A02", "A03", "A11"}
    assert all(r.success for r in result.results.values())
    assert len(result.findings) == 1
    assert result.findings[0].title == "Missing CSP"

    order_map = {agent_id: idx for idx, (agent_id, _) in enumerate(execution_order)}
    assert order_map["A01"] < order_map["A02"] < order_map["A03"] < order_map["A11"]

    asset_counts = dict(execution_order)
    assert asset_counts["A01"] == 0
    assert asset_counts["A02"] == 1
    assert asset_counts["A03"] == 1
    assert asset_counts["A11"] == 2
