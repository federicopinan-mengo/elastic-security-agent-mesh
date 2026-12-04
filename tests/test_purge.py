"""The delete path: dry-run by default, and a purge that touches only mesh resources.

Fakes the Kibana and Elasticsearch HTTP surface (no network) with an in-memory
store, so the destructive commands can be exercised without a cluster.
"""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import setup  # noqa: E402

MESH_WORKFLOW = {
    "id": "wf-1",
    "name": "Mesh Workflow",
    "tags": ["oputils-mesh"],
}
OTHER_WORKFLOW = {
    "id": "wf-2",
    "name": "Someone Elses Workflow",
    "tags": ["other"],
}


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        return self._payload


class FakeCluster:
    """In-memory stand-in for the Kibana and Elasticsearch delete surface."""

    def __init__(self):
        self.calls = []
        self.workflows = {"wf-1": MESH_WORKFLOW, "wf-2": OTHER_WORKFLOW}
        self.agents = [
            {"id": "security-mesh.l1-triage-analyst", "name": "L1 Triage Analyst"},
            {"id": "someone-else.agent", "name": "Someone Else"},
        ]
        self.tools = [
            {"id": "security-mesh.list-detection-rules", "name": "List Detection Rules"},
            {"id": "security-mesh.agent-registry", "name": "Agent Registry"},
            {"id": "someone-else.tool", "name": "Someone Else"},
        ]
        self.connectors = [
            {"id": "oputils-virustotal", "name": "VirusTotal"},
            {"id": "oputils-abuseipdb", "name": "AbuseIPDB"},
            {"id": "other-connector", "name": "Slack"},
        ]
        self.indices = {"agent-registry": 3, "kb-detection-rules": 12, "someone-else": 7}

    def calls_of(self, method):
        return [url for verb, url in self.calls if verb == method]

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        if "/api/workflows" in url:
            return FakeResponse(200, list(self.workflows.values()))
        if "/api/agent_builder/agents" in url:
            return FakeResponse(200, self.agents)
        if "/api/agent_builder/tools" in url:
            return FakeResponse(200, self.tools)
        if "/api/actions/connectors" in url:
            return FakeResponse(200, self.connectors)
        return FakeResponse(200, {})

    def head(self, url, **kwargs):
        self.calls.append(("HEAD", url))
        index_name = url.rsplit("/", 1)[-1]
        return FakeResponse(200 if index_name in self.indices else 404, {})

    def delete(self, url, **kwargs):
        self.calls.append(("DELETE", url))
        if "/api/workflows/workflow/" in url:
            wf_id = url.split("/api/workflows/workflow/")[1].split("?")[0]
            self.workflows.pop(wf_id, None)
        elif "/api/agent_builder/tools/" in url:
            tool_id = url.rsplit("/", 1)[-1]
            self.tools = [t for t in self.tools if t["id"] != tool_id]
        elif "/api/agent_builder/agents/" in url:
            agent_id = url.rsplit("/", 1)[-1]
            self.agents = [a for a in self.agents if a["id"] != agent_id]
        elif "/api/actions/connector/" in url:
            connector_id = url.rsplit("/", 1)[-1]
            self.connectors = [c for c in self.connectors if c["id"] != connector_id]
        else:
            self.indices.pop(url.rsplit("/", 1)[-1], None)
        return FakeResponse(200, {})


@pytest.fixture
def fake_cluster(monkeypatch):
    fake = FakeCluster()
    for verb in ("get", "post", "put", "delete", "head"):
        monkeypatch.setattr(setup.requests, verb, getattr(fake, verb, fake.get))
    monkeypatch.setattr(setup.time, "sleep", lambda *_: None)
    monkeypatch.setenv("ELASTIC_CLOUD_URL", "https://es.example")
    monkeypatch.setenv("ES_API_KEY", "test-key")
    monkeypatch.setenv("KIBANA_URL", "https://kibana.example")
    monkeypatch.setenv("KIBANA_API_KEY", "test-key")
    return fake


def test_purge_dry_run_deletes_nothing(fake_cluster, capsys):
    setup.purge()

    out = capsys.readouterr().out
    assert fake_cluster.calls_of("DELETE") == [], "the dry-run must not delete anything"
    assert "DRY RUN" in out
    for kind in ("workflows", "tools", "agents", "indices", "connectors"):
        assert kind in out
    assert len(fake_cluster.workflows) == 2
    assert len(fake_cluster.connectors) == 3
    assert fake_cluster.indices["someone-else"] == 7


def test_purge_dry_run_reports_what_exists_not_what_is_expected(fake_cluster, capsys):
    setup.purge()

    out = capsys.readouterr().out
    summary = dict(re.findall(r"^  (\w+)\s+would delete: (\d+)$", out, re.M))
    assert summary == {
        "workflows": "1",
        "tools": "1",
        "agents": "1",
        "indices": "2",
        "connectors": "2",
    }, "the report must count the resources that exist, not the expected ids"


def test_purge_with_yes_removes_only_mesh_resources(fake_cluster):
    setup.purge(yes=True)

    assert "wf-1" not in fake_cluster.workflows, "the tagged workflow must go"
    assert "wf-2" in fake_cluster.workflows, "an untagged workflow must stay"

    tool_ids = [t["id"] for t in fake_cluster.tools]
    assert "someone-else.tool" in tool_ids
    assert "security-mesh.agent-registry" in tool_ids, "manual tools are preserved"

    agent_ids = [a["id"] for a in fake_cluster.agents]
    assert "someone-else.agent" in agent_ids

    connector_ids = [c["id"] for c in fake_cluster.connectors]
    assert connector_ids == ["other-connector"], "only the mesh connectors go"

    assert "someone-else" in fake_cluster.indices, "an index outside the mesh stays"
    assert "agent-registry" not in fake_cluster.indices
    assert "kb-detection-rules" not in fake_cluster.indices


def test_purge_reports_what_it_would_delete(fake_cluster, capsys):
    setup.purge()

    out = capsys.readouterr().out
    assert "Mesh Workflow" in out
    assert "kb-detection-rules" in out
    assert "VirusTotal" in out


def test_delete_tools_is_a_dry_run_by_default(fake_cluster):
    setup.delete_tools()

    assert fake_cluster.calls_of("DELETE") == []
    assert len(fake_cluster.tools) == 3


def test_delete_tools_with_yes_deletes_the_mesh_tools(fake_cluster):
    setup.delete_tools(yes=True)

    tool_ids = [t["id"] for t in fake_cluster.tools]
    assert "someone-else.tool" in tool_ids
    assert "security-mesh.agent-registry" in tool_ids, "manual tools are preserved"
    assert "security-mesh.list-detection-rules" not in tool_ids


def test_delete_agents_is_a_dry_run_by_default(fake_cluster):
    setup.delete_agents()

    assert fake_cluster.calls_of("DELETE") == []
    assert len(fake_cluster.agents) == 2


def test_delete_agents_with_yes_deletes_the_mesh_agents(fake_cluster):
    setup.delete_agents(yes=True)

    agent_ids = [a["id"] for a in fake_cluster.agents]
    assert "someone-else.agent" in agent_ids
    assert "security-mesh.l1-triage-analyst" not in agent_ids


def test_delete_indices_only_touches_mesh_indices(fake_cluster):
    setup.delete_indices(yes=True)

    assert "someone-else" in fake_cluster.indices
    assert "agent-registry" not in fake_cluster.indices


def test_delete_indices_is_a_dry_run_by_default(fake_cluster):
    setup.delete_indices()

    assert fake_cluster.calls_of("DELETE") == []
    assert "agent-registry" in fake_cluster.indices


def test_delete_connectors_only_touches_mesh_connectors(fake_cluster):
    setup.delete_connectors(yes=True)

    assert [c["id"] for c in fake_cluster.connectors] == ["other-connector"]


def test_delete_connectors_is_a_dry_run_by_default(fake_cluster):
    setup.delete_connectors()

    assert fake_cluster.calls_of("DELETE") == []
    assert len(fake_cluster.connectors) == 3


def test_cli_delete_all_without_yes_deletes_nothing(fake_cluster, monkeypatch):
    monkeypatch.setattr(setup, "validate_endpoints", lambda: None)
    monkeypatch.setattr(sys, "argv", ["setup.py", "--delete-all"])

    setup.main()

    assert fake_cluster.calls_of("DELETE") == [], "the dry-run must not delete anything"


def test_cli_delete_all_with_yes_deletes_and_redeploys(fake_cluster, monkeypatch):
    redeployed = []
    for name in (
        "create_all_indices",
        "seed_action_policies",
        "seed_operational_knowledge",
        "ensure_connectors",
        "import_workflows_or_exit",
        "create_tools",
        "create_agents",
        "register_agents_in_mesh",
        "print_manual_steps",
    ):
        monkeypatch.setattr(setup, name, lambda name=name: redeployed.append(name))
    monkeypatch.setattr(setup, "validate_endpoints", lambda: None)
    monkeypatch.setattr(sys, "argv", ["setup.py", "--delete-all", "--yes"])

    setup.main()

    assert fake_cluster.calls_of("DELETE"), "--yes must reach the delete calls"
    assert redeployed, "--delete-all re-deploys after deleting"


def test_cli_purge_without_yes_deletes_nothing(fake_cluster, monkeypatch):
    monkeypatch.setattr(setup, "validate_endpoints", lambda: None)
    monkeypatch.setattr(sys, "argv", ["setup.py", "--purge"])

    setup.main()

    assert fake_cluster.calls_of("DELETE") == []


def test_cli_purge_with_yes_deletes_everything_the_mesh_owns(fake_cluster, monkeypatch):
    monkeypatch.setattr(setup, "validate_endpoints", lambda: None)
    monkeypatch.setattr(sys, "argv", ["setup.py", "--purge", "--yes"])

    setup.main()

    assert fake_cluster.calls_of("DELETE")
    assert "wf-1" not in fake_cluster.workflows
    assert "someone-else" in fake_cluster.indices


def test_mesh_indices_match_the_indices_the_deploy_creates(monkeypatch):
    created = []

    def fake_create_index(index_name, mapping_body=None):
        created.append(index_name)
        return True

    monkeypatch.setattr(setup, "create_index", fake_create_index)
    monkeypatch.setattr(setup, "ensure_l1_result_mapping", lambda: None)
    monkeypatch.setattr(setup, "ensure_dispatch_requests_mapping", lambda: None)

    setup.create_all_indices()

    assert set(created) == set(setup.MESH_INDICES)
