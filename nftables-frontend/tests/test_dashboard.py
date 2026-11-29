import pytest
import requests
from unittest.mock import patch

import api
import service
from app import create_app
from models import db


CHAINS = {"chains": {"nftables": [
    {"metainfo": {"version": "1.0.2", "json_schema_version": 1}},
    {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
    {"chain": {"family": "inet", "table": "filter", "name": "forward", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
]}}

RULES = [
    {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
        {"counter": {"packets": 120, "bytes": 9000}},
        {"accept": None}]},
    {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": [
        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
        {"counter": {"packets": 0, "bytes": 0}},
        {"accept": None}]},
    {"family": "inet", "table": "filter", "chain": "input", "handle": 6, "expr": [
        {"counter": {"packets": 7, "bytes": 420}},
        {"drop": None}]},
    {"family": "inet", "table": "filter", "chain": "forward", "handle": 7, "expr": [
        {"jump": {"target": "docker"}}]},
]

CHAIN_RULES = {"rules": {"nftables": [
    {"metainfo": {"version": "1.0.2", "json_schema_version": 1}},
    CHAINS["chains"]["nftables"][1],
] + [{"rule": rule} for rule in RULES]}}


@pytest.fixture()
def app():
    app = create_app()
    app.config.update({
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"
    })
    with app.app_context():
        db.create_all()
    yield app
    with app.app_context():
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def logued_client(client):
    client.post('/login', data={"username": "default", "password": "defaultpassword"})
    return client


def test_rule_verdict():
    assert service.rule_verdict(RULES[0]["expr"]) == "accept"
    assert service.rule_verdict(RULES[3]["expr"]) == "jump"
    assert service.rule_verdict([{"masquerade": None}]) == "nat"
    assert service.rule_verdict([{"counter": {"packets": 1, "bytes": 1}}]) == "continue"
    assert service.rule_verdict(str(RULES[2]["expr"])) == "drop"


def test_rule_counter():
    assert service.rule_counter(RULES[0]["expr"]) == (120, 9000)
    assert service.rule_counter(RULES[3]["expr"]) is None
    assert service.rule_counter([{"counter": "named_counter"}]) is None


def test_describe_rule():
    assert service.describe_rule(RULES[0]["expr"]) == "tcp dport 22 → accept"
    assert service.describe_rule(RULES[1]["expr"]) == "ct state established,related → accept"
    assert service.describe_rule(RULES[3]["expr"]) == "all traffic → jump docker"
    assert service.describe_rule([{"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "docker0"}}]) == "oifname != docker0"
    shortened = service.describe_rule(RULES[0]["expr"], max_length=10)
    assert len(shortened) == 10
    assert shortened.endswith("…")


def test_human_bytes():
    assert service.human_bytes(512) == "512 B"
    assert service.human_bytes(2048) == "2.0 KB"
    assert service.human_bytes(None) == "0 B"


def test_build_dashboard_stats():
    chains = [item["chain"] for item in CHAINS["chains"]["nftables"] if "chain" in item]
    chains.append({"family": "inet", "table": "filter", "name": "docker", "handle": 3})
    stats = service.build_dashboard_stats(chains, RULES, tables=1, sets=2, maps=0)

    assert stats["totals"] == {"tables": 1, "chains": 3, "base_chains": 2, "rules": 4, "sets": 2, "maps": 0}
    assert stats["traffic"] == {"packets": 127, "bytes": 9420, "counted": 3, "unused": 1}
    assert [row["name"] for row in stats["verdicts"]] == ["accept", "drop", "jump"]
    assert stats["verdicts"][0]["count"] == 2
    assert stats["verdicts"][0]["share"] == 50
    assert stats["verdicts"][0]["pct"] == 100.0
    assert [row["handle"] for row in stats["top_rules"]] == [4, 6]
    assert stats["top_rules"][1]["pct"] == round(7 * 100 / 120, 1)
    assert stats["busiest_chains"][0] == {"family": "inet", "table": "filter", "chain": "input", "count": 3, "pct": 100.0}
    assert [chain["hook"] for chain in stats["hooks"]] == ["input", "forward"]
    assert stats["hooks"][0]["exposed"] is True
    assert stats["hooks"][1]["exposed"] is False
    assert stats["exposed_count"] == 1


def test_build_dashboard_stats_empty():
    stats = service.build_dashboard_stats([], [])
    assert stats["totals"]["rules"] == 0
    assert stats["verdicts"] == []
    assert stats["top_rules"] == []
    assert stats["hooks"] == []


@patch('api.list_chain_request')
@patch('api.list_maps_request')
@patch('api.list_sets_request')
@patch('api.list_chains_request')
@patch('api.list_tables_request')
def test_dashboard_renders_live_charts(mock_tables, mock_chains, mock_sets, mock_maps, mock_chain_rules, logued_client):
    mock_tables.return_value = "table inet filter\n"
    mock_chains.return_value = CHAINS
    mock_sets.return_value = []
    mock_maps.return_value = []
    mock_chain_rules.return_value = CHAIN_RULES

    response = logued_client.get('/')

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Most matched rules" in body
    assert "tcp dport 22 → accept" in body
    assert "open by default" in body
    mock_tables.assert_called_once()


@patch('api.list_tables_request', side_effect=requests.ConnectionError("parser down"))
def test_dashboard_survives_backend_errors(mock_tables, logued_client):
    response = logued_client.get('/')
    assert response.status_code == 200
    assert b"Could not read the live ruleset" in response.data


@patch('api.requests.post')
@patch('api.service.check_set_or_map', return_value='ipv4_addr')
def test_create_rule_request_builds_valid_matches(mock_object_type, mock_post):
    mock_post.return_value.json.return_value = {"status": "success"}
    statement_term = {
        "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
        "src_ip_objects": "blocklist", "dst_ip_objects": "--Selects--",
        "src_port_objects": "--Selects--", "dst_port_objects": "web_ports",
        "input_interface": "eth0", "output_interface": None,
        "accept": None, "drop": True, "reject": None, "return_": None,
        "jump": "--Selects--", "go_to": "--Selects--", "queue": None,
    }

    expr, status = api.create_rule_request(1, "input", "filter", "inet", None, statement_term, "terminal")

    assert status == "Success"
    assert {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}} in expr
    assert {"input_interface": "eth0"} not in expr
    assert {"match": {"op": "in", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@blocklist"}} in expr
    assert {"match": {"op": "in", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": "@web_ports"}} in expr
    assert expr[-1] == {"drop": None}
    mock_object_type.assert_called_once_with("blocklist")
