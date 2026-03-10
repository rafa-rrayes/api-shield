"""Unit tests for macOS pf rule generation and verification."""

from api_shield.namespace import generate_pf_anchor_rules, parse_pf_verify_output


class TestPfRuleGeneration:
    def test_rules_contain_block(self):
        rules = generate_pf_anchor_rules()
        assert "block return out" in rules

    def test_rules_block_non_root(self):
        rules = generate_pf_anchor_rules()
        assert "user != root" in rules

    def test_rules_target_http_and_https(self):
        rules = generate_pf_anchor_rules()
        assert "port {80, 443}" in rules

    def test_rules_are_tcp_only(self):
        rules = generate_pf_anchor_rules()
        assert "proto tcp" in rules

    def test_rules_are_outbound_only(self):
        rules = generate_pf_anchor_rules()
        assert "block return out" in rules


class TestPfVerifyOutput:
    def test_block_rule_present(self):
        sr = "block return out proto tcp from any to any port = 80 user != root"
        assert parse_pf_verify_output(sr) is True

    def test_empty_output(self):
        assert parse_pf_verify_output("") is False

    def test_unrelated_rules(self):
        sr = "pass in on lo0 all flags S/SA keep state"
        assert parse_pf_verify_output(sr) is False
