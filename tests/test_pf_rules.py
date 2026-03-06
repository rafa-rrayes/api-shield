"""Unit tests for macOS pf rule generation and verification."""

from api_shield.namespace import generate_pf_anchor_rules, parse_pf_verify_output


class TestPfRuleGeneration:
    def test_rules_contain_rdr(self):
        rules = generate_pf_anchor_rules(8080)
        assert "rdr pass on lo0" in rules

    def test_rules_contain_route_to(self):
        rules = generate_pf_anchor_rules(8080)
        assert "pass out route-to lo0" in rules

    def test_rules_contain_user_exclusion(self):
        rules = generate_pf_anchor_rules(8080)
        assert "user != nobody" in rules

    def test_rules_contain_correct_port(self):
        rules = generate_pf_anchor_rules(9090)
        assert "port 9090" in rules

    def test_rules_target_http_and_https(self):
        rules = generate_pf_anchor_rules(8080)
        assert "port {80, 443}" in rules

    def test_rules_redirect_to_loopback(self):
        rules = generate_pf_anchor_rules(8080)
        assert "-> 127.0.0.1 port 8080" in rules

    def test_rules_inet_proto_tcp(self):
        rules = generate_pf_anchor_rules(8080)
        assert "inet proto tcp" in rules


class TestPfVerifyOutput:
    def test_both_rules_present(self):
        sr = "pass out route-to (lo0) inet proto tcp from any to any port = 80 user != nobody"
        sn = "rdr pass on lo0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080"
        assert parse_pf_verify_output(sr, sn) is True

    def test_missing_filter_rules(self):
        sr = ""
        sn = "rdr pass on lo0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080"
        assert parse_pf_verify_output(sr, sn) is False

    def test_missing_rdr_rules(self):
        sr = "pass out route-to (lo0) inet proto tcp from any to any port = 80 user != nobody"
        sn = ""
        assert parse_pf_verify_output(sr, sn) is False

    def test_both_empty(self):
        assert parse_pf_verify_output("", "") is False
