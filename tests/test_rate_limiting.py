"""Verify rate limiting on protected domains.

Uses a unit test approach to avoid interference from other tests
sharing the session-scoped proxy's rate limiter state.
"""

import json

import pytest

from api_shield.proxy import ReadOnlyFilter


class TestRateLimiting:
    def test_check_rate_limit_blocks_after_threshold(self):
        """The _check_rate_limit method blocks after max count is reached."""
        config = {
            "protected_domains": [
                {
                    "domain": "test.example.com",
                    "allowed_methods": ["GET"],
                    "rate_limit": "5/min",
                }
            ],
            "proxy": {},
        }
        f = ReadOnlyFilter(config)
        rule = f.rules[0]

        # First 5 should pass
        for i in range(5):
            assert not f._check_rate_limit(rule, "test.example.com"), (
                f"Request {i} should NOT be rate limited"
            )

        # 6th should be blocked
        assert f._check_rate_limit(rule, "test.example.com"), (
            "6th request should be rate limited"
        )

    def test_rate_limit_is_per_domain(self):
        """Rate limits are tracked independently per domain."""
        config = {
            "protected_domains": [
                {"domain": "a.com", "allowed_methods": ["GET"], "rate_limit": "2/min"},
                {"domain": "b.com", "allowed_methods": ["GET"], "rate_limit": "2/min"},
            ],
            "proxy": {},
        }
        f = ReadOnlyFilter(config)

        rule_a = f.rules[0]
        rule_b = f.rules[1]

        # Exhaust a.com limit
        f._check_rate_limit(rule_a, "a.com")
        f._check_rate_limit(rule_a, "a.com")
        assert f._check_rate_limit(rule_a, "a.com")  # blocked

        # b.com should still be fine
        assert not f._check_rate_limit(rule_b, "b.com")

    def test_no_rate_limit_means_unlimited(self):
        """If rate_limit is not set, requests are never rate limited."""
        config = {
            "protected_domains": [
                {"domain": "unlimited.com", "allowed_methods": ["GET"]},
            ],
            "proxy": {},
        }
        f = ReadOnlyFilter(config)
        rule = f.rules[0]

        for _ in range(1000):
            assert not f._check_rate_limit(rule, "unlimited.com")

    def test_rate_limit_parsing(self):
        """Various rate limit formats are parsed correctly."""
        config = {
            "protected_domains": [
                {"domain": "per-sec.com", "allowed_methods": ["GET"], "rate_limit": "1/sec"},
            ],
            "proxy": {},
        }
        f = ReadOnlyFilter(config)
        rule = f.rules[0]

        assert not f._check_rate_limit(rule, "per-sec.com")
        assert f._check_rate_limit(rule, "per-sec.com")  # 2nd in same second
