from opentrust.ratelimit import RateLimiter


def test_sliding_window_rate_limit_and_expiry():
    limiter = RateLimiter(limit=2, window_seconds=10, max_clients=5)
    assert limiter.check("client-a", now=0) is None
    assert limiter.check("client-a", now=1) is None
    assert limiter.check("client-a", now=2) == 8
    assert limiter.check("client-a", now=10) is None


def test_rate_limiter_bounds_client_state():
    limiter = RateLimiter(limit=1, window_seconds=60, max_clients=2)
    assert limiter.check("client-a", now=0) is None
    assert limiter.check("client-b", now=0) is None
    assert limiter.check("client-c", now=0) is None
    assert len(limiter._events) == 2


def test_rate_limiter_rejects_invalid_settings():
    import pytest

    with pytest.raises(ValueError, match="positive integers"):
        RateLimiter(limit=0)


def test_rate_limiter_rejects_unbounded_settings():
    import pytest

    with pytest.raises(ValueError, match="supported bounds"):
        RateLimiter(limit=10_001)
