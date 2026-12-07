from opentrust.metrics import Metrics


def test_metrics_render_request_counts_and_duration_sums():
    metrics = Metrics()
    metrics.record("GET", "/healthz", 200, 0.1)
    metrics.record("GET", "/healthz", 200, 0.2)
    rendered = metrics.render()
    assert 'opentrust_http_requests_total{method="GET",path="/healthz",status="200"} 2' in rendered
    assert 'opentrust_http_request_duration_seconds_count{method="GET",path="/healthz"} 2' in rendered
    assert 'opentrust_http_request_duration_seconds_sum{method="GET",path="/healthz"} 0.300000' in rendered


def test_metrics_escape_prometheus_label_values():
    metrics = Metrics()
    metrics.record("GET", '/a"b\\c\nd', 200, 0.01)
    rendered = metrics.render()
    assert 'path="/a\\"b\\\\c\\nd"' in rendered
