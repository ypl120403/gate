import json

import requests

import vpngate
from vpngate import Node


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


class FakeResponse:
    def __init__(self, payload=None, status_code=200, *, content=None, headers=None):
        self._payload = payload
        self.content = content if content is not None else json.dumps(payload).encode()
        self.headers = headers or {}
        self.status_code = status_code
        self.closed = False

    def json(self):
        return self._payload

    def iter_content(self, chunk_size):
        for index in range(0, len(self.content), chunk_size):
            yield self.content[index : index + chunk_size]

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"HTTP {self.status_code}")

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class FakeSession:
    def __init__(self, response=None, error=None):
        self._response = response
        self._error = error

    def get(self, url, timeout=None, *, allow_redirects=False, stream=True):
        assert not allow_redirects and stream
        if self._error:
            raise self._error
        return self._response


def run_check(payload, status_code=200, error=None):
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    session = FakeSession(FakeResponse(payload, status_code), error)
    return vpngate.check_one(node, session, "https://w.example.net/check?sstp=vpn:vpn@", 5)
