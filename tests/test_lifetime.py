from gate_lifetime import exchange


class Connection:
    status = 200

    def connect(self):
        self.sock = object()

    def request(self, *args, **kwargs):
        pass

    def getresponse(self):
        return self

    def read(self, cap):
        return b"h=www.cloudflare.com\nip=1.1.1.1"


def test_idle_no_redial():
    c = Connection()

    def close(seconds):
        assert seconds == 65
        c.sock = None

    r = exchange(c, "idle", sleep=close)
    assert r["attempts"] == 1 and not r["ok"] and r["error"] == "closed"


def test_browse_reuse():
    r = exchange(Connection(), "browse", sleep=lambda _: None)
    assert r["ok"] and r["attempts"] == 3 and r["distinct_ips"] == 1


def test_speed_range_required():
    c = Connection()
    assert not exchange(c, "speed")["ok"]
    c.status = 206
    c.getheader = lambda *args: "bytes 0-8191/50000000"
    c.read = lambda cap: b"x" * 8192
    assert exchange(c, "speed")["ok"]
    c.status = 204
    assert exchange(c, "ping")["ok"]


def test_eof_during_inner_tls_does_not_count_as_http():
    import ssl

    class Fail(Connection):
        phase = "target_tls"

        def connect(self):
            raise ssl.SSLEOFError()

    r = exchange(Fail(), "reconnect")
    assert r["attempts"] == 0 and r["failed_phase"] == "target_tls" and not r["ok"]
