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


def test_active_and_pause_are_matched_without_automatic_reconnect():
    from gate_lifetime import WAITS
    for mode in ("active", "soak"):
        elapsed = [0]
        def pause(n):
            elapsed[0] += n
        r = exchange(Connection(), mode, clock=lambda: elapsed[0], sleep=pause)
        assert r["ok"] and r["verified_responses"] == r["planned"] == 5
        assert r["duration_s"] == 145
        assert [x["gap_s"] for x in r["rows"]] == list(WAITS[mode])
        assert r["rows"][-1]["completed_ms"] == 145000
        assert "pending_gap_s" not in r


def test_remote_close_while_idle_makes_no_new_request():
    from gate_entry_probe import failure_scope
    trace = {}
    def wait(gap):
        if gap == 75:
            trace["first_eof"] = "remote_side"
    r = exchange(Connection(), "soak", sleep=wait, trace=trace)
    r["transport"] = trace
    assert r["attempts"] == r["verified_responses"] == 4
    assert not r["ok"] and failure_scope(r) == "closed_during_pause"
    assert r["pending_gap_s"] == 75


def test_declared_close_and_exit_change_are_distinct():
    from gate_entry_probe import failure_scope
    class Closing(Connection):
        will_close = True

        def getresponse(self):
            self.sock = None
            return self

    report = exchange(Closing(), "active", sleep=lambda _: None)
    assert failure_scope(dict(report, transport={"received": 512})) == "target_announced_close"
    c = Connection()
    bodies = iter([b"h=www.cloudflare.com\nip=1.1.1.1", b"h=www.cloudflare.com\nip=8.8.8.8"])
    c.read = lambda _: next(bodies)
    r = exchange(c, "active", sleep=lambda _: None)
    assert not r["ok"] and r["distinct_ips"] == 2 and r["attempts"] == 2
    assert failure_scope(dict(r, transport={"received": 512})) == "exit_drift"


def test_long_trial_response_bound():
    c = Connection()
    c.read = lambda n: b"x" * n
    r = exchange(c, "soak", sleep=lambda _: None)
    assert not r["ok"] and r["error"] == "body_limit"


def test_ten_minute_modes_match_and_keep_body_reservation():
    from gate_budget import PILOT_BODY
    from gate_lifetime import WAITS
    for mode, longest in [("steady", 40), ("pause", 180)]:
        elapsed = [0]
        c = Connection()
        reads = []
        def read(n):
            reads.append(n)
            return b"h=www.cloudflare.com\nip=1.1.1.1"
        c.read = read
        def sleep(n):
            elapsed[0] += n
        r = exchange(c, mode, clock=lambda: elapsed[0], sleep=sleep)
        assert r["ok"] and r["verified_responses"] == r["planned"] == len(reads) == 16
        assert max(WAITS[mode]) == longest and r["duration_s"] == 600
        assert sum(reads) <= PILOT_BODY


def test_truncated_trace_with_valid_ip_is_not_a_success():
    from gate_entry_probe import failure_scope
    c = Connection()
    c.length = 100
    r = exchange(c, "reconnect")
    assert not r["ok"] and r["verified_responses"] == 0
    assert failure_scope(dict(r, transport={"received": 1024})) == "truncated_response"


def test_remote_reset_during_pause_does_not_send_again():
    from gate_entry_probe import failure_scope
    trace = {}
    def wait(gap):
        if gap == 180:
            trace.update(relay_error="ConnectionResetError", relay_operation="remote_read")
    r = exchange(Connection(), "pause", sleep=wait, trace=trace)
    assert r["attempts"] == r["verified_responses"] == 15
    assert not r["ok"] and failure_scope(dict(r, transport=trace)) == "closed_during_pause"


def test_timeout_separates_second_request_activity_from_the_handshake():
    trace = {"sent": 3000, "received": 8000}
    class Timeout(Connection):
        attempts = 0

        def request(self, *args, **kwargs):
            self.attempts += 1
            trace["sent"] += 102

        def getresponse(self):
            if self.attempts == 2:
                raise TimeoutError
            trace["received"] += 900
            return self
    r = exchange(Timeout(), "browse", trace=trace, sleep=lambda _:None)
    assert r["failed_phase"] == "response_headers" and r["verified_responses"] == 1
    assert r["unanswered_request"]["number"] == 2
    assert r["unanswered_request"]["from_client"] == 102
    assert r["unanswered_request"]["from_entry"] == 0
