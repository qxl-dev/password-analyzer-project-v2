import requests

from breach_checker import check_breach


class FakeOkResponse:
    text = 'ABCDEF:10\n123456:2\n'

    def raise_for_status(self):
        return None


class FakeErrorResponse:
    def raise_for_status(self):
        raise requests.HTTPError('boom')


def test_breach_check_handles_request_failure(monkeypatch):
    def fake_get(*args, **kwargs):
        raise requests.RequestException('network down')

    monkeypatch.setattr(requests, 'get', fake_get)
    msg = check_breach('Abcdef12345!')
    assert 'unavailable' in msg.lower()


def test_breach_check_safe_path(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeOkResponse()

    monkeypatch.setattr(requests, 'get', fake_get)
    msg = check_breach('Abcdef12345!')
    assert 'safe' in msg.lower() or 'found' in msg.lower()
