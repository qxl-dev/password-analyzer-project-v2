import os
import tempfile

import pytest

os.environ["DATABASE_PATH"] = tempfile.NamedTemporaryFile(delete=False).name

from app import app as flask_app  # noqa: E402


@pytest.fixture()
def client():
    flask_app.config.update(TESTING=True)
    with flask_app.test_client() as test_client:
        yield test_client


def signup_and_login(client, username="demo", password="Password123!"):
    r1 = client.post('/api/signup', json={"username": username, "password": password})
    assert r1.status_code in (201, 409)
    r2 = client.post('/api/login', json={"username": username, "password": password})
    assert r2.status_code == 200


def test_index_page_loads(client):
    res = client.get('/')
    assert res.status_code == 200


def test_analyze_requires_password(client):
    res = client.post('/api/analyze', json={})
    assert res.status_code == 400


def test_auth_signup_login_me_logout_flow(client):
    signup = client.post('/api/signup', json={"username": "alice", "password": "Password123!"})
    assert signup.status_code == 201

    login = client.post('/api/login', json={"username": "alice", "password": "Password123!"})
    assert login.status_code == 200

    me = client.get('/api/me')
    assert me.status_code == 200
    assert me.get_json()["authenticated"] is True

    logout = client.post('/api/logout')
    assert logout.status_code == 200


def test_analyze_returns_crack_time(client):
    res = client.post('/api/analyze', json={"password": "Abcdef12345!"})
    assert res.status_code == 200
    data = res.get_json()
    assert "crack_time" in data
    assert "offline_fast_hash" in data["crack_time"]


def test_history_and_dashboard_require_auth(client):
    h = client.get('/api/history')
    d = client.get('/api/dashboard')
    assert h.status_code == 401
    assert d.status_code == 401


def test_saved_history_and_dashboard_after_analysis(client):
    signup_and_login(client, username="bob", password="Password123!")

    analyze = client.post('/api/analyze', json={"password": "Abcdef12345!"})
    assert analyze.status_code == 200

    history = client.get('/api/history')
    assert history.status_code == 200
    history_data = history.get_json()["history"]
    assert len(history_data) >= 1

    dashboard = client.get('/api/dashboard')
    assert dashboard.status_code == 200
    summary = dashboard.get_json()["summary"]
    assert summary["total_analyses"] >= 1
