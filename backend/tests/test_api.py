from conftest import auth_header


def admin_header(client):
    return auth_header(client, "admin@example.com", "AdminPass123", register=False)


def test_register_login_and_me(client):
    headers = auth_header(client)
    assert client.get("/api/auth/me", headers=headers).json()["role"] == "user"
    assert auth_header(client, "ASHA@example.com", register=False)
    duplicate = {"name": "Asha", "email": "asha@example.com", "password": "Passw0rd123"}
    assert client.post("/api/auth/register", json=duplicate).status_code == 409
    wrong = {"email": "asha@example.com", "password": "nope"}
    assert client.post("/api/auth/login", json=wrong).status_code == 401
    weak = {"name": "Bo", "email": "bo@example.com", "password": "password"}
    assert client.post("/api/auth/register", json=weak).status_code == 422


def test_protected_routes_need_a_token(client):
    for path in ("/api/dashboard", "/api/scans", "/api/reports", "/api/admin/users"):
        assert client.get(path).status_code == 401
    assert client.get("/api/scans", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_scan_history_dashboard_and_reports(client):
    headers = auth_header(client)
    high = client.post("/api/scans/url", json={"url": "http://paypa1.com/login"}, headers=headers)
    assert high.status_code == 201 and high.json()["risk_level"] == "HIGH"
    client.post("/api/scans/url", json={"url": "https://example.com"}, headers=headers)
    client.post("/api/scans/email", json={"subject": "Hi", "body": "See you soon"}, headers=headers)
    assert client.post("/api/scans/url", json={"url": "nonsense"}, headers=headers).status_code == 422

    assert client.get("/api/scans?risk_level=HIGH", headers=headers).json()["total"] == 1
    assert client.get("/api/scans?scan_type=email", headers=headers).json()["total"] == 1
    assert client.get("/api/scans?search=PAYPA", headers=headers).json()["total"] == 1
    assert client.get("/api/scans?search=%25", headers=headers).json()["total"] == 0

    stats = client.get("/api/dashboard", headers=headers).json()
    assert stats["total"] == 3 and stats["by_type"] == {"url": 2, "email": 1}
    assert len(stats["trend"]) == 14 and stats["trend"][-1]["HIGH"] == 1

    report = client.post("/api/reports", json={"report_type": "summary"}, headers=headers).json()
    assert report["details"]["totals"]["total"] == 3
    csv = client.get(f"/api/reports/{report['id']}/csv", headers=headers)
    assert "paypa1.com" in csv.text
    single = client.post("/api/reports", json={"report_type": "scan", "scan_id": high.json()["id"]}, headers=headers)
    assert single.status_code == 201


def test_users_cannot_touch_each_others_data(client):
    owner = auth_header(client)
    scan = client.post("/api/scans/url", json={"url": "https://example.com"}, headers=owner).json()
    report = client.post("/api/reports", json={"report_type": "summary"}, headers=owner).json()
    other = auth_header(client, "mallory@example.com")
    assert client.get(f"/api/scans/{scan['id']}", headers=other).status_code == 404
    assert client.delete(f"/api/scans/{scan['id']}", headers=other).status_code == 404
    assert client.get(f"/api/reports/{report['id']}/csv", headers=other).status_code == 404
    bad = {"report_type": "scan", "scan_id": scan["id"]}
    assert client.post("/api/reports", json=bad, headers=other).status_code == 404
    assert client.delete(f"/api/scans/{scan['id']}", headers=owner).status_code == 204


def test_admin(client):
    user = auth_header(client)
    client.post("/api/scans/email", json={"subject": "Payroll", "body": "private-salary-figure"}, headers=user)
    assert client.get("/api/admin/users", headers=user).status_code == 403

    admin = admin_header(client)
    users = client.get("/api/admin/users", headers=admin).json()
    target = next(u for u in users if u["email"] == "asha@example.com")
    assert target["scans"] == 1
    assert client.get("/api/admin/analytics", headers=admin).json()["users"] == 2
    logs = client.get("/api/admin/logs", headers=admin).json()
    assert "private-salary-figure" not in str(logs) and "Payroll" in str(logs)
    assert client.get("/api/admin/logs?search=private-salary", headers=admin).json()["total"] == 0
    assert client.get("/api/admin/logs?search=asha", headers=admin).json()["total"] == 1

    disable = client.patch(f"/api/admin/users/{target['id']}", json={"is_active": False}, headers=admin)
    assert disable.status_code == 204
    assert client.get("/api/dashboard", headers=user).status_code == 401
    me = next(u for u in users if u["role"] == "admin")
    assert client.patch(f"/api/admin/users/{me['id']}", json={"role": "user"}, headers=admin).status_code == 400


def test_login_rate_limit(client):
    body = {"email": "x@example.com", "password": "wrong"}
    codes = [client.post("/api/auth/login", json=body).status_code for _ in range(12)]
    assert codes[-1] == 429
