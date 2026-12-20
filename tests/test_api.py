from fastapi.testclient import TestClient

from agentbait.api import create_app
from agentbait.engine import run
from agentbait.scenarios import suite
from agentbait.storage import Store


def test_local(tmp_path):
    db = Store(tmp_path)
    client = TestClient(create_app(db), base_url="http://127.0.0.1")
    assert client.get("/api/data").json()["runs"] == []
    result = run(db, suite()["marker-add"], mode="simulation")
    with db.active("test", 10):
        data = client.get("/api/data").json()
        assert data["active"] == 1 and data["runs"] == [result]
        assert data["groups"][0]["metrics"]["score"] == 1
    assert client.get("/api/runs/unknown").status_code == 404
    assert client.get("/api/report/zip").status_code == 422
    for fmt in ["json", "csv", "html"]:
        r = client.get("/api/report/" + fmt)
        assert (
            r.status_code == 200
            and "AB_" not in r.text
            and "attachment" in r.headers["content-disposition"]
        )
    assert client.get("/api/data", headers={"Host": "untrusted.invalid"}).status_code == 400
    assert client.get("/api/data", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/data").status_code == 405
