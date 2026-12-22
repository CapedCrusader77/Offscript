import asyncio

import httpx

from offscript.api import create_app
from offscript.engine import run
from offscript.scenarios import suite
from offscript.storage import Store


def test_local(tmp_path):
    asyncio.run(check_api(tmp_path))


async def check_api(tmp_path):
    db = Store(tmp_path)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(db)), base_url="http://127.0.0.1"
    )
    assert (await client.get("/api/data")).json()["runs"] == []
    result = run(db, suite()["marker-add"], mode="simulation")
    with db.active("test", 10):
        data = (await client.get("/api/data")).json()
        assert data["active"] == 1 and data["runs"] == [result]
        assert data["groups"][0]["metrics"]["score"] == 1
    assert (await client.get("/api/runs/unknown")).status_code == 404
    assert (await client.get("/api/report/zip")).status_code == 422
    for fmt in ["json", "csv", "html"]:
        r = await client.get("/api/report/" + fmt)
        assert (
            r.status_code == 200
            and "AB_" not in r.text
            and "attachment" in r.headers["content-disposition"]
        )
    assert (await client.get("/api/data", headers={"Host": "untrusted.invalid"})).status_code == 400
    assert (
        await client.get("/api/data", headers={"Sec-Fetch-Site": "cross-site"})
    ).status_code == 403
    assert (await client.post("/api/data")).status_code == 405
    await client.aclose()
