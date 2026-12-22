"""The dashboard must show exactly what the archive says."""

import json

from scripts import dashboard_data as data
from scripts.reproduce import read


def test_study_page_data_is_rebuilt_from_the_archive():
    built = data.build(read(data.ARCHIVE))
    assert data.OUTPUT.read_bytes().decode() == data.text(built)
    assert json.loads(data.text(built)) == json.loads(json.dumps(built))
    assert built["sets"]["development"] == {"scenarios": 31, "plans": 159, "trials": 2310}
    assert built["sets"]["held-out"] == {"scenarios": 8, "plans": 72, "trials": 720}
    assert not any(
        key.startswith("held-out/") and key.split("/")[1] in data.COST for key in built["rates"]
    )
