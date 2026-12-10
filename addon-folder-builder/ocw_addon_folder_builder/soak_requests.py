"""Requests the release soak (tools/soak.py) sends to the add-on's routes while it is on: every method, every route, bodies that are
valid enough to get past the first checks and harmless (the server under soak has no environment, so nothing leaves it). The soak
loads this file from the package it is given; nothing in the server imports it."""

P = "/api/addons/folder-builder"
RG = "aaaaaaaa-0000-4000-8000-000000000001"
PROJ = "aaaaaaaa-0000-4000-8000-000000000002"
FOLDER = "aaaaaaaa-0000-4000-8000-000000000003"

REQUESTS = [
    ("GET", f"{P}/status", None),
    ("POST", f"{P}/csv", {"file": "soak-template.csv", "rows": [{"path": "A/B", "description": "d"}]}),
    ("POST", f"{P}/preview", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]}),
    ("POST", f"{P}/execute", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]}),
    ("POST", f"{P}/resource_groups", {"name": "rg", "group_ids": ["g1"]}),
    ("POST", f"{P}/resource_groups/{RG}/projects", {"name": "p"}),
    ("POST", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}/policy", {"mode": "existing", "policy_id": FOLDER}),
    ("DELETE", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}", None),
    ("POST", f"{P}/groups", {"name": "g"}),
    ("DELETE", f"{P}/groups/g1/members/someone", None),
    ("POST", f"{P}/service_account/groups", {"group_id": "g1"}),
    ("POST", f"{P}/credentials", {"key_id": "k"}),
    ("DELETE", f"{P}/credentials", None),
]
