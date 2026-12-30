"""5.72.0: the three fields of the restore.first_start line are in the event schema, so the line the server writes on its first start after a
restore validates. With the fields missing from server/obs_schema.py the record is refused as 'unknown field'."""
from server import obs_schema

RECORD = {
    "v": 1, "ts": "2026-12-28T02:00:00.000Z", "level": "INFO", "component": "lifecycle", "event": "restore.first_start",
    "msg": "This server started for the first time after a restore.",
    "backup_created_at": "2026-12-27T02:00:00Z", "source_ocw_version": "5.72.0", "staging_removed": 0,
}


def test_the_restore_first_start_line_validates_with_its_three_fields():
    assert obs_schema.validate_record(RECORD) == []


def test_each_of_the_three_fields_is_registered_for_callers():
    for name in ("backup_created_at", "source_ocw_version", "staging_removed"):
        assert name in obs_schema.FIELD_BY_NAME and name in obs_schema.CALLER_FIELDS, name
