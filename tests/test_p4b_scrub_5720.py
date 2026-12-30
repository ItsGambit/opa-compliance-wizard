"""5.72.0 P4b (lane A): the shared redactor with hostile input (P4 security M4 = engineering N7, and L4)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server", "updater", "root"))
import ocw_scrub  # noqa: E402


def test_p4b_a_nul_digits_nul_in_the_input_never_raises_and_makes_no_folder_label():
    r = ocw_scrub.Redactor(path_roots=[("/var/backups/ocw", "<backup-folder>")])
    out = r.redact("wrote /var/backups/ocw/x and \x007\x00 here")
    assert "<backup-folder>" in out and "\x00" not in out
    # a forged marker with no folder in the line must not turn into a label either
    r2 = ocw_scrub.Redactor(path_roots=[("/var/backups/ocw", "<backup-folder>")])
    assert "<backup-folder>" not in r2.redact("a \x000\x00 b")
    # a forged marker next to a real folder must not borrow the real folder's label by its number
    r3 = ocw_scrub.Redactor(path_roots=[("/var/backups/ocw", "<backup-folder>")])
    out3 = r3.redact("\x000\x00 and /var/backups/ocw")
    assert out3.count("<backup-folder>") == 1


def test_p4b_a_a_tenant_word_equal_to_a_marker_word_does_not_cut_the_secret_marker():
    for whole in (False, True):
        r = ocw_scrub.Redactor(tenant_values=["REDACTED"], secret_values=["abcdefgh"], whole_word_tenants=whole)
        assert "[REDACTED:secret]" in r.redact("x abcdefgh y")
        assert "abcdefgh" not in r.redact("x abcdefgh y")
    r = ocw_scrub.Redactor(tenant_values=["secret"], secret_values=["abcdefgh"])
    assert r.redact("x abcdefgh y") == "x [REDACTED:secret] y"
