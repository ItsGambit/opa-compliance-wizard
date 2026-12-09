"""Add-ons on a computer (launch.py), 5.62.0.

    python launch.py addon status
    python launch.py addon install folder-builder [--from-file ocw-addon-folder-builder-X.Y.Z.tar.gz]
    python launch.py addon uninstall folder-builder [--confirm folder-builder]
    python launch.py addon enable folder-builder [--confirm folder-builder]
    python launch.py addon disable folder-builder [--confirm folder-builder]

The same verifier as a server (server/updater/addon_verify.py, the keys pinned in THIS install), the same allow-list, the same
unpacking (server/updater/addon_install.py). What differs: there is no root and no identity provider on a computer, so nothing is
protected by anyone else's account. The add-on's folder (<data folder>/addons/<name>/<version>/) belongs to the person who runs the
tool, and what protects it is the check against the signed manifest at every start of the dashboard; and there is no MFA, so each
change asks the person to type the add-on's name, as the upgrade asks for the version. Nothing is faked.

Each change is written to the audit log with the actor `cli:<operating-system user>`.
After `launch.py upgrade` the add-on for the new version is installed the same way (the upgrade says so); it is looked for in
exactly one folder, named for the exact version.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

EXIT_OK, EXIT_REFUSED, EXIT_FAILED = 0, 2, 3


def _actor():
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001
        return "cli:unknown"


def _confirm(args, name, say, what):
    if getattr(args, "confirm", None) == name:
        return True
    say(f"{what} Type the add-on's name to go on ({name}):")
    try:
        typed = input("> ")
    except EOFError:
        return False
    return typed.strip() == name


def build_parser():
    p = argparse.ArgumentParser(prog="launch.py addon", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    for name in ("install", "uninstall", "enable", "disable"):
        s = sub.add_parser(name)
        s.add_argument("name")
        s.add_argument("--confirm", help="the add-on's name (otherwise you are asked to type it)")
        if name == "install":
            s.add_argument("--from-file", dest="from_file", help="the add-on package; its .minisig must sit next to it (default: download it)")
    return p


def main(argv, root, say=print):
    sys.path.insert(0, str(root))
    args = build_parser().parse_args(argv)
    import addons
    import create_secret_folders as engine
    from . import addon_install
    from . import addon_verify as av
    from . import check
    from . import keys as keylib
    if args.cmd == "status":
        for name in sorted(av.ADDONS):
            st = addons.status(name)
            if st["state"] == "not_installed":
                versions = st.get("other_versions") or []
                say(f"{name}: not installed" + (f" (a copy for {', '.join(versions)} is here, but this is {st['core_version']})" if versions else "")
                    + ". This install only reads from OPA and Okta.")
            else:
                say(f"{name}: {st['state']} (version {st['version']}, signed with key {st['signed_by']})"
                    + (f". {st['reason_text']}" if st.get("reason_text") else ""))
        return EXIT_OK
    name = args.name
    if name not in av.ADDONS:
        say(f"ERROR: '{name}' is not an add-on this version knows ({', '.join(sorted(av.ADDONS))}).")
        return EXIT_REFUSED
    version = engine.SCRIPT_VERSION
    base = addons.addons_root()
    try:
        if args.cmd == "install":
            if not _confirm(args, name, say, f"This installs the {name} add-on, which can create, change and delete things in OPA and Okta, "
                                              f"after you turn it on (python launch.py addon enable {name})."):
                say("Not confirmed; nothing was installed.")
                return EXIT_REFUSED
            fname = av.package_file_name(name, version)
            if args.from_file:
                tar, sig = Path(args.from_file), Path(args.from_file + ".minisig")
                tmp = None
            else:
                import tempfile
                tmp = tempfile.TemporaryDirectory(prefix="ocw-addon-")
                tar, sig = Path(tmp.name) / fname, Path(tmp.name) / (fname + ".minisig")
                url_base = (os.environ.get("OPA_RELEASE_BASE_URL") or check.DEFAULT_RELEASE_DOWNLOAD_BASE).rstrip("/")
                hosts = check.GITHUB_HOSTS if not os.environ.get("OPA_RELEASE_BASE_URL") else check.hosts_for(url_base)
                for fn, out in ((fname, tar), (fname + ".minisig", sig)):
                    got = check.fetch(f"{url_base}/v{version}/{fn}", hosts, None, check.USER_AGENT, max_bytes=av.MAX_ADDON_BYTES,
                                      timeout=120, accept="application/octet-stream")
                    if got.status != "ok":
                        say(f"ERROR: could not download {fn}: {got.detail or got.code}. Download it yourself and use --from-file.")
                        return EXIT_FAILED
                    out.write_bytes(got.body)
            try:
                info = addon_install.install(tar, sig, name, version, base, keylib.effective_key_list())
            finally:
                if tmp is not None:
                    tmp.cleanup()
            engine.log_audit_event(_actor(), None, "addon.installed", {"name": name, "version": info.version, "sha256": info.sha256,
                                                                      "signed_by": info.key_id, "via": "cli"}, user_agent="cli")
            say(f"Installed {name} {info.version}: signature verified (key {info.key_id}). Next: python launch.py addon enable {name}")
            return EXIT_OK
        if args.cmd == "uninstall":
            if not _confirm(args, name, say, f"This removes the {name} add-on's code. What it created in OPA and Okta, and its audit entries, stay."):
                say("Not confirmed; nothing was removed.")
                return EXIT_REFUSED
            addons.disable(name, actor=_actor())
            removed = addon_install.remove(name, base)
            engine.log_audit_event(_actor(), None, "addon.uninstalled", {"name": name, "versions": removed, "via": "cli"}, user_agent="cli")
            say(f"Removed {name} ({', '.join(removed) or 'nothing was installed'}). Its write credential stays in this computer's credential "
                "store; remove it in Settings > Add-ons before uninstalling next time.")
            return EXIT_OK
        if args.cmd == "enable":
            if not _confirm(args, name, say, f"This turns the {name} add-on on. There is no MFA on a computer: anyone who can use this "
                                             "dashboard as you can then change things in OPA and Okta."):
                say("Not confirmed; nothing changed.")
                return EXIT_REFUSED
            try:
                addons.enable(name, actor=_actor())
            except addons.AddonError as exc:
                engine.log_audit_event(_actor(), None, "addon.refused", {"name": name, "reason": exc.code, "when": "enable", "via": "cli"}, user_agent="cli")
                say(f"ERROR: {exc}")
                return EXIT_REFUSED
            engine.log_audit_event(_actor(), None, "addon.enabled", {"name": name, "via": "cli"}, user_agent="cli")
            say(f"{name} is on. Restart the dashboard if it is running.")
            return EXIT_OK
        if args.cmd == "disable":
            addons.disable(name, actor=_actor())
            engine.log_audit_event(_actor(), None, "addon.disabled", {"name": name, "via": "cli"}, user_agent="cli")
            say(f"{name} is off. Restart the dashboard if it is running.")
            return EXIT_OK
    except (av.AddonVerifyError, addon_install.InstallError, keylib.KeyListError) as exc:
        engine.log_audit_event(_actor(), None, "addon.refused", {"name": name, "reason": getattr(exc, "code", "failed"), "when": args.cmd,
                                                                "message": str(exc)[:300], "via": "cli"}, user_agent="cli")
        say(f"ERROR: {exc}")
        return EXIT_REFUSED
    return EXIT_OK
