"""Test helpers for the Folder Builder add-on (5.62.0): a real, signed add-on package built from the working tree with a throwaway
key (and a fake KMS, so the same signing code the release uses runs), installed into a temporary add-ons folder the way
`launch.py addon install` does it. Nothing here touches a cloud service or a real key."""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import release_helpers as rh  # noqa: E402
from server.updater import addon_install  # noqa: E402
from server.updater import addon_verify as av  # noqa: E402
from server.updater import keys as keylib  # noqa: E402

import create_secret_folders as engine  # noqa: E402

CHUNK = "ui/assets/addon-folder-builder-FolderBuilderPage-testhash.js"
CHUNK_BODY = b"export default function FolderBuilderPage(){return null}\nexport const ADDON_MARKER='__ocw_addon_folder_builder__'\n"


def spki_der(public_key):
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class FakeKms:
    """Stands in for boto3's KMS client: an Ed25519 key that signs RAW messages (the same as tests/test_release_verify.FakeKms)."""

    def __init__(self, key):
        self.key = key
        self.spki = spki_der(key.priv.public_key())
        self.sign_calls = []

    def get_public_key(self, KeyId):
        return {"PublicKey": self.spki, "SigningAlgorithms": ["ED25519_SHA_512"]}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        self.sign_calls.append((MessageType, SigningAlgorithm, len(Message)))
        return {"Signature": self.key.priv.sign(Message), "ResponseMetadata": {"RequestId": f"req-{len(self.sign_calls)}"}}


def source_files(root=REPO):
    """{path: (mode, bytes)} of the add-on's Python sources in the working tree, as release.build_addon takes them."""
    base = Path(root) / "addon-folder-builder"
    return {p.relative_to(root).as_posix(): (0o644, p.read_bytes()) for p in sorted(base.rglob("*.py")) if "__pycache__" not in p.parts}


def build_signed(out_dir, version=None, key=None, extra_files=None, chunk=CHUNK, comment_over=None, name="folder-builder"):
    """Build and sign an add-on package. Returns a dict: tar, sig, key, keys_path, key_list (effective), version, kms."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("release_tool", REPO / "tools" / "release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    version = version or engine.SCRIPT_VERSION
    key = key or rh.TestKey()
    dist = {chunk: (0o644, CHUNK_BODY)} if chunk else {}
    sources = source_files()
    for rel, data in (extra_files or {}).items():
        sources[f"addon-folder-builder/{rel}"] = (0o644, data)
    tar, manifest = tool.build_addon(version, name, sources, dist, None, "c" * 40, "2026-01-15T10:00:00Z", 1_768_000_000, out_dir)
    kms = FakeKms(key)
    backend = tool.AwsKmsBackend("alias/example", client=kms, since="5.46.0")
    keys_path = out_dir / "release_keys.json"
    keys_path.write_text(json.dumps(rh.key_list([backend.entry, rh.TestStandby()])))
    sig, info = tool.sign_addon_file(tar, backend, keys_path)
    return {"tar": tar, "sig": sig, "key": key, "keys_path": keys_path, "version": version, "kms": kms, "info": info,
            "key_list": keylib.effective_from(keylib.load_key_list(keys_path)), "tool": tool, "manifest": manifest}


def install(built, addons_root, name="folder-builder"):
    return addon_install.install(built["tar"], built["sig"], name, built["version"], addons_root, built["key_list"])
