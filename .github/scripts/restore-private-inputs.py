#!/usr/bin/env python3
"""Restore only approved private inputs to an ephemeral build workspace."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import sys
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

ALLOWED_REPO = "cleverk2000-code/photoframe-data"
IMMUTABLE_REF = "0ae5a936de824b55b7512cc19d12d8e86c81453f"
DYNAMIC_REF = "ha-manager-data-20261218"
ALLOWED = {
    ".github/scripts/photoframe_0110_cloud_diagnostics_payload.json": "2fef841f07fbd07368f21bb8b83d6a73c3be6930",
    ".github/scripts/photoframe_0112_private_summary_payload.json": "d6b027fd64fe4e695a3c46743194573a161329a1",
    ".github/scripts/photoframe_0111_dashboard_payload.json": "503a8e2eeaf47d9016b9119883ac077c57501101",
    ".github/scripts/photoframe_0113_seeed_scratch_payload.json": "789a2bd5422cddcee9737f0c9c2dd936371a41ea",
    ".github/scripts/photoframe_0114_seeed_slot_payload.json": "d4f3e006ca03ef9d17da3e0753fe27e29137ef76",
    ".github/scripts/chicago-018.pack": "9b6ed9b69196fce7f3104a07c97fea3398024b39",
    ".github/scripts/photoframe_0117_dedicated.json": "63c1ca335e34bba17cbb7bc6bd8fb3f47beee0eb",
    ".github/scripts/photoframe_0118_web_deploy.json": "c217f2f2504ea6093fc1c9ca0f393bfcc57f7191",
    ".github/scripts/photoframe_seeed_012_payload.json": "0adaad262927343093756f03ceb38c0de3e20b06",
    ".github/scripts/photoframe_0116_seeed_owned_auto_payload.json": "de68e027a62f8e194d1bd7aad6496bcfcd9583cf",
    ".github/scripts/photoframe_0115_seeed_live_art_payload.json": "7af6f7ef6ef521bcb785eaa4d4fbad4fac9a8f22",
    ".github/scripts/photoframe_focal_011_payload.json": "80491d26aa152317aff47d3eba0c64efe13d92d5",
    ".github/scripts/photoframe_seeed_018_payload.json": "4903e329b63d891ec27adf6508ef129e1949dda0",
    ".github/scripts/photoframe_seeed_014_payload.json": "ca5b19c51122fd81a8a3cecc2683d7c74f1a09b2",
    ".github/scripts/photoframe_seeed_013_payload.json": "0d87d377dcb27978d339ffab31e0c903aa34291e",
    ".github/scripts/photoframe_seeed_017_payload.json": "704199367f731c3eae244df289893051ff284c7f",
    ".github/scripts/photoframe_seeed_016_payload.json": "ba33e453db1221d26037d1195701a84931685dab",
    ".github/scripts/photoframe_seeed_015_payload.json": "1e52667f3fbbcd368ef55b4ada760d85b4322a1d",
    "photoframe-kids-digest/request.json": "336551fc5a609757028f753a8685a9efa271e9d3",
    "photoframe-dot-jobs/request.json": "a8debae9178a7e9a2f5231753f2534c38e1892c3",
    "photoframe-curation/request.json": "057e90faff2d4a5db3908e367e653f5b78477441",
    "photoframe-kids-digest/crypto_bridge.py": "1b23d26c960fd456e9d701c71146d4a8ff6f2f1f",
    ".github/scripts/photoframe_seeed_019_payload.json": "eb13c835a36c103fbdb660b63fd3ca12d7b0b0c3",
    ".github/scripts/photoframe_stage_20261216.py": "960bc78582a99f9ff370e1894eb171ae0157135b"
}
DYNAMIC = {"photoframe-dot-jobs/request.json", "photoframe-curation/request.json", "photoframe-kids-digest/request.json"}
MAX = 2_000_000

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("unexpected API redirect")

OPENER = build_opener(NoRedirect())

def main():
    repo, ref, *paths = sys.argv[1:]
    token = os.environ.get("HA_PRIVATE_READ_TOKEN")
    immutable = (repo, ref) == (ALLOWED_REPO, IMMUTABLE_REF)
    dynamic = (repo, ref) == (ALLOWED_REPO, DYNAMIC_REF)
    if not token or not (immutable or dynamic) or not paths:
        raise ValueError("private input configuration missing")
    for relative in paths:
        if relative not in ALLOWED or (dynamic and relative not in DYNAMIC):
            raise ValueError("input not allowed")
        rel = PurePosixPath(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("invalid input path")
        archive_path = "ha-manager-archive/" + relative
        url = "https://api.github.com/repos/" + repo + "/contents/" + quote(archive_path, safe="/") + "?" + urlencode({"ref": ref})
        request = Request(url, headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github.raw+json", "X-GitHub-Api-Version": "2022-11-28"})
        with OPENER.open(request, timeout=45) as response:
            # The API may redirect to a temporary download URL; do not print it.
            data = response.read(MAX + 1)
        if len(data) > MAX:
            raise ValueError("private input exceeds size limit")
        if immutable:
            h = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            if h != ALLOWED[relative]:
                raise ValueError("private input hash mismatch")
        target = Path(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise ValueError("refusing to overwrite tracked input")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
    print("Restricted input restoration successful.")

if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Private input restoration failed. Verify repository, read-only secret, ref and file permissions.") from None
