#!/usr/bin/env python3
"""Patched-module build for NFs whose Go toolchain rejects -overlay on GOMODCACHE files.

Go >= 1.23 refuses overlays that replace files beneath GOMODCACHE
(cmd/go/internal/work/init.go). For such NFs (go directive >= 1.23, e.g. smf
after the ngap v1.1.3 bump) copy the two pinned modules out of the module
cache, apply the same patch files as openapi_oauth_overlay.py, and write a
-modfile (NF go.mod + replace directives) so the build uses the copies.

Usage: patched_modfile.py <nf>  -> prints the absolute -modfile path.
"""
import shutil
import stat
import subprocess
import sys
from pathlib import Path

PATCHES = {
    ("github.com/nycu-ucr/openapi", "v0.0.0-20250423030004-ca6aa49065b0"):
        {"oauth/get_token_context.go": "patches/openapi/oauth/get_token_context.go"},
    ("github.com/nycu-ucr/net", "v0.0.0-20250421092837-e154d11df6a2"):
        {"http2/onvm_server.go": "patches/net/http2/onvm_server.go"},
}


def main():
    nf = sys.argv[1]
    root = Path(__file__).resolve().parents[2]
    nf_dir = root / "NFs" / nf
    cache = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True, cwd=nf_dir).strip())
    out = root / "build" / "patched-mods"
    replaces = []
    for (mod, ver), files in PATCHES.items():
        src = cache / (mod + "@" + ver)
        if not src.is_dir():
            subprocess.run(["go", "mod", "download", mod + "@" + ver], check=True, cwd=nf_dir)
        dst = out / (mod.replace("/", "_") + "@" + ver)
        if not dst.is_dir():
            shutil.copytree(src, dst)
            for p in [dst, *dst.rglob("*")]:
                p.chmod(p.stat().st_mode | stat.S_IWUSR)
        for rel, patch in files.items():
            shutil.copy2(root / patch, dst / rel)
        replaces.append("replace %s %s => %s\n" % (mod, ver, dst))
    modfile = root / "build" / "modfiles" / (nf + ".mod")
    modfile.parent.mkdir(parents=True, exist_ok=True)
    modfile.write_text((nf_dir / "go.mod").read_text() + "\n// patched_modfile.py\n" + "".join(replaces))
    if (nf_dir / "go.sum").exists():
        shutil.copy2(nf_dir / "go.sum", modfile.with_suffix(".sum"))
    print(modfile)


if __name__ == "__main__":
    main()
