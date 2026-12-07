"""Create a source-only archive, omitting private keys and build outputs."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT.parent / "PermDevAct-GitHub.zip"


def included(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    if len(parts) == 1:
        return parts[0] in {".gitignore", "Makefile", "README.md"}
    if parts[0] == "src":
        return parts[1] in {
            "main.c", "devact.c", "secure_clock.c", "floyd.c",
            "crypto.c", "icc_transport.c", "kernel_icc_stub.S",
            "console_keys.c",
        }
    if parts[0] == "include":
        return path.suffix == ".h"
    if parts[0] == "tools":
        return parts[1] in {"generate_console_keys.py", "package_public.py"}
    if parts[0] == "tests":
        return parts[1] in {"test_crypto.py", "test_protocol.py", "icc_stub.c"}
    if parts[0] == "third_party" and parts[1] == "mbedtls":
        return parts[2] == "LICENSE" or (
            parts[2] == "include" and path.suffix == ".h") or (
            parts[2] == "library" and path.suffix in {".h", ".c"})
    return False


def main() -> None:
    files = sorted(path for path in ROOT.rglob("*") if path.is_file() and included(path))
    if not files or any(path.name == "console_keys.private.c" for path in files):
        raise RuntimeError("archive selection is incomplete or includes private files")
    with ZipFile(OUTPUT, "w", ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            archive.write(path, Path("PermDevAct") / path.relative_to(ROOT))
    print(f"source-only archive: {OUTPUT.name} ({len(files)} files)")


if __name__ == "__main__":
    main()
