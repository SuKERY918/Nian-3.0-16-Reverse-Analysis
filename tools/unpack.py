import gzip
import hashlib
import pathlib
import sys

STUB_OFFSET = 511
ELF_SHA256 = "2ac50f042f082f66cd2bb6fae7ee8f10e4d531575f8746f8d9f9ea0c5a95fcee"


def main():
    src = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "samples/Nian_3.0-16.sh")
    dst = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "extract/payload.bin")
    raw = src.read_bytes()
    nl = raw.find(b"\n")
    nl2 = raw.find(b"\n", nl + 1)
    stub_len = nl2 - nl - 1
    print(f"sample={len(raw)} line1={nl} loader={stub_len}")
    data = gzip.decompress(raw[nl2 + 1:])
    digest = hashlib.sha256(data).hexdigest()
    print(f"payload={len(data)} sha256={digest}")
    if digest != ELF_SHA256:
        print("WARN: sha256 differs from report")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)


if __name__ == "__main__":
    main()
