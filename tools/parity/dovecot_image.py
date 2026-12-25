"""Read the exported file system of the pinned Dovecot image from standard input (docker export).

Usage: docker export CONTAINER | python -I dovecot_image.py OUTDIR

Writes OUTDIR/files.txt, the path of every regular file, and OUTDIR/auth-mechanism-candidates.txt, the upper-case words
found as whole strings in the auth program and its loadable modules. The words are only candidates: the auth service
itself decides which of them are sign-in mechanisms (introspect-dovecot.sh mechanisms). Nothing else is read or kept.
"""
import pathlib
import re
import sys
import tarfile

AUTH = re.compile(r"^dovecot/(libexec/dovecot/auth|lib/dovecot/modules/auth/[^/]+\.so)$")
WORD = re.compile(rb"(?<=\x00)[A-Z][A-Z0-9-]{2,24}(?=\x00)")


def main(outdir):
    out = pathlib.Path(outdir)
    files, words = [], set()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
        for member in archive:
            if not member.isfile():
                continue
            files.append(member.name)
            if AUTH.match(member.name):
                words.update(word.decode("ascii") for word in WORD.findall(archive.extractfile(member).read()))
    if not words:
        raise SystemExit("dovecot: no candidate words in the auth program")
    (out / "files.txt").write_text("".join(f"{name}\n" for name in files))
    (out / "auth-mechanism-candidates.txt").write_text("".join(f"{word}\n" for word in sorted(words)))


if __name__ == "__main__":
    main(*sys.argv[1:])
