"""Remove stale experimental approval files; dry-run by default.

Never touches the signing key, replay database, mailbox, or unrecognized files.
Run only as the trusted owner on the local host.
"""
import argparse
import os
import re
import stat
import time
from approve_mail_action import validate_storage

MIN_AGE_SECONDS = 86400
NAME = re.compile(r'[0-9a-f]{64}\.json\Z')


def prune(root, *, age_seconds=7 * 86400, now=None, apply=False):
    if type(age_seconds) is not int or age_seconds < MIN_AGE_SECONDS or type(apply) is not bool:
        raise ValueError('Retention must be at least one day')
    current = int(time.time()) if now is None else now
    if type(current) is not int:
        raise ValueError('Invalid time')
    base, pending, approved = validate_storage(root)
    descriptors = []
    try:
        flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0)
        for name in ('pending', 'approved'):
            descriptors.append(os.open(base / name, flags))
        names = set()
        for fd in descriptors:
            names.update(name for name in os.listdir(fd) if NAME.fullmatch(name))
        planned = []
        for name in names:
            members = []
            safe = True
            for idx, fd in enumerate(descriptors):
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                expected_uid = pending.st_uid if idx == 0 else approved.st_uid
                forbidden_mode = 0o077 if idx == 0 else 0o027
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or
                        info.st_nlink != 1 or info.st_mode & forbidden_mode or
                        info.st_mtime > current - age_seconds):
                    safe = False
                    break
                members.append((fd, name))
            if safe:
                planned.extend(members)
        removed = 0
        if apply:
            for fd, name in planned:
                try:
                    os.unlink(name, dir_fd=fd)
                    removed += 1
                except FileNotFoundError:
                    pass
        return {'eligible_files':len(planned), 'removed_files':removed}
    finally:
        for fd in descriptors:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description='Preview or remove stale experimental approval files')
    parser.add_argument('--root', required=True)
    parser.add_argument('--age-days', type=int, default=7)
    parser.add_argument('--apply', action='store_true', help='Actually remove eligible files')
    args = parser.parse_args()
    try:
        result = prune(args.root, age_seconds=args.age_days * 86400, apply=args.apply)
    except (ValueError, PermissionError, OSError):
        raise SystemExit('Cleanup failed; check the storage configuration and permissions.') from None
    print(('Removed files: ' if args.apply else 'Eligible files (dry-run): ') +
          str(result['removed_files'] if args.apply else result['eligible_files']))


if __name__ == '__main__':
    main()
