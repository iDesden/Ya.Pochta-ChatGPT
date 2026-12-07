"""Experimental POSIX approval storage initializer; never run inside MCP.

Run once as root on a trusted host. The owner signing key is never shared with
the MCP service. This does not enable mutation tools or configure OAuth scopes.
"""
import argparse
import os
import stat
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_guard import initialize_replay_db


def _write_new(path, data, *, mode, uid, gid):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        os.fchown(stream.fileno(), uid, gid)
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def initialize(destination, service_uid, service_gid):
    if os.name != 'posix' or os.geteuid() != 0:
        raise PermissionError('Approval setup requires root on POSIX')
    if type(service_uid) is not int or type(service_gid) is not int or service_uid <= 0 or service_gid <= 0:
        raise ValueError('Service UID and GID must be non-root')
    dest = Path(destination)
    if not dest.is_absolute() or dest.name in ('', '.', '..'):
        raise ValueError('Use an absolute new directory')
    parent = dest.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
            parent.resolve() != parent):
        raise ValueError('Parent directory must be root-owned, trusted, and not a symlink')
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    # O_EXCL semantics: an existing installation is never modified.
    os.mkdir(dest, 0o700)
    os.chown(dest, 0, service_gid)
    os.chmod(dest, 0o750)
    pending = dest / 'pending'
    os.mkdir(pending, 0o700)
    os.chown(pending, service_uid, service_gid)
    replay = dest / 'replay'
    os.mkdir(replay, 0o700)
    # Initialize while root still owns the directory. The isolated installer
    # deliberately lacks DAC_OVERRIDE and cannot traverse a service-owned 0700
    # directory after ownership is transferred.
    replay_db = replay / 'used.sqlite'
    initialize_replay_db(replay_db)
    os.chown(replay_db, service_uid, service_gid)
    os.chown(replay, service_uid, service_gid)
    approved = dest / 'approved'
    os.mkdir(approved, 0o700)
    os.chown(approved, 0, service_gid)
    os.chmod(approved, 0o750)
    _write_new(dest / 'owner-private.pem', private, mode=0o600, uid=0, gid=0)
    _write_new(dest / 'owner-public.pem', public, mode=0o640, uid=0, gid=service_gid)
    return dest


def main():
    parser = argparse.ArgumentParser(description='Initialize experimental action approval storage')
    parser.add_argument('--destination', required=True, help='Absolute path to a new directory')
    parser.add_argument('--service-uid', type=int, required=True)
    parser.add_argument('--service-gid', type=int, required=True)
    args = parser.parse_args()
    try:
        initialize(args.destination, args.service_uid, args.service_gid)
    except (ValueError, PermissionError, OSError):
        raise SystemExit('Setup failed. Existing data was not overwritten; inspect any partially created directory before retrying.') from None
    print('Approval storage created. Keep the owner private key inaccessible to MCP.')
    print('This setup does not activate write actions.')


if __name__ == '__main__':
    main()
