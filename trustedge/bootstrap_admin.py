"""CLI: create the initial administrator without printing the password."""
from __future__ import annotations

import argparse
import os
import sys

from .admin_auth import bootstrap_admin
from .db.factory import open_storage


def main(argv=None):
    parser = argparse.ArgumentParser(description='Bootstrap TrustEdge administrator')
    parser.add_argument('--mode', default='simulation', choices=['live', 'simulation'])
    parser.add_argument('--database', help='SQLite path')
    parser.add_argument('--database-url', default=os.environ.get('TRUSTEDGE_DATABASE_URL'))
    parser.add_argument('--username', default='admin')
    args = parser.parse_args(argv)
    storage = open_storage(args.database, args.mode, database_url=args.database_url)
    try:
        name = bootstrap_admin(storage, username=args.username)
        print(f'administrator created: {name}', file=sys.stderr)
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f'bootstrap failed: {exc}', file=sys.stderr)
        return 1
    finally:
        storage.close()


if __name__ == '__main__':
    raise SystemExit(main())
