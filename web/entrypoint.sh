#!/bin/sh
# Prepare the shared SQLite database (group-writable so the worker, which runs with
# supplementary group 10001, can write to it) and apply migrations.
set -eu
umask 0007
DB_PATH="${DATABASE_URL#sqlite:///}"
case "$DATABASE_URL" in
  sqlite:////*)
    if [ ! -e "$DB_PATH" ]; then : > "$DB_PATH"; fi
    chmod 0660 "$DB_PATH" 2>/dev/null || true
    ;;
esac
alembic upgrade head
exec "$@"
