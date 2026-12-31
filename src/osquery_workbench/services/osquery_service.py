# SPDX-License-Identifier: GPL-3.0-or-later

import json
import shutil
import subprocess


class OsqueryService:

    def __init__(self):
        self.executable = shutil.which("osqueryi")

    @property
    def available(self):
        return self.executable is not None

    def _run(self, sql):
        if not self.available:
            raise RuntimeError("osqueryi not found")

        result = subprocess.run(
            [self.executable, "--json", sql],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            error = result.stderr.strip() or "Unknown osquery error"
            raise RuntimeError(error)

        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Invalid JSON returned by osqueryi: {exc}"
            ) from exc

    def get_version(self):
        if not self.available:
            return None

        result = subprocess.run(
            [self.executable, "--version"],
            capture_output=True,
            text=True,
            timeout=10
        )

        return result.stdout.strip() or result.stderr.strip()

    def get_tables(self):
        rows = self._run(
            "SELECT name FROM osquery_registry WHERE registry = 'table';"
        )

        return sorted(row["name"] for row in rows)

    def get_table_schema(self, table):
        safe_table = table.replace('"', '""')

        return self._run(
            f'PRAGMA table_info("{safe_table}");'
        )

    def execute_query(self, sql):
        if not sql or not sql.strip():
            raise ValueError("Query cannot be empty")

        return self._run(sql)
