# osquery_workbench

A graphical interface for browsing and querying [osquery](https://osquery.io/) tables on Linux.

## Features

- Browse available osquery tables and inspect their schemas.
- Generate SQL queries from selected tables.
- Execute SQL queries and view results.
- Save, load, and manage frequently used queries.
- Browse query history.
- Export query results to CSV and JSON.
- Copy selected result data.
- Built-in SQL and osquery query reference.
- Light, dark, and system theme options.

## License

osquery Workbench is free software licensed under the GNU General Public License v3.0 or later.

You may use, modify, and redistribute this software under the terms of the GPL-3.0-or-later license.

See [LICENSE](LICENSE) for the full license text.

[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

## Installation

### Linux AppImage (recommended)

Download the latest AppImage from the [GitHub Releases](https://github.com/Skatterbrainz/osquery_workbench/releases) page.

Make it executable and launch it:

```bash
chmod +x osquery-workbench-*-x86_64.AppImage
./osquery-workbench-*-x86_64.AppImage
```

The AppImage bundles the Python application and PySide6 dependencies.

**Note:** `osqueryi` is not bundled. It must be installed separately on the host system and available on `PATH`.

The current AppImage build targets 64-bit x86 Linux (`x86_64`).

### From source

Requirements:

- Python 3.10 or later
- PySide6 6.8 or later
- `osqueryi` installed and available on `PATH` ([more](https://osquery.readthedocs.io/en/latest/))

```bash
git clone https://github.com/Skatterbrainz/osquery_workbench.git
cd osquery_workbench

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install .

osquery-workbench
```

The GUI does not bundle `osqueryi`. Install osquery separately and ensure that `osqueryi` is available on `PATH`.

## Development

To launch directly from the source tree:

```bash
PYTHONPATH=src python -m osquery_workbench.main
```

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.