# SPDX-License-Identifier: GPL-3.0-or-later

import sys

from PySide6.QtWidgets import QStatusBar
from PySide6.QtWidgets import QApplication
from osquery_workbench.ui.main_window import MainWindow
from osquery_workbench.services.osquery_service import OsqueryService

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("osquery Workbench")
    app.setOrganizationName("Skatterbrainz")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
