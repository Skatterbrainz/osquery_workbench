# SPDX-License-Identifier: GPL-3.0-or-later

import json
import re
import csv
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QPushButton,
    QLabel,
    QStatusBar,
    QMenu,
    QMessageBox,
    QComboBox,
    QInputDialog,
    QFileDialog,
    QTextBrowser,
)
from PySide6.QtCore import Qt, QStandardPaths, QThread, Signal
from PySide6.QtGui import QGuiApplication, QPalette, QColor

from osquery_workbench.services.osquery_service import OsqueryService
from osquery_workbench.ui.query_help_window import QueryHelpWindow

class QueryWorker(QThread):
    succeeded = Signal(object, float)
    failed = Signal(str, float)

    def __init__(self, osquery_service, sql, parent=None):
        super().__init__(parent)
        self.osquery_service = osquery_service
        self.sql = sql

    def run(self):
        start_time = time.perf_counter()

        try:
            rows = self.osquery_service.execute_query(self.sql)
            duration = time.perf_counter() - start_time
            self.succeeded.emit(rows, duration)
        except Exception as exc:
            duration = time.perf_counter() - start_time
            self.failed.emit(str(exc), duration)


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.osquery = OsqueryService()
        self.last_query_results = []
        self.query_worker = None
        self.query_help_window = None

        self.setWindowTitle("osquery Workbench")
        self.resize(1400, 900)

        # Persistent query history
        app_data = Path(
            QStandardPaths.writableLocation(
                QStandardPaths.StandardLocation.AppDataLocation
            )
        )
        app_data.mkdir(parents=True, exist_ok=True)

        self.history_file = app_data / "query_history.json"
        self.query_history = []

        # Saved queries directory
        project_root = Path(__file__).resolve().parents[3]
        self.saved_queries_dir = project_root / "queries"
        self.saved_queries_dir.mkdir(parents=True, exist_ok=True)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)

        self.create_ui()
        self.load_query_history()
        self.refresh_saved_queries()
        self.update_status()
        self.load_tables()

    def create_ui(self):
        # Main horizontal splitter: schema browser | workspace
        main_splitter = QSplitter(Qt.Orientation.Horizontal)
        main_splitter.setHandleWidth(8)
        main_splitter.setChildrenCollapsible(False)
        main_splitter.setOpaqueResize(True)

        # Left panel: schema browser
        self.schema_tree = QTreeWidget()
        self.schema_tree.setHeaderLabel("osquery Tables")
        self.schema_tree.setRootIsDecorated(True)
        self.schema_tree.setItemsExpandable(True)
        self.schema_tree.setIndentation(20)
        self.schema_tree.itemExpanded.connect(self.load_table_columns)
        self.schema_tree.itemDoubleClicked.connect(
            self.handle_tree_double_click
        )
        self.schema_tree.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.schema_tree.customContextMenuRequested.connect(
            self.show_table_context_menu
        )
        main_splitter.addWidget(self.schema_tree)

        # Right panel contains a vertical splitter:
        # SQL editor above, query results below.
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)

        workspace_splitter = QSplitter(Qt.Orientation.Vertical)
        workspace_splitter.setHandleWidth(8)
        workspace_splitter.setChildrenCollapsible(False)
        workspace_splitter.setOpaqueResize(True)

        # Editor panel
        editor_panel = QWidget()
        editor_layout = QVBoxLayout(editor_panel)

        editor_header = QHBoxLayout()
        editor_header.addWidget(QLabel("SQL Query Editor"))
        editor_header.addStretch()

        self.theme_button = QPushButton("Theme: System")
        theme_menu = QMenu(self)
        for theme in ("System", "Light", "Dark"):
            action = theme_menu.addAction(theme)
            action.triggered.connect(
                lambda checked=False, selected=theme:
                    self.apply_theme(selected)
            )
        self.theme_button.setMenu(theme_menu)

        # Query help button
        self.query_help_button = QPushButton("Query Help")
        self.query_help_button.clicked.connect(self.show_query_help)

        editor_header.addWidget(self.query_help_button)
        editor_header.addWidget(self.theme_button)

        editor_layout.addLayout(editor_header)

        # Query history selector
        history_layout = QHBoxLayout()
        history_layout.addWidget(QLabel("Query History:"))

        self.history_combo = QComboBox()
        self.history_combo.addItem("-- Select previous query --")
        self.history_combo.currentIndexChanged.connect(
            self.load_history_selection
        )
        history_layout.addWidget(self.history_combo, 1)
        editor_layout.addLayout(history_layout)

        # SQL editor
        self.query_editor = QPlainTextEdit()
        self.query_editor.setPlaceholderText(
            "SELECT * FROM processes LIMIT 100;"
        )
        editor_layout.addWidget(self.query_editor, 1)

        # Query action buttons
        button_layout = QHBoxLayout()

        self.execute_button = QPushButton("Execute Query")
        self.execute_button.clicked.connect(self.execute_query)

        self.save_query_button = QPushButton("Save Query")
        self.save_query_button.clicked.connect(self.save_query)

        button_layout.addWidget(self.execute_button)
        button_layout.addWidget(self.save_query_button)
        editor_layout.addLayout(button_layout)

        # Saved query controls
        saved_layout = QHBoxLayout()
        saved_layout.addWidget(QLabel("Saved Queries:"))

        self.saved_queries_combo = QComboBox()
        self.saved_queries_combo.addItem("-- Select saved query --")
        saved_layout.addWidget(self.saved_queries_combo, 1)

        self.load_saved_button = QPushButton("Load")
        self.load_saved_button.clicked.connect(self.load_saved_query)

        self.delete_saved_button = QPushButton("Delete")
        self.delete_saved_button.clicked.connect(self.delete_saved_query)

        saved_layout.addWidget(self.load_saved_button)
        saved_layout.addWidget(self.delete_saved_button)
        editor_layout.addLayout(saved_layout)

        # Results panel
        results_panel = QWidget()
        results_layout = QVBoxLayout(results_panel)

        results_layout.addWidget(QLabel("Query Results"))

        results_toolbar = QHBoxLayout()

        self.copy_results_button = QPushButton("Copy Selection")
        self.copy_results_button.clicked.connect(
            self.copy_selected_results
        )

        self.export_csv_button = QPushButton("Export CSV")
        self.export_csv_button.clicked.connect(self.export_results_csv)

        self.export_json_button = QPushButton("Export JSON")
        self.export_json_button.clicked.connect(self.export_results_json)

        results_toolbar.addWidget(self.copy_results_button)
        results_toolbar.addWidget(self.export_csv_button)
        results_toolbar.addWidget(self.export_json_button)
        results_toolbar.addStretch()
        results_layout.addLayout(results_toolbar)

        # Query execution statistics
        stats_layout = QHBoxLayout()
        self.query_status_label = QLabel("Status: Not run")
        self.query_duration_label = QLabel("Duration: --")
        self.query_rows_label = QLabel("Rows: --")
        self.query_timestamp_label = QLabel("Last run: --")

        stats_layout.addWidget(self.query_status_label)
        stats_layout.addSpacing(12)
        stats_layout.addWidget(self.query_duration_label)
        stats_layout.addSpacing(12)
        stats_layout.addWidget(self.query_rows_label)
        stats_layout.addSpacing(12)
        stats_layout.addWidget(self.query_timestamp_label)
        stats_layout.addStretch()
        results_layout.addLayout(stats_layout)

        self.results_table = QTableWidget()
        self.results_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setSortingEnabled(False)
        self.results_table.setSelectionMode(
            QTableWidget.SelectionMode.ExtendedSelection
        )
        self.results_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectItems
        )
        results_layout.addWidget(self.results_table, 1)

        workspace_splitter.addWidget(editor_panel)
        workspace_splitter.addWidget(results_panel)
        workspace_splitter.setSizes([400, 500])
        workspace_splitter.setStretchFactor(0, 1)
        workspace_splitter.setStretchFactor(1, 2)

        right_layout.addWidget(workspace_splitter)
        main_splitter.addWidget(right_panel)

        main_splitter.setSizes([300, 1100])
        main_splitter.setStretchFactor(0, 1)
        main_splitter.setStretchFactor(1, 3)

        self.setCentralWidget(main_splitter)

    def show_query_help(self):
        if self.query_help_window is None:
            self.query_help_window = QueryHelpWindow(self)

        self.query_help_window.show()
        self.query_help_window.raise_()
        self.query_help_window.activateWindow()

    def apply_theme(self, theme):
        app = QGuiApplication.instance()
        palette = QPalette()

        if theme == "Light":
            palette.setColor(QPalette.ColorRole.Window, QColor("#f0f0f0"))
            palette.setColor(QPalette.ColorRole.WindowText, QColor("#202020"))
            palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
            palette.setColor(
                QPalette.ColorRole.AlternateBase, QColor("#f5f5f5")
            )
            palette.setColor(QPalette.ColorRole.Text, QColor("#202020"))
            palette.setColor(QPalette.ColorRole.Button, QColor("#e5e5e5"))
            palette.setColor(QPalette.ColorRole.ButtonText, QColor("#202020"))
            palette.setColor(QPalette.ColorRole.Highlight, QColor("#2878c8"))
            palette.setColor(
                QPalette.ColorRole.HighlightedText, QColor("#ffffff")
            )

        elif theme == "Dark":
            palette.setColor(QPalette.ColorRole.Window, QColor("#252525"))
            palette.setColor(QPalette.ColorRole.WindowText, QColor("#eeeeee"))
            palette.setColor(QPalette.ColorRole.Base, QColor("#1e1e1e"))
            palette.setColor(
                QPalette.ColorRole.AlternateBase, QColor("#303030")
            )
            palette.setColor(QPalette.ColorRole.Text, QColor("#eeeeee"))
            palette.setColor(QPalette.ColorRole.Button, QColor("#383838"))
            palette.setColor(QPalette.ColorRole.ButtonText, QColor("#eeeeee"))
            palette.setColor(QPalette.ColorRole.Highlight, QColor("#2878c8"))
            palette.setColor(
                QPalette.ColorRole.HighlightedText, QColor("#ffffff")
            )
            palette.setColor(
                QPalette.ColorRole.ToolTipBase, QColor("#eeeeee")
            )
            palette.setColor(
                QPalette.ColorRole.ToolTipText, QColor("#202020")
            )

        app.setPalette(palette)
        self.theme_button.setText(f"Theme: {theme}")
        self.statusBar().showMessage(f"Theme set to {theme}", 3000)

    def update_status(self):
        if self.osquery.available:
            version = self.osquery.get_version()
            self.statusBar().showMessage(
                f"osquery detected: {version}"
            )
        else:
            self.statusBar().showMessage(
                "osqueryi not found. Check installation or PATH."
            )

    # ---------------------------------------------------------
    # Schema browser
    # ---------------------------------------------------------

    def load_tables(self):
        self.schema_tree.clear()

        try:
            tables = self.osquery.get_tables()

            for table in tables:
                table_item = QTreeWidgetItem([table])

                table_item.addChild(
                    QTreeWidgetItem(["Loading schema..."])
                )

                self.schema_tree.addTopLevelItem(table_item)

        except Exception as exc:
            self.statusBar().showMessage(
                f"Schema discovery failed: {exc}"
            )

    def load_table_columns(self, table_item):
        if table_item.parent() is not None:
            return

        if table_item.data(0, Qt.ItemDataRole.UserRole):
            return

        table = table_item.text(0)

        try:
            columns = self.osquery.get_table_schema(table)

            table_item.takeChildren()

            if not columns:
                table_item.addChild(
                    QTreeWidgetItem(["No columns returned"])
                )
            else:
                for column in columns:
                    name = column.get("name", "")
                    data_type = column.get("type", "")

                    item = QTreeWidgetItem([
                        f"{name} ({data_type})"
                    ])

                    item.setData(
                        0,
                        Qt.ItemDataRole.UserRole,
                        name
                    )

                    table_item.addChild(item)

            table_item.setData(
                0,
                Qt.ItemDataRole.UserRole,
                True
            )

        except Exception as exc:
            table_item.takeChildren()
            table_item.addChild(
                QTreeWidgetItem([f"Error: {exc}"])
            )

            self.statusBar().showMessage(
                f"Schema error for {table}: {exc}"
            )

    def handle_tree_double_click(self, item, column):
        if item.parent() is None:
            table = item.text(0)

            self.query_editor.setPlainText(
                f"SELECT * FROM {table} LIMIT 100;"
            )

            self.statusBar().showMessage(
                f"Generated SELECT query for {table}"
            )

        else:
            column_name = item.data(
                0,
                Qt.ItemDataRole.UserRole
            )

            if column_name:
                self.query_editor.insertPlainText(
                    column_name
                )

                self.statusBar().showMessage(
                    f"Inserted column: {column_name}"
                )

    def show_table_context_menu(self, position):
        item = self.schema_tree.itemAt(position)

        if item is None or item.parent() is not None:
            return

        table = item.text(0)

        menu = QMenu(self)

        generate_action = menu.addAction("Generate SELECT")
        copy_action = menu.addAction("Copy Table Name")
        refresh_action = menu.addAction("Refresh Schema")

        selected_action = menu.exec(
            self.schema_tree.viewport().mapToGlobal(position)
        )

        if selected_action == generate_action:
            self.query_editor.setPlainText(
                f"SELECT * FROM {table} LIMIT 100;"
            )

        elif selected_action == copy_action:
            QGuiApplication.clipboard().setText(table)
            self.statusBar().showMessage(
                f"Copied table name: {table}"
            )

        elif selected_action == refresh_action:
            self.refresh_table_schema(item)

    def refresh_table_schema(self, table_item):
        table = table_item.text(0)

        table_item.takeChildren()

        table_item.addChild(
            QTreeWidgetItem(["Loading schema..."])
        )

        table_item.setData(
            0,
            Qt.ItemDataRole.UserRole,
            False
        )

        self.load_table_columns(table_item)

        self.statusBar().showMessage(
            f"Refreshed schema for {table}"
        )

    # ---------------------------------------------------------
    # Query execution
    # ---------------------------------------------------------

    def execute_query(self):
        sql = self.query_editor.toPlainText().strip()

        if not sql:
            QMessageBox.warning(
                self,
                "Empty Query",
                "Enter a SQL query first."
            )
            return

        if self.query_worker is not None and self.query_worker.isRunning():
            return

        self.execute_button.setEnabled(False)
        self.statusBar().showMessage("Executing query in background...")

        run_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        self.query_status_label.setText("Status: Running")
        self.query_duration_label.setText("Duration: --")
        self.query_rows_label.setText("Rows: --")
        self.query_timestamp_label.setText(f"Last run: {run_timestamp}")

        self.query_worker = QueryWorker(self.osquery, sql, self)
        self.query_worker.succeeded.connect(self.on_query_succeeded)
        self.query_worker.failed.connect(self.on_query_failed)
        self.query_worker.finished.connect(self.on_query_worker_finished)
        self.query_worker.start()

    def on_query_succeeded(self, rows, duration):
        self.last_query_results = rows
        sql = self.query_worker.sql if self.query_worker else ""

        # Record successful queries, including empty results.
        self.add_query_to_history(sql)

        self.results_table.clear()

        if not rows:
            self.results_table.setRowCount(0)
            self.results_table.setColumnCount(0)
        else:
            columns = list(rows[0].keys())

            self.results_table.setSortingEnabled(False)
            self.results_table.setColumnCount(len(columns))
            self.results_table.setRowCount(len(rows))
            self.results_table.setHorizontalHeaderLabels(columns)

            for row_index, row in enumerate(rows):
                for column_index, column_name in enumerate(columns):
                    value = row.get(column_name)

                    if value is None:
                        display_value = ""
                    elif isinstance(value, (dict, list)):
                        display_value = json.dumps(value)
                    else:
                        display_value = str(value)

                    item = QTableWidgetItem(display_value)
                    self.results_table.setItem(
                        row_index,
                        column_index,
                        item
                    )

            self.results_table.resizeColumnsToContents()

        self.query_status_label.setText("Status: Success")
        self.query_duration_label.setText(
            f"Duration: {duration:.3f} sec"
        )
        self.query_rows_label.setText(f"Rows: {len(rows)}")

        self.statusBar().showMessage(
            f"Query completed in {duration:.3f} seconds. "
            f"{len(rows)} rows returned."
        )

    def on_query_failed(self, error, duration):
        self.results_table.clear()
        self.results_table.setRowCount(0)
        self.results_table.setColumnCount(0)
        self.last_query_results = []

        self.query_status_label.setText("Status: Failed")
        self.query_duration_label.setText(
            f"Duration: {duration:.3f} sec"
        )
        self.query_rows_label.setText("Rows: 0")

        self.statusBar().showMessage(
            f"Query failed after {duration:.3f} seconds: {error}"
        )

        QMessageBox.critical(
            self,
            "Query Error",
            error
        )

    def on_query_worker_finished(self):
        worker = self.query_worker
        self.query_worker = None
        self.execute_button.setEnabled(True)

        if worker is not None:
            worker.deleteLater()

    # Query history
    # ---------------------------------------------------------

    def load_query_history(self):
        if not self.history_file.exists():
            return

        try:
            with self.history_file.open(
                "r",
                encoding="utf-8"
            ) as file:
                history = json.load(file)

            if isinstance(history, list):
                self.query_history = [
                    query for query in history
                    if isinstance(query, str)
                ][:100]

            self.update_history_combo()

        except (OSError, json.JSONDecodeError) as exc:
            print(f"Could not load query history: {exc}")

    def save_query_history(self):
        try:
            with self.history_file.open(
                "w",
                encoding="utf-8"
            ) as file:
                json.dump(
                    self.query_history,
                    file,
                    indent=2
                )

        except OSError as exc:
            print(f"Could not save query history: {exc}")

    def add_query_to_history(self, sql):
        # Move repeated queries to the top instead of duplicating them
        if sql in self.query_history:
            self.query_history.remove(sql)

        self.query_history.insert(0, sql)
        self.query_history = self.query_history[:100]

        self.save_query_history()
        self.update_history_combo()

    def update_history_combo(self):
        self.history_combo.blockSignals(True)

        self.history_combo.clear()
        self.history_combo.addItem("-- Select previous query --")

        for query in self.query_history:
            label = " ".join(query.split())

            if len(label) > 90:
                label = label[:87] + "..."

            self.history_combo.addItem(label, query)

        self.history_combo.setCurrentIndex(0)
        self.history_combo.blockSignals(False)

    def load_history_selection(self, index):
        if index <= 0:
            return

        query = self.history_combo.itemData(index)

        if query:
            self.query_editor.setPlainText(query)

            self.statusBar().showMessage(
                "Previous query loaded from history"
            )

    # ---------------------------------------------------------
    # Saved queries
    # ---------------------------------------------------------

    def refresh_saved_queries(self):
        current_selection = self.saved_queries_combo.currentText()

        self.saved_queries_combo.blockSignals(True)
        self.saved_queries_combo.clear()
        self.saved_queries_combo.addItem("-- Select saved query --")

        for file_path in sorted(
            self.saved_queries_dir.glob("*.sql")
        ):
            self.saved_queries_combo.addItem(
                file_path.stem
            )

        index = self.saved_queries_combo.findText(
            current_selection
        )

        if index >= 0:
            self.saved_queries_combo.setCurrentIndex(index)

        self.saved_queries_combo.blockSignals(False)

    def save_query(self):
        sql = self.query_editor.toPlainText().strip()

        if not sql:
            QMessageBox.warning(
                self,
                "Empty Query",
                "Enter a query before saving it."
            )
            return

        name, accepted = QInputDialog.getText(
            self,
            "Save Query",
            "Enter a name for this query:"
        )

        if not accepted:
            return

        name = name.strip()

        if not name:
            return

        # Restrict filenames to safe characters
        filename = re.sub(
            r"[^A-Za-z0-9_-]+",
            "_",
            name
        ).strip("_")

        if not filename:
            QMessageBox.warning(
                self,
                "Invalid Name",
                "Please enter a name containing letters or numbers."
            )
            return

        file_path = self.saved_queries_dir / f"{filename}.sql"

        if file_path.exists():
            answer = QMessageBox.question(
                self,
                "Overwrite Query?",
                f"A saved query named '{filename}' already exists. "
                "Overwrite it?"
            )

            if answer != QMessageBox.StandardButton.Yes:
                return

        try:
            file_path.write_text(
                sql + "\n",
                encoding="utf-8"
            )

            self.refresh_saved_queries()

            index = self.saved_queries_combo.findText(filename)

            if index >= 0:
                self.saved_queries_combo.setCurrentIndex(index)

            self.statusBar().showMessage(
                f"Saved query: {filename}"
            )

        except OSError as exc:
            QMessageBox.critical(
                self,
                "Save Error",
                str(exc)
            )

    def load_saved_query(self):
        name = self.saved_queries_combo.currentText()

        if self.saved_queries_combo.currentIndex() <= 0:
            return

        file_path = self.saved_queries_dir / f"{name}.sql"

        try:
            sql = file_path.read_text(encoding="utf-8")
            self.query_editor.setPlainText(sql)

            self.statusBar().showMessage(
                f"Loaded saved query: {name}"
            )

        except OSError as exc:
            QMessageBox.critical(
                self,
                "Load Error",
                str(exc)
            )

    def delete_saved_query(self):
        if self.saved_queries_combo.currentIndex() <= 0:
            return

        name = self.saved_queries_combo.currentText()

        answer = QMessageBox.question(
            self,
            "Delete Saved Query?",
            f"Are you sure you want to delete '{name}'?"
        )

        if answer != QMessageBox.StandardButton.Yes:
            return

        file_path = self.saved_queries_dir / f"{name}.sql"

        try:
            file_path.unlink()
            self.refresh_saved_queries()

            self.statusBar().showMessage(
                f"Deleted saved query: {name}"
            )

        except OSError as exc:
            QMessageBox.critical(
                self,
                "Delete Error",
                str(exc)
            )

    def copy_selected_results(self):
        ranges = self.results_table.selectedRanges()

        if not ranges:
            self.statusBar().showMessage(
                "No result cells selected."
            )
            return

        output = []

        for selected_range in ranges:
            rows = []

            for row in range(
                selected_range.topRow(),
                selected_range.bottomRow() + 1
            ):
                values = []

                for column in range(
                    selected_range.leftColumn(),
                    selected_range.rightColumn() + 1
                ):
                    item = self.results_table.item(row, column)
                    values.append(item.text() if item else "")

                rows.append("\t".join(values))

            output.append("\n".join(rows))

        QGuiApplication.clipboard().setText("\n".join(output))

        self.statusBar().showMessage(
            "Selected results copied to clipboard."
        )

    def export_results_csv(self):
        if not self.last_query_results:
            QMessageBox.information(
                self,
                "No Results",
                "There are no query results to export."
            )
            return

        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Results to CSV",
            "osquery_results.csv",
            "CSV Files (*.csv)"
        )

        if not file_path:
            return

        try:
            columns = list(self.last_query_results[0].keys())

            with open(
                file_path,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=columns,
                    extrasaction="ignore"
                )

                writer.writeheader()
                writer.writerows(self.last_query_results)

            self.statusBar().showMessage(
                f"Exported {len(self.last_query_results)} rows to CSV."
            )

        except (OSError, csv.Error) as exc:
            QMessageBox.critical(
                self,
                "CSV Export Error",
                str(exc)
            )

    def export_results_json(self):
        if not self.last_query_results:
            QMessageBox.information(
                self,
                "No Results",
                "There are no query results to export."
            )
            return

        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Results to JSON",
            "osquery_results.json",
            "JSON Files (*.json)"
        )

        if not file_path:
            return

        try:
            with open(
                file_path,
                "w",
                encoding="utf-8"
            ) as file:
                json.dump(
                    self.last_query_results,
                    file,
                    indent=2
                )

            self.statusBar().showMessage(
                f"Exported {len(self.last_query_results)} rows to JSON."
            )

        except (OSError, TypeError) as exc:
            QMessageBox.critical(
                self,
                "JSON Export Error",
                str(exc)
            )