# SPDX-License-Identifier: GPL-3.0-or-later

import html

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)


class QueryHelpWindow(QWidget):
    """Tabbed-style SQL reference with topic navigation and reusable examples."""

    def __init__(self, parent=None, insert_callback=None):
        super().__init__(parent, Qt.WindowType.Window)
        self.insert_callback = insert_callback
        self.current_example = ""
        self.pages = self._build_pages()

        self.setWindowTitle("osquery Query Reference & Help")
        self.resize(950, 650)
        self.setMinimumSize(700, 450)

        layout = QVBoxLayout(self)
        heading = QLabel("osquery SQL Reference")
        heading.setStyleSheet("font-size: 18px; font-weight: 600;")
        layout.addWidget(heading)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(7)

        self.navigation = QTreeWidget()
        self.navigation.setHeaderLabel("Topics")
        self.navigation.setMinimumWidth(190)
        self.navigation.setMaximumWidth(320)
        self.navigation.currentItemChanged.connect(self._show_selected_page)
        splitter.addWidget(self.navigation)

        content_panel = QWidget()
        content_layout = QVBoxLayout(content_panel)
        content_layout.setContentsMargins(8, 0, 0, 0)

        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(True)
        self.browser.setReadOnly(True)
        content_layout.addWidget(self.browser, 1)

        action_layout = QHBoxLayout()
        self.example_label = QLabel("Example: none")
        self.example_label.setStyleSheet("color: palette(placeholder-text);")
        action_layout.addWidget(self.example_label, 1)

        self.copy_button = QPushButton("Copy Example")
        self.copy_button.clicked.connect(self.copy_example)
        self.copy_button.setEnabled(False)
        action_layout.addWidget(self.copy_button)

        self.insert_button = QPushButton("Insert into Editor")
        self.insert_button.clicked.connect(self.insert_example)
        self.insert_button.setEnabled(False)
        self.insert_button.setToolTip("Insert the displayed SQL example into the main query editor")
        action_layout.addWidget(self.insert_button)

        close_button = QPushButton("Close")
        close_button.clicked.connect(self.close)
        action_layout.addWidget(close_button)

        content_layout.addLayout(action_layout)
        splitter.addWidget(content_panel)
        splitter.setSizes([230, 700])
        layout.addWidget(splitter, 1)

        self._populate_navigation()

    @staticmethod
    def _build_pages():
        return [
            {
                "category": "Getting Started",
                "title": "Query Basics",
                "html": """
                    <h2>Query Basics</h2>
                    <p>osquery exposes operating-system information through virtual tables. You query them with SQL, using an SQLite-compatible interface.</p>
                    <h3>Basic structure</h3>
                    <p>A typical query selects columns from a table and optionally filters or sorts the returned rows.</p>
                    <ul>
                      <li><code>SELECT</code> chooses the columns to return.</li>
                      <li><code>FROM</code> identifies the osquery table.</li>
                      <li><code>WHERE</code> filters rows.</li>
                      <li><code>ORDER BY</code> sorts the results.</li>
                      <li><code>LIMIT</code> caps the number of returned rows.</li>
                    </ul>
                    <p>Start with a small <code>LIMIT</code> while exploring unfamiliar tables.</p>
                """,
                "example": "SELECT *\nFROM processes\nLIMIT 25;",
            },
            {
                "category": "Getting Started",
                "title": "SELECT and Filtering",
                "html": """
                    <h2>SELECT and Filtering</h2>
                    <p>Use <code>SELECT</code> to choose specific columns. Use <code>WHERE</code> to narrow the rows returned.</p>
                    <h3>Useful operators</h3>
                    <ul>
                      <li>Comparisons: <code>=</code>, <code>!=</code>, <code>&lt;&gt;</code>, <code>&gt;</code>, <code>&lt;</code>, <code>&gt;=</code>, <code>&lt;=</code></li>
                      <li>Logical: <code>AND</code>, <code>OR</code>, <code>NOT</code></li>
                      <li>Matching: <code>LIKE</code>, <code>GLOB</code>, <code>IN</code>, <code>BETWEEN</code></li>
                      <li>Null checks: <code>IS NULL</code>, <code>IS NOT NULL</code></li>
                    </ul>
                    <p>Use parentheses when combining multiple conditions so the intended logic is clear.</p>
                """,
                "example": "SELECT pid, name, path, state\nFROM processes\nWHERE name LIKE '%ssh%'\nORDER BY name\nLIMIT 100;",
            },
            {
                "category": "Getting Started",
                "title": "Sorting and Aggregation",
                "html": """
                    <h2>Sorting and Aggregation</h2>
                    <p><code>ORDER BY</code> sorts rows. <code>GROUP BY</code> groups rows so aggregate functions can summarize them.</p>
                    <p>Common aggregate functions include <code>COUNT()</code>, <code>MIN()</code>, <code>MAX()</code>, <code>AVG()</code>, and <code>SUM()</code>.</p>
                    <p>Use <code>HAVING</code> to filter grouped results. Unlike <code>WHERE</code>, it is applied after grouping.</p>
                """,
                "example": "SELECT state, COUNT(*) AS process_count\nFROM processes\nGROUP BY state\nORDER BY process_count DESC;",
            },
            {
                "category": "Combining Data",
                "title": "JOIN Operations",
                "html": """
                    <h2>JOIN Operations</h2>
                    <p>Joins combine rows from two tables using a related column or expression.</p>
                    <ul>
                      <li><code>INNER JOIN</code> returns matching rows from both sides.</li>
                      <li><code>LEFT JOIN</code> keeps every row from the left side, with NULL values where no right-side match exists.</li>
                    </ul>
                    <p>Always inspect the schemas of both tables before writing a join. Column names and relationships are table-specific.</p>
                    <p>The example below joins process information to listening-port information by process ID. Availability and useful join keys depend on the osquery version and platform.</p>
                """,
                "example": "SELECT p.pid, p.name, lp.port, lp.protocol\nFROM processes AS p\nJOIN listening_ports AS lp\n  ON p.pid = lp.pid\nLIMIT 100;",
            },
            {
                "category": "osquery Concepts",
                "title": "Virtual Tables and Schemas",
                "html": """
                    <h2>Virtual Tables and Schemas</h2>
                    <p>Most osquery tables are virtual tables that expose live or collected operating-system data. They are not ordinary persistent database tables.</p>
                    <p>Use the Workbench schema browser to inspect available tables and columns on this machine.</p>
                    <h3>Platform differences</h3>
                    <p>Some tables and columns exist only on particular operating systems, versions, or build configurations. A query that works on Linux may not work on Windows or macOS.</p>
                    <h3>Inspect a table</h3>
                    <p>Expand a table in the schema browser to see its columns and reported data types.</p>
                """,
                "example": "PRAGMA table_info('processes');",
            },
            {
                "category": "osquery Concepts",
                "title": "Constraints and Performance",
                "html": """
                    <h2>Constraints and Performance</h2>
                    <p>Some osquery tables can be expensive to query. Constraints on columns such as process IDs, user IDs, or interface names may allow the table implementation to retrieve a smaller amount of data.</p>
                    <p>Whether a constraint is effective depends on the table implementation. Check the table documentation and avoid assuming every <code>WHERE</code> condition reduces the underlying work.</p>
                    <ul>
                      <li>Start with a narrow query and a modest <code>LIMIT</code>.</li>
                      <li>Filter on useful identifying columns where supported.</li>
                      <li>Avoid repeatedly scanning expensive tables unnecessarily.</li>
                      <li>Use <code>EXPLAIN QUERY PLAN</code> cautiously; osquery virtual-table behavior may not be fully represented by a conventional SQLite query plan.</li>
                    </ul>
                """,
                "example": "SELECT pid, name, path\nFROM processes\nWHERE pid = 1;",
            },
            {
                "category": "SQL Reference",
                "title": "Functions and Expressions",
                "html": """
                    <h2>Functions and Expressions</h2>
                    <p>osquery supports many standard SQLite expressions and functions. Examples include:</p>
                    <ul>
                      <li>Text: <code>LOWER()</code>, <code>UPPER()</code>, <code>SUBSTR()</code>, <code>LENGTH()</code>, <code>TRIM()</code></li>
                      <li>Null handling: <code>COALESCE()</code>, <code>IFNULL()</code>, <code>NULLIF()</code></li>
                      <li>Aggregates: <code>COUNT()</code>, <code>MIN()</code>, <code>MAX()</code>, <code>AVG()</code></li>
                      <li>Conditional expressions: <code>CASE WHEN ... THEN ... ELSE ... END</code></li>
                    </ul>
                    <p>Function availability follows the SQLite functionality included with the osquery build.</p>
                """,
                "example": "SELECT name,\n       LOWER(name) AS normalized_name,\n       LENGTH(name) AS name_length\nFROM processes\nLIMIT 25;",
            },
            {
                "category": "SQL Reference",
                "title": "Common Query Patterns",
                "html": """
                    <h2>Common Query Patterns</h2>
                    <p>These patterns are useful starting points. Adjust table and column names to match the schema available on the target machine.</p>
                    <h3>Find a specific process</h3>
                    <p>Filter by an exact process name or use <code>LIKE</code> for partial matches.</p>
                    <h3>Summarize results</h3>
                    <p>Use <code>COUNT(*)</code> and <code>GROUP BY</code> to create a summary.</p>
                    <h3>Check for missing values</h3>
                    <p>Use <code>IS NULL</code> rather than <code>= NULL</code>.</p>
                """,
                "example": "SELECT username, COUNT(*) AS process_count\nFROM processes\nGROUP BY username\nORDER BY process_count DESC;",
            },
            {
                "category": "Further Reading",
                "title": "Official Documentation",
                "html": """
                    <h2>Official Documentation</h2>
                    <p>The built-in reference is an introductory guide, not a replacement for the complete osquery documentation.</p>
                    <ul>
                      <li><a href="https://osquery.io/">osquery project website</a></li>
                      <li><a href="https://osquery.readthedocs.io/">osquery documentation</a></li>
                      <li><a href="https://www.sqlite.org/lang.html">SQLite SQL language reference</a></li>
                    </ul>
                    <p>For table-specific details, consult the documentation for the table and verify the schema on the machine where the query will run.</p>
                """,
                "example": "SELECT name\nFROM osquery_registry\nWHERE registry = 'table'\nORDER BY name;",
            },
        ]

    def _populate_navigation(self):
        category_items = {}
        first_page_item = None

        for page_index, page in enumerate(self.pages):
            category = page["category"]
            if category not in category_items:
                category_item = QTreeWidgetItem([category])
                category_item.setFlags(
                    category_item.flags() & ~Qt.ItemFlag.ItemIsSelectable
                )
                self.navigation.addTopLevelItem(category_item)
                category_items[category] = category_item

            page_item = QTreeWidgetItem([page["title"]])
            page_item.setData(0, Qt.ItemDataRole.UserRole, page_index)
            category_items[category].addChild(page_item)

            if first_page_item is None:
                first_page_item = page_item

        self.navigation.expandAll()
        if first_page_item is not None:
            self.navigation.setCurrentItem(first_page_item)

    def _show_selected_page(self, current, previous):
        if current is None:
            return

        page_index = current.data(0, Qt.ItemDataRole.UserRole)
        if page_index is None:
            return

        page = self.pages[page_index]
        self.current_example = page.get("example", "")
        example_html = html.escape(self.current_example)

        self.browser.setHtml(
            "<html><body>"
            f"{page['html']}"
            "<h3>Example SQL</h3>"
            f"<pre style='white-space: pre-wrap;'><code>{example_html}</code></pre>"
            "</body></html>"
        )

        has_example = bool(self.current_example.strip())
        self.example_label.setText(
            f"Example: {page['title']}" if has_example else "Example: none"
        )
        self.copy_button.setEnabled(has_example)
        self.insert_button.setEnabled(has_example and self.insert_callback is not None)

    def copy_example(self):
        if not self.current_example:
            return

        QGuiApplication.clipboard().setText(self.current_example)
        self.example_label.setText("Example copied to clipboard")

    def insert_example(self):
        if not self.current_example or self.insert_callback is None:
            return

        self.insert_callback(self.current_example)
        self.example_label.setText("Example inserted into SQL editor")
        self.parentWidget().activateWindow() if self.parentWidget() else None
