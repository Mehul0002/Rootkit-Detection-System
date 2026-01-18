#!/usr/bin/env python3
"""
Rootkit Detection GUI Dashboard - PyQt5 Interface
"""

import sys
import json
import threading
from datetime import datetime
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QHBoxLayout, QLabel, QPushButton, QTextEdit,
                             QProgressBar, QGroupBox, QCheckBox, QComboBox,
                             QMessageBox, QFileDialog, QSplitter)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt5.QtGui import QFont, QPalette, QColor

# Import our modules
from backend.scanner import RootkitScanner
from backend.scheduler import ScanScheduler
from alerts import AlertSystem

class ScanWorker(QObject):
    """Worker class for running scans in separate thread"""
    finished = pyqtSignal(dict)
    progress = pyqtSignal(str)

    def __init__(self, scanner):
        super().__init__()
        self.scanner = scanner

    def run_scan(self):
        """Run the scan and emit results"""
        try:
            self.progress.emit("Starting scan...")
            results = self.scanner.scan()
            self.progress.emit("Scan completed")
            self.finished.emit(results)
        except Exception as e:
            self.finished.emit({"error": str(e)})

class RootkitDashboard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.scanner = RootkitScanner()
        self.scheduler = ScanScheduler()
        self.alerts = AlertSystem()

        self.scan_worker = ScanWorker(self.scanner)
        self.scan_worker.finished.connect(self.on_scan_finished)
        self.scan_worker.progress.connect(self.update_progress)

        self.init_ui()
        self.setup_timer()

    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle("Rootkit Detection System")
        self.setGeometry(100, 100, 1000, 700)

        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        # Main layout
        main_layout = QVBoxLayout(central_widget)

        # Status section
        self.create_status_section(main_layout)

        # Control section
        self.create_control_section(main_layout)

        # Results section
        self.create_results_section(main_layout)

        # Log section
        self.create_log_section(main_layout)

        # Set colors based on status
        self.update_status_colors("Safe")

    def create_status_section(self, parent_layout):
        """Create the status display section"""
        status_group = QGroupBox("System Status")
        status_layout = QHBoxLayout(status_group)

        self.status_label = QLabel("Safe")
        self.status_label.setFont(QFont("Arial", 16, QFont.Bold))
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setMinimumHeight(50)

        self.last_scan_label = QLabel("Last Scan: Never")
        self.last_scan_label.setAlignment(Qt.AlignCenter)

        status_layout.addWidget(self.status_label)
        status_layout.addWidget(self.last_scan_label)

        parent_layout.addWidget(status_group)

    def create_control_section(self, parent_layout):
        """Create the control buttons section"""
        control_group = QGroupBox("Controls")
        control_layout = QHBoxLayout(control_group)

        # Scan button
        self.scan_button = QPushButton("Scan Now")
        self.scan_button.clicked.connect(self.start_scan)
        self.scan_button.setMinimumHeight(40)

        # Scheduled scan controls
        self.schedule_checkbox = QCheckBox("Enable Scheduled Scans")
        self.schedule_checkbox.stateChanged.connect(self.toggle_scheduled_scans)

        self.interval_combo = QComboBox()
        self.interval_combo.addItems(["5 minutes", "15 minutes", "30 minutes", "1 hour", "4 hours"])
        self.interval_combo.setCurrentText("1 hour")
        self.interval_combo.currentTextChanged.connect(self.change_interval)

        # Export button
        self.export_button = QPushButton("Export Report")
        self.export_button.clicked.connect(self.export_report)

        control_layout.addWidget(self.scan_button)
        control_layout.addWidget(self.schedule_checkbox)
        control_layout.addWidget(self.interval_combo)
        control_layout.addWidget(self.export_button)

        parent_layout.addWidget(control_group)

    def create_results_section(self, parent_layout):
        """Create the results display section"""
        results_group = QGroupBox("Detection Results")
        results_layout = QVBoxLayout(results_group)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)

        # Results text area
        self.results_text = QTextEdit()
        self.results_text.setReadOnly(True)
        self.results_text.setMaximumHeight(200)

        results_layout.addWidget(self.progress_bar)
        results_layout.addWidget(self.results_text)

        parent_layout.addWidget(results_group)

    def create_log_section(self, parent_layout):
        """Create the log display section"""
        log_group = QGroupBox("System Logs")
        log_layout = QVBoxLayout(log_group)

        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(150)

        # Clear logs button
        clear_logs_button = QPushButton("Clear Logs")
        clear_logs_button.clicked.connect(self.clear_logs)

        log_layout.addWidget(self.log_text)
        log_layout.addWidget(clear_logs_button)

        parent_layout.addWidget(log_group)

    def update_status_colors(self, status):
        """Update UI colors based on status"""
        palette = self.status_label.palette()

        if status == "Safe":
            palette.setColor(QPalette.WindowText, QColor("green"))
        elif status == "Warning":
            palette.setColor(QPalette.WindowText, QColor("orange"))
        elif status == "Infected":
            palette.setColor(QPalette.WindowText, QColor("red"))
        else:
            palette.setColor(QPalette.WindowText, QColor("black"))

        self.status_label.setPalette(palette)

    def start_scan(self):
        """Start a manual scan"""
        self.scan_button.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)  # Indeterminate progress

        # Run scan in separate thread
        scan_thread = threading.Thread(target=self.scan_worker.run_scan)
        scan_thread.start()

    def on_scan_finished(self, results):
        """Handle scan completion"""
        self.scan_button.setEnabled(True)
        self.progress_bar.setVisible(False)

        if "error" in results:
            QMessageBox.critical(self, "Scan Error", f"Scan failed: {results['error']}")
            return

        # Update status
        status = results.get("status", "Unknown")
        self.status_label.setText(status)
        self.update_status_colors(status)

        # Update last scan time
        self.last_scan_label.setText(f"Last Scan: {datetime.now().strftime('%H:%M:%S')}")

        # Display results
        self.results_text.setPlainText(json.dumps(results, indent=2))

        # Log the scan
        self.alerts.log_event("Manual scan completed", results)

        # Update logs display
        self.update_logs()

        # Show alert if threats detected
        if status != "Safe":
            QMessageBox.warning(self, "Threat Detected",
                              f"System status: {status}\nCheck results for details.")

    def update_progress(self, message):
        """Update progress display"""
        self.progress_bar.setFormat(message)

    def toggle_scheduled_scans(self, state):
        """Enable/disable scheduled scans"""
        if state == Qt.Checked:
            interval_text = self.interval_combo.currentText()
            minutes = self.parse_interval(interval_text)
            self.scheduler.set_interval(minutes)
            self.scheduler.start_scheduled_scans()
        else:
            self.scheduler.stop_scheduled_scans()

    def change_interval(self, interval_text):
        """Change scan interval"""
        if self.schedule_checkbox.isChecked():
            minutes = self.parse_interval(interval_text)
            self.scheduler.set_interval(minutes)

    def parse_interval(self, interval_text):
        """Parse interval text to minutes"""
        if "minute" in interval_text:
            return int(interval_text.split()[0])
        elif "hour" in interval_text:
            return int(interval_text.split()[0]) * 60
        return 60  # Default 1 hour

    def export_report(self):
        """Export scan results to file"""
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Report", "", "Text Files (*.txt);;JSON Files (*.json)"
        )

        if filename:
            try:
                results = self.results_text.toPlainText()
                with open(filename, 'w') as f:
                    f.write(results)
                QMessageBox.information(self, "Export Successful",
                                      f"Report exported to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Export Failed", str(e))

    def update_logs(self):
        """Update the logs display"""
        logs = self.alerts.get_recent_logs(lines=20)
        self.log_text.setPlainText(logs)

    def clear_logs(self):
        """Clear the log display"""
        self.log_text.clear()

    def setup_timer(self):
        """Setup timer for periodic UI updates"""
        self.timer = QTimer()
        self.timer.timeout.connect(self.update_logs)
        self.timer.start(5000)  # Update every 5 seconds

    def closeEvent(self, event):
        """Handle application close"""
        self.scheduler.stop_scheduled_scans()
        event.accept()

def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')  # Modern style

    window = RootkitDashboard()
    window.show()

    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
