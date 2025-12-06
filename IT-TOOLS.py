"""
USB Sentinel & IT Toolkit - A Comprehensive Security and Diagnostic Tool
Version: 3.2.1 (Start Minimized - Corrected)

Features from USB Sentinel:
- Enable/Disable/Read-Only modes for USB storage.
- Device Whitelisting to allow only specific devices.
- Timed access for temporary usage.
- Live system tray icon status.
- Detailed event logging with an in-app viewer.
- Password-protected access to the main dashboard.

Features from IT Toolkit:
- System health dashboard (CPU, RAM).
- Network speed tester with a live graph.
- Process manager with the ability to terminate processes.
- Detailed system hardware and software information.
- Peripheral testers (Keyboard, Mouse, Monitor).
- PDF report generation for system diagnostics.

Version 3.2.1 Changes:
- Corrected missing method definitions that caused AttributeError on startup.
- Application starts minimized to the system tray without any visible window.
- Password dialog appears only when showing the dashboard from the tray icon.
- Closing the window hides it back to the tray.
"""
import sys
import winreg
import json
import hashlib
import logging
import subprocess
import threading
import wmi
import platform
import psutil
import speedtest
import collections
from datetime import datetime
from ctypes import wintypes
import ctypes

from PyQt6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QPushButton, QLabel, QMessageBox,
    QSystemTrayIcon, QMenu, QDialog, QLineEdit, QDialogButtonBox, QGroupBox,
    QRadioButton, QHBoxLayout, QFrame, QFormLayout, QTabWidget, QTextEdit,
    QListWidget, QListWidgetItem, QStyle, QProgressDialog, QMainWindow,
    QGridLayout, QPlainTextEdit, QTreeWidget, QTreeWidgetItem, QHeaderView,
    QStackedWidget, QFileDialog, QTableWidget, QTableWidgetItem, QAbstractItemView
)
from PyQt6.QtGui import (
    QAction, QFont, QIcon, QKeyEvent, QPainter, QPen, QColor, QPolygonF, QScreen
)
from PyQt6.QtCore import (
    Qt, QTimer, QThread, pyqtSignal, QObject, QRectF, QPointF
)

# --- ReportLab Check ---
try:
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib import colors
    from reportlab.lib.units import inch

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

# --- Constants & Configuration ---
APP_NAME = "USB Sentinel & IT Toolkit - Masterbatch Philippines Inc."
CONFIG_FILE = "usb_sentinel_config.json"
LOG_FILE = "usb_sentinel_toolkit.log"

# Registry Keys
USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
WRITE_PROTECT_KEY = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"

# USB States
STATE_ENABLED = "ENABLED"
STATE_DISABLED = "DISABLED"
STATE_READ_ONLY = "READ_ONLY"
STATE_WHITELIST_ACTIVE = "WHITELIST_ACTIVE"

# --- UNIFIED UI STYLESHEET ---
STYLESHEET = """
QWidget {
    font-family: Segoe UI;
    font-size: 10pt;
    background-color: #303030;
    color: #FFFFFF;
}
QMainWindow, QDialog {
    background-color: #303030;
}
QTabWidget::pane {
    border-top: 2px solid #555555;
}
QTabBar::tab {
    background: #404040;
    border: 1px solid #505050;
    padding: 10px 20px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}
QTabBar::tab:selected {
    background: #3F51B5; /* Indigo */
    color: #FFFFFF;
    border-bottom-color: #3F51B5;
}
QTabBar::tab:!selected {
    margin-top: 2px;
}
QGroupBox {
    background-color: #383838;
    border: 1px solid #505050;
    border-radius: 5px;
    margin-top: 1ex;
    font-weight: bold;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top center;
    padding: 0 5px;
}
QPushButton {
    background-color: #3F51B5; /* Indigo */
    color: #FFFFFF;
    border: none;
    padding: 8px 16px;
    border-radius: 4px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #4459C3;
}
QPushButton:pressed {
    background-color: #394EAE;
}
QPushButton:disabled {
    background-color: #5A5A5A;
    color: #909090;
}
QLabel {
    background: transparent;
}
QLabel#TitleLabel { /* For IT Toolkit Titles */
    font-size: 14pt;
    font-weight: bold;
    color: #3F51B5;
    padding-bottom: 10px;
}
QLineEdit, QTextEdit, QListWidget, QTableWidget, QTreeWidget {
    background-color: #252525;
    border: 1px solid #505050;
    border-radius: 4px;
    padding: 5px;
    gridline-color: #444; /* For QTableWidget */
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
}
QHeaderView::section {
    background-color: #404040;
    padding: 5px;
    border: 1px solid #505050;
    font-weight: bold;
}
QMessageBox {
    background-color: #383838;
}
"""


# --- Custom Logging Handler for GUI ---
class QtLogHandler(logging.Handler, QObject):
    log_updated = pyqtSignal(str)

    def __init__(self):
        logging.Handler.__init__(self)
        QObject.__init__(self)

    def emit(self, record):
        msg = self.format(record)
        self.log_updated.emit(msg)


# --- Core System Interaction Logic (USB Sentinel) ---
class USBManager:
    """Handles all low-level system interactions (Registry, WMI, PnPUtil)."""

    def __init__(self, logger):
        self.logger = logger
        self.wmi_service = wmi.WMI()

    def _set_registry_value(self, hkey, key_path, value_name, value):
        try:
            key = winreg.CreateKey(hkey, key_path)
            winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, value)
            winreg.CloseKey(key)
            return True
        except Exception as e:
            self.logger.error(f"Failed to set registry key {key_path}\\{value_name}: {e}")
            return False

    def get_status(self):
        config = load_config()
        if config.get("startup_state") == STATE_WHITELIST_ACTIVE:
            return STATE_WHITELIST_ACTIVE

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY)
            start_val, _ = winreg.QueryValueEx(key, "Start")
            winreg.CloseKey(key)
            if start_val == 4:
                return STATE_DISABLED
        except FileNotFoundError:
            return STATE_DISABLED

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY)
            write_protect_val, _ = winreg.QueryValueEx(key, "WriteProtect")
            winreg.CloseKey(key)
            if write_protect_val == 1:
                return STATE_READ_ONLY
        except FileNotFoundError:
            pass

        return STATE_ENABLED

    def set_state(self, state):
        self.logger.info(f"Setting system-wide USB policy to: {state}")
        if state == STATE_ENABLED:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 0)
        elif state == STATE_DISABLED:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 4)
        elif state == STATE_READ_ONLY:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 1)
        elif state == STATE_WHITELIST_ACTIVE:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 0)

        config = load_config()
        config['startup_state'] = state
        save_config(config)

    def get_connected_usb_storage_devices(self):
        devices = []
        try:
            for disk in self.wmi_service.Win32_DiskDrive(InterfaceType="USB"):
                devices.append({
                    "caption": disk.Caption,
                    "pnp_device_id": disk.PNPDeviceID
                })
        except Exception as e:
            self.logger.error(f"Could not query WMI for USB devices: {e}")
        return devices

    def _run_pnputil(self, args):
        try:
            command = ["pnputil.exe"] + args
            self.logger.info(f"Executing command: {' '.join(command)}")
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            result = subprocess.run(
                command, capture_output=True, text=True, check=True, startupinfo=startupinfo
            )
            self.logger.info(f"PnPUtil output: {result.stdout.strip()}")
            return True
        except subprocess.CalledProcessError as e:
            self.logger.error(f"PnPUtil command failed: {e.stderr.strip()}")
            return False
        except FileNotFoundError:
            self.logger.error("pnputil.exe not found. This tool is required for whitelisting.")
            return False

    def disable_device(self, instance_id):
        self.logger.warning(f"Disabling unauthorized device: {instance_id}")
        self._run_pnputil(["/disable-device", instance_id])

    def enable_device(self, instance_id):
        self.logger.info(f"Enabling whitelisted device: {instance_id}")
        self._run_pnputil(["/enable-device", instance_id])


# --- Whitelist Monitoring Thread (USB Sentinel) ---
class WhitelistMonitor(QThread):
    device_change_detected = pyqtSignal()

    def __init__(self, usb_manager):
        super().__init__()
        self.usb_manager = usb_manager
        self.running = False

    def run(self):
        self.running = True
        self.usb_manager.logger.info("Whitelist Monitor thread started.")
        self.enforce_whitelist()

        raw_wql = "SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PnPEntity'"
        watcher = self.usb_manager.wmi_service.watch_for(raw_wql=raw_wql)

        while self.running:
            try:
                event = watcher(timeout_ms=2000)
                if event and 'USBSTOR' in getattr(event.TargetInstance, 'PNPClass', ''):
                    self.usb_manager.logger.info("New USB storage device detected, re-enforcing whitelist.")
                    self.msleep(1000)
                    self.enforce_whitelist()
                    self.device_change_detected.emit()
            except wmi.x_wmi_timed_out:
                continue
            except Exception as e:
                self.usb_manager.logger.error(f"Error in WMI watcher: {e}")
                self.msleep(5000)

    def enforce_whitelist(self):
        config = load_config()
        if config.get("startup_state") != STATE_WHITELIST_ACTIVE:
            return

        self.usb_manager.logger.info("Enforcing whitelist policy...")
        whitelist = config.get("whitelist", [])
        connected_devices = self.usb_manager.get_connected_usb_storage_devices()

        for device in connected_devices:
            instance_id = device["pnp_device_id"]
            if instance_id in whitelist:
                self.usb_manager.enable_device(instance_id)
            else:
                self.usb_manager.disable_device(instance_id)

    def stop(self):
        self.running = False
        self.usb_manager.logger.info("Whitelist Monitor thread stopping.")


# --- Worker Threads (IT Toolkit) ---
class SpeedTestThread(QThread):
    status_update = pyqtSignal(str)
    progress_update = pyqtSignal(float)
    result_ready = pyqtSignal(dict)
    error = pyqtSignal(str)

    def run(self):
        try:
            self.status_update.emit("CONNECTING")
            st = speedtest.Speedtest(secure=True)
            self.status_update.emit("SELECTING SERVER")
            st.get_best_server()
            self.status_update.emit("TESTING PING")
            st.results.ping = st.results.server['latency']
            self.progress_update.emit(0)

            def download_callback(total_bytes, elapsed_time, *args, **kwargs):
                if elapsed_time > 0: self.progress_update.emit((total_bytes * 8 / elapsed_time) / 1e6)

            self.status_update.emit("TESTING DOWNLOAD")
            st.download(threads=None, callback=download_callback)
            self.progress_update.emit(st.results.download / 1e6)
            QThread.msleep(500)

            def upload_callback(total_bytes, elapsed_time, *args, **kwargs):
                if elapsed_time > 0: self.progress_update.emit((total_bytes * 8 / elapsed_time) / 1e6)

            self.status_update.emit("TESTING UPLOAD")
            st.upload(threads=None, callback=upload_callback)
            self.progress_update.emit(st.results.upload / 1e6)
            self.status_update.emit("RESULTS")
            self.result_ready.emit(st.results.dict())
        except Exception as e:
            self.error.emit(f"Speed test failed: {type(e).__name__}\n{e}")


class SoftwareListThread(QThread):
    result_ready = pyqtSignal(list)

    def run(self):
        software_list = []
        system = platform.system()
        try:
            if system == "Windows":
                cmd = 'wmic product get name, version'
                proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                stdout, _ = proc.communicate()
                for line in stdout.splitlines():
                    if line.strip() and "Name" not in line and "Version" not in line:
                        parts = [p for p in line.split("  ") if p]
                        if len(parts) >= 2:
                            name, version = parts[0].strip(), parts[-1].strip()
                            if name: software_list.append((name, version))
            else:
                software_list.append(("OS Not Supported", "Software list only available on Windows"))
        except Exception as e:
            software_list.append((f"Error listing software", str(e)))
        self.result_ready.emit(software_list)


# --- Helper GUI Components ---
class PasswordDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Password Required")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Please enter the administrator password:"))
        layout.addWidget(self.password_input)
        layout.addWidget(buttons)

    def get_password(self):
        return self.password_input.text()


class DataGraphWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(100)
        self.data_points = collections.deque(maxlen=100)
        self.max_value = 10.0
        self.current_value = 0.0
        self.unit = "%"
        self.graph_color = QColor("#3F51B5")  # Indigo

    def add_data_point(self, value):
        self.current_value = value
        self.data_points.append(value)
        if value > self.max_value: self.max_value = value * 1.2
        self.update()

    def reset(self, max_val=10.0, unit="%"):
        self.data_points.clear();
        self.max_value = max_val;
        self.current_value = 0.0;
        self.unit = unit;
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self);
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor("#383838"));  # Use groupbox color
        grid_pen = QPen(QColor("#505050"));
        painter.setPen(grid_pen)
        for i in range(1, 10): painter.drawLine(int(self.width() * i / 10), 0, int(self.width() * i / 10),
                                                self.height())
        for i in range(1, 5): painter.drawLine(0, int(self.height() * i / 5), self.width(), int(self.height() * i / 5))
        if not self.data_points: return
        graph_pen = QPen(self.graph_color, 2);
        painter.setPen(graph_pen)
        points = [QPointF(self.width() * i / (self.data_points.maxlen - 1),
                          self.height() - (v / self.max_value) * self.height() if self.max_value > 0 else self.height())
                  for i, v in enumerate(self.data_points)]
        painter.drawPolyline(QPolygonF(points));
        painter.setPen(QColor("#FFFFFF"));
        painter.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, f"{self.current_value:.1f}{self.unit}");
        painter.setFont(QFont("Segoe UI", 8));
        painter.setPen(QColor("#AAAAAA"))
        painter.drawText(5, 12, f"{self.max_value:.0f}");
        painter.drawText(5, self.height() - 5, "0")


# --- GUI Tabs (as standalone widgets/classes) ---
class USBControlDashboard(QWidget):
    def __init__(self, usb_manager, whitelist_monitor):
        super().__init__()
        self.usb_manager = usb_manager
        self.whitelist_monitor = whitelist_monitor
        self.previous_state = STATE_DISABLED
        self.timed_access_timer = QTimer(self)
        self.timed_access_timer.setSingleShot(True)
        self.timed_access_timer.timeout.connect(self.timed_access_expired)

        self.init_ui()
        self.update_dashboard_ui()

    def init_ui(self):
        main_layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        self.dashboard_tab = self.create_dashboard_tab()
        self.whitelist_tab = self.create_whitelist_tab()
        self.log_tab = self.create_log_tab()

        self.tabs.addTab(self.dashboard_tab, "Policy Control")
        self.tabs.addTab(self.whitelist_tab, "Whitelist Management")
        self.tabs.addTab(self.log_tab, "Security Event Log")

        self.tabs.currentChanged.connect(self.on_tab_changed)

    def on_tab_changed(self, index):
        if self.tabs.tabText(index) == "Whitelist Management":
            self.refresh_whitelist_lists()

    def create_dashboard_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(20)

        status_card = QGroupBox("Current USB Policy")
        status_layout = QVBoxLayout(status_card)
        self.status_label = QLabel("STATUS")
        self.status_label.setFont(QFont("Segoe UI", 24, QFont.Weight.Bold))
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_description_label = QLabel("Description of the current policy.")
        self.status_description_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_description_label.setWordWrap(True)
        status_layout.addWidget(self.status_label)
        status_layout.addWidget(self.status_description_label)

        controls_card = QGroupBox("Policy Controls")
        form_layout = QFormLayout(controls_card)
        form_layout.setSpacing(10)

        self.radio_enabled = QRadioButton("Enabled (Full Access)")
        self.radio_disabled = QRadioButton("Disabled (No Access)")
        self.radio_readonly = QRadioButton("Read-Only")
        self.radio_whitelist = QRadioButton("Whitelist Mode")

        self.radio_enabled.toggled.connect(lambda: self.on_policy_change(STATE_ENABLED))
        self.radio_disabled.toggled.connect(lambda: self.on_policy_change(STATE_DISABLED))
        self.radio_readonly.toggled.connect(lambda: self.on_policy_change(STATE_READ_ONLY))
        self.radio_whitelist.toggled.connect(lambda: self.on_policy_change(STATE_WHITELIST_ACTIVE))

        form_layout.addRow(self.radio_enabled)
        form_layout.addRow(self.radio_disabled)
        form_layout.addRow(self.radio_readonly)
        form_layout.addRow(self.radio_whitelist)

        timed_card = QGroupBox("Temporary Access")
        timed_layout = QHBoxLayout(timed_card)
        self.timed_access_btn = QPushButton("Enable Full Access for 15 Minutes")
        self.timed_access_btn.clicked.connect(self.grant_timed_access)
        timed_layout.addWidget(self.timed_access_btn)

        layout.addWidget(status_card)
        layout.addWidget(controls_card)
        layout.addWidget(timed_card)
        layout.addStretch()
        return tab

    def create_whitelist_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(15)

        conn_group = QGroupBox("Currently Connected USB Storage Devices")
        conn_layout = QVBoxLayout(conn_group)
        self.connected_devices_list = QListWidget()
        self.connected_devices_list.itemDoubleClicked.connect(self.authorize_device_from_list)
        conn_layout.addWidget(QLabel("Double-click a device below to add it to the whitelist."))
        conn_layout.addWidget(self.connected_devices_list)

        white_group = QGroupBox("Authorized Devices (Whitelist)")
        white_layout = QVBoxLayout(white_group)
        self.whitelisted_devices_list = QListWidget()
        white_layout.addWidget(self.whitelisted_devices_list)
        remove_btn = QPushButton("Remove Selected Device from Whitelist")
        remove_btn.clicked.connect(self.remove_device_from_whitelist)
        white_layout.addWidget(remove_btn)

        layout.addWidget(conn_group)
        layout.addWidget(white_group)
        return tab

    def create_log_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.log_viewer = QTextEdit()
        self.log_viewer.setReadOnly(True)
        self.log_viewer.setFont(QFont("Consolas", 9))
        layout.addWidget(self.log_viewer)
        return tab

    def update_dashboard_ui(self):
        current_status = self.usb_manager.get_status()
        self.status_label.setText(current_status.replace("_", " "))

        for radio in [self.radio_enabled, self.radio_disabled, self.radio_readonly, self.radio_whitelist]:
            radio.blockSignals(True)

        if current_status == STATE_ENABLED:
            self.status_label.setStyleSheet("color: #4CAF50;")
            self.status_description_label.setText("All USB storage devices have full read/write access.")
            self.radio_enabled.setChecked(True)
        elif current_status == STATE_DISABLED:
            self.status_label.setStyleSheet("color: #F44336;")
            self.status_description_label.setText("All USB storage devices are blocked.")
            self.radio_disabled.setChecked(True)
        elif current_status == STATE_READ_ONLY:
            self.status_label.setStyleSheet("color: #FFC107;")
            self.status_description_label.setText("Users can read from USB drives, but cannot write to them.")
            self.radio_readonly.setChecked(True)
        elif current_status == STATE_WHITELIST_ACTIVE:
            self.status_label.setStyleSheet("color: #3F51B5;")
            self.status_description_label.setText(
                "Only authorized devices from the whitelist are allowed. All others are actively blocked.")
            self.radio_whitelist.setChecked(True)

        for radio in [self.radio_enabled, self.radio_disabled, self.radio_readonly, self.radio_whitelist]:
            radio.blockSignals(False)

    def on_policy_change(self, state):
        sender = self.sender()
        if not sender or not sender.isChecked():
            return
        self.usb_manager.set_state(state)
        self.update_dashboard_ui()
        if state == STATE_WHITELIST_ACTIVE:
            if not self.whitelist_monitor.isRunning():
                self.whitelist_monitor.start()
        else:
            if self.whitelist_monitor.isRunning():
                self.whitelist_monitor.stop()

    def grant_timed_access(self):
        self.usb_manager.logger.info("Granting timed access for 15 minutes.")
        self.previous_state = self.usb_manager.get_status()
        self.usb_manager.set_state(STATE_ENABLED)
        self.update_dashboard_ui()
        self.timed_access_btn.setText("Access Granted! Re-locking in 15:00")
        self.timed_access_btn.setDisabled(True)
        self.timed_access_timer.start(15 * 60 * 1000)

    def timed_access_expired(self):
        self.usb_manager.logger.warning("Timed access expired. Reverting to previous policy.")
        self.usb_manager.set_state(self.previous_state)
        self.update_dashboard_ui()
        self.timed_access_btn.setText("Enable Full Access for 15 Minutes")
        self.timed_access_btn.setDisabled(False)

    def refresh_whitelist_lists(self):
        self.connected_devices_list.clear()
        devices = self.usb_manager.get_connected_usb_storage_devices()
        for dev in devices:
            item = QListWidgetItem(f"{dev['caption']} ({dev['pnp_device_id']})")
            item.setData(Qt.ItemDataRole.UserRole, dev)
            self.connected_devices_list.addItem(item)
        self.whitelisted_devices_list.clear()
        config = load_config()
        for pnp_id in config.get("whitelist", []):
            self.whitelisted_devices_list.addItem(pnp_id)

    def authorize_device_from_list(self, item):
        device_data = item.data(Qt.ItemDataRole.UserRole)
        pnp_id = device_data["pnp_device_id"]
        config = load_config()
        whitelist = config.get("whitelist", [])
        if pnp_id not in whitelist:
            whitelist.append(pnp_id)
            config["whitelist"] = whitelist
            save_config(config)
            self.usb_manager.logger.info(f"Added device to whitelist: {pnp_id}")
            self.refresh_whitelist_lists()
            if self.usb_manager.get_status() == STATE_WHITELIST_ACTIVE:
                self.whitelist_monitor.enforce_whitelist()
        else:
            QMessageBox.information(self, "Already Authorized", "This device is already on the whitelist.")

    def remove_device_from_whitelist(self):
        selected_items = self.whitelisted_devices_list.selectedItems()
        if not selected_items:
            QMessageBox.warning(self, "Selection Error", "Please select a device from the whitelist to remove.")
            return
        pnp_id_to_remove = selected_items[0].text()
        reply = QMessageBox.question(self, "Confirm Removal",
                                     f"Are you sure you want to remove this device from the whitelist?\n\n{pnp_id_to_remove}",
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.No:
            return
        config = load_config()
        whitelist = config.get("whitelist", [])
        if pnp_id_to_remove in whitelist:
            whitelist.remove(pnp_id_to_remove)
            config["whitelist"] = whitelist
            save_config(config)
            self.usb_manager.logger.warning(f"Removed device from whitelist: {pnp_id_to_remove}")
            self.refresh_whitelist_lists()
            if self.usb_manager.get_status() == STATE_WHITELIST_ACTIVE:
                self.whitelist_monitor.enforce_whitelist()


# --- Main Application Window ---
class CombinedAppMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        # 1. Initialize core background components
        self.gui_log_handler = QtLogHandler()
        self.logger = setup_logging(self.gui_log_handler)
        self.usb_manager = USBManager(self.logger)
        self.whitelist_monitor = WhitelistMonitor(self.usb_manager)

        startup_state = load_config().get("startup_state", STATE_DISABLED)
        self.usb_manager.set_state(startup_state)
        if startup_state == STATE_WHITELIST_ACTIVE:
            self.whitelist_monitor.start()

        # 2. Initialize the main window UI
        self.setWindowTitle(APP_NAME)
        self.setGeometry(100, 100, 1100, 800)
        self.setWindowIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))

        central_widget = QWidget()
        main_layout = QVBoxLayout(central_widget)
        self.setCentralWidget(central_widget)

        top_bar_layout = QHBoxLayout()
        main_title = QLabel("Comprehensive Security & Diagnostic Tool")
        main_title.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        main_title.setStyleSheet("color: #FFFFFF;")

        self.save_report_button = QPushButton("Save Diagnostic Report to PDF")
        if REPORTLAB_AVAILABLE:
            self.save_report_button.clicked.connect(self.save_report_as_pdf)
        else:
            self.save_report_button.setText("Save Report (install reportlab for PDF)")
            self.save_report_button.setEnabled(False)
            self.save_report_button.setToolTip("Please run 'pip install reportlab' to enable PDF reporting.")

        top_bar_layout.addWidget(main_title)
        top_bar_layout.addStretch()
        top_bar_layout.addWidget(self.save_report_button)
        main_layout.addLayout(top_bar_layout)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        # 3. Create and add all tabs
        self.usb_sentinel_tab = self.create_usb_sentinel_tab()
        self.tabs.addTab(self.usb_sentinel_tab, "USB Security")
        self.tabs.addTab(self.create_dashboard_tab(), "Health Dashboard")
        self.tabs.addTab(self.create_network_tab(), "Network Tools")
        self.tabs.addTab(self.create_processes_tab(), "Process Manager")
        self.tabs.addTab(self.create_system_info_tab(), "System Info")
        self.tabs.addTab(self.create_keyboard_tab(), "Keyboard Tester")
        self.tabs.addTab(self.create_mouse_tab(), "Mouse Tester")
        self.tabs.addTab(self.create_monitor_tab(), "Monitor Tester")

        self.setMouseTracking(True)
        self.centralWidget().setMouseTracking(True)

        # 4. Initialize the System Tray icon and signals
        self.init_tray_icon()
        self.gui_log_handler.log_updated.connect(self.usb_sentinel_tab.log_viewer.append)
        self.whitelist_monitor.device_change_detected.connect(self.usb_sentinel_tab.refresh_whitelist_lists)

        self.logger.info(f"{APP_NAME} UI Initialized. Initial policy: {startup_state}")

    ### CORRECTED: ALL create_*_tab AND FUNCTIONAL METHODS ARE NOW INCLUDED ###

    # --- Methods for creating Tabs ---
    def add_title(self, layout, text):
        title_label = QLabel(text)
        title_label.setObjectName("TitleLabel")
        layout.addWidget(title_label)

    def create_usb_sentinel_tab(self):
        return USBControlDashboard(self.usb_manager, self.whitelist_monitor)

    def create_dashboard_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.add_title(layout, "System Health Dashboard")
        grid = QGridLayout()
        grid.setSpacing(15)
        grid.addWidget(QLabel("<b>Operating System:</b>"), 0, 0)
        self.os_label = QLabel(f"{platform.system()} {platform.release()}")
        grid.addWidget(self.os_label, 0, 1)
        grid.addWidget(QLabel("<b>Local IP Address:</b>"), 1, 0)
        self.ip_label = QLabel(self.get_local_ip())
        grid.addWidget(self.ip_label, 1, 1)
        grid.addWidget(QLabel("<b>CPU Usage:</b>"), 2, 0)
        self.cpu_graph = DataGraphWidget()
        self.cpu_graph.reset(max_val=100, unit="%")
        grid.addWidget(self.cpu_graph, 3, 0)
        grid.addWidget(QLabel("<b>RAM Usage:</b>"), 2, 1)
        self.ram_graph = DataGraphWidget()
        self.ram_graph.reset(max_val=100, unit="%")
        grid.addWidget(self.ram_graph, 3, 1)
        layout.addLayout(grid)
        layout.addStretch()
        self.timer = QTimer()
        self.timer.timeout.connect(self.update_dashboard)
        self.timer.start(2000)
        self.update_dashboard()
        return tab

    def create_network_tab(self):
        tab = QWidget()
        main_layout = QVBoxLayout(tab)
        self.add_title(main_layout, "Network Speed Test")
        results_layout = QHBoxLayout()
        self.ping_display = self._create_display_box("Ping", "--- ms")
        self.download_display = self._create_display_box("Download", "--- Mbps")
        self.upload_display = self._create_display_box("Upload", "--- Mbps")
        results_layout.addWidget(self.ping_display)
        results_layout.addWidget(self.download_display)
        results_layout.addWidget(self.upload_display)
        main_layout.addLayout(results_layout)
        self.speed_graph = DataGraphWidget()
        self.speed_graph.reset(max_val=50, unit=" Mbps")
        main_layout.addWidget(self.speed_graph, 1)
        self.network_status_label = QLabel("IDLE")
        self.network_status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        main_layout.addWidget(self.network_status_label)
        self.button_stack = QStackedWidget()
        self.go_button = QPushButton("START TEST")
        self.go_button.setMinimumHeight(40)
        self.go_button.clicked.connect(self.run_graph_speed_test)
        self.test_again_button = QPushButton("Test Again")
        self.test_again_button.setMinimumHeight(40)
        self.test_again_button.clicked.connect(self.reset_speed_test_ui)
        self.button_stack.addWidget(self.go_button)
        self.button_stack.addWidget(self.test_again_button)
        main_layout.addWidget(self.button_stack)
        return tab

    def create_processes_tab(self):
        tab = QWidget();
        layout = QVBoxLayout(tab);
        self.add_title(layout, "Process Manager")
        self.process_table = QTableWidget();
        self.process_table.setColumnCount(4);
        self.process_table.setHorizontalHeaderLabels(["Process Name", "PID", "CPU %", "Memory (MB)"])
        self.process_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows);
        self.process_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);
        self.process_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.process_table)
        button_layout = QHBoxLayout();
        refresh_button = QPushButton("Refresh");
        refresh_button.clicked.connect(self.refresh_processes);
        kill_button = QPushButton("Kill Selected Process");
        kill_button.clicked.connect(self.kill_selected_process)
        button_layout.addWidget(refresh_button);
        button_layout.addWidget(kill_button);
        layout.addLayout(button_layout)
        self.refresh_processes()
        return tab

    def create_system_info_tab(self):
        tab = QWidget();
        layout = QVBoxLayout(tab);
        self.add_title(layout, "Hardware & Software Information")
        self.info_tree = QTreeWidget();
        self.info_tree.setHeaderLabels(["Property", "Value"]);
        self.info_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.info_tree);
        self.populate_system_info()
        self.load_sw_button = QPushButton("Load Installed Software (can be slow)");
        self.load_sw_button.clicked.connect(self.load_installed_software);
        layout.addWidget(self.load_sw_button)
        return tab

    def create_keyboard_tab(self):
        tab = QWidget();
        layout = QVBoxLayout(tab);
        self.add_title(layout, "Keyboard Tester")
        layout.addWidget(QLabel("Press any key. The corresponding key on the virtual keyboard will light up."))
        self.key_widgets = {}
        keyboard_layout = [['`', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 'Backspace'],
                           ['Tab', 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '[', ']', '\\'],
                           ['Caps Lock', 'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ';', "'", 'Enter'],
                           ['Shift', 'Z', 'X', 'C', 'V', 'B', 'N', 'M', ',', '.', '/', 'Shift_R'],
                           ['Ctrl', 'Win', 'Alt', 'Space', 'AltGr', 'Menu', 'Ctrl_R']]
        grid = QGridLayout();
        grid.setSpacing(2)
        key_style_sheet = "QPushButton { background-color: #404040; border: 1px solid #303030; font-weight: normal; }"
        for r_idx, row in enumerate(keyboard_layout):
            col_offset = 0
            for key in row:
                key_button = QPushButton(key.replace('_R', ''));
                key_button.setEnabled(False);
                key_button.setStyleSheet(key_style_sheet);
                key_button.setMinimumHeight(40)
                self.key_widgets[key.upper()] = key_button
                span = 2 if key in ['Backspace', 'Tab', 'Enter', 'Shift'] else 6 if key == 'Space' else 1
                grid.addWidget(key_button, r_idx, col_offset, 1, span);
                col_offset += span
        layout.addLayout(grid);
        layout.addStretch();
        return tab

    def create_mouse_tab(self):
        tab = QWidget();
        tab.setMouseTracking(True);
        layout = QVBoxLayout(tab)
        self.add_title(layout, "Mouse Tester");
        layout.addWidget(QLabel("Move the mouse, click buttons, and use the scroll wheel to test functionality."))
        grid = QGridLayout();
        grid.setSpacing(10)
        grid.addWidget(QLabel("Mouse Position (X, Y):"), 0, 0);
        self.mouse_pos_label = QLabel("0, 0");
        grid.addWidget(self.mouse_pos_label, 0, 1)
        grid.addWidget(QLabel("Button Clicks:"), 1, 0)
        self.left_click_label = self.create_status_label("Left Click");
        self.right_click_label = self.create_status_label("Right Click");
        self.middle_click_label = self.create_status_label("Middle Click")
        click_layout = QVBoxLayout();
        click_layout.addWidget(self.left_click_label);
        click_layout.addWidget(self.right_click_label);
        click_layout.addWidget(self.middle_click_label);
        grid.addLayout(click_layout, 1, 1)
        grid.addWidget(QLabel("Scroll Wheel:"), 2, 0);
        self.scroll_label = QLabel("Not Scrolled");
        grid.addWidget(self.scroll_label, 2, 1)
        layout.addLayout(grid);
        layout.addStretch();
        return tab

    def create_monitor_tab(self):
        tab = QWidget();
        layout = QVBoxLayout(tab);
        self.add_title(layout, "Monitor Pixel Tester")
        layout.addWidget(QLabel(
            "Click a button to fill the screen with a solid color.\nPress any key or click the screen to exit the test mode."))
        grid = QGridLayout()
        colors = {"Red": "#FF0000", "Green": "#00FF00", "Blue": "#0000FF", "Black": "#000000", "White": "#FFFFFF"}
        for i, (name, code) in enumerate(colors.items()):
            button = QPushButton(name);
            button.setStyleSheet(
                f"background-color: {code}; color: {'black' if name == 'White' else 'white'}; font-weight: bold;")
            button.clicked.connect(lambda _, c=code: self.show_color_screen(c));
            grid.addWidget(button, i // 3, i % 3)
        layout.addLayout(grid);
        layout.addStretch();
        return tab

    # --- Methods for Application Lifecycle and Tray Icon ---
    def init_tray_icon(self):
        self.icons = {
            STATE_ENABLED: self.style().standardIcon(QStyle.StandardPixmap.SP_DialogApplyButton),
            STATE_DISABLED: self.style().standardIcon(QStyle.StandardPixmap.SP_DialogCancelButton),
            STATE_READ_ONLY: self.style().standardIcon(QStyle.StandardPixmap.SP_MessageBoxWarning),
            STATE_WHITELIST_ACTIVE: self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon),
        }
        self.tray_icon = QSystemTrayIcon(self)
        self.update_tray_icon()

        tray_menu = QMenu()
        show_action = QAction("Show Dashboard", self)
        quit_action = QAction("Quit", self)
        show_action.triggered.connect(self.show_main_window)
        quit_action.triggered.connect(self.quit_application)
        tray_menu.addAction(show_action)
        tray_menu.addSeparator()
        tray_menu.addAction(quit_action)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.show()

        self.icon_update_timer = QTimer()
        self.icon_update_timer.timeout.connect(self.update_tray_icon)
        self.icon_update_timer.start(5000)

    def update_tray_icon(self):
        status = self.usb_manager.get_status()
        self.tray_icon.setIcon(self.icons.get(status, self.icons[STATE_DISABLED]))
        self.tray_icon.setToolTip(f"{APP_NAME}\nUSB Policy: {status.replace('_', ' ')}")
        if self.isVisible():
            self.usb_sentinel_tab.update_dashboard_ui()

    def show_main_window(self):
        """Shows the main window after password verification."""
        if self.isVisible():
            self.activateWindow()
            self.raise_()
            return

        dialog = PasswordDialog(self)
        if dialog.exec():
            entered_password = dialog.get_password()
            config = load_config()
            if hash_password(entered_password) == config.get("password_hash"):
                self.usb_sentinel_tab.update_dashboard_ui()
                center_and_maximize_window(self)
                self.show()
                self.activateWindow()
            else:
                QMessageBox.warning(None, "Access Denied", "Incorrect password.")
                self.logger.warning("Failed login attempt.")

    def quit_application(self):
        self.logger.info(f"{APP_NAME} shutting down.")
        if self.whitelist_monitor.isRunning():
            self.whitelist_monitor.stop()
            self.whitelist_monitor.quit()
            self.whitelist_monitor.wait(3000)
        QApplication.instance().quit()

    def closeEvent(self, event):
        """Overrides the close event to hide the window to the tray."""
        self.hide()
        event.ignore()
        self.tray_icon.showMessage(
            "Running in Background",
            f"{APP_NAME} is still active in the system tray.",
            QSystemTrayIcon.MessageIcon.Information,
            2000
        )

    # --- Functional Methods for IT Toolkit ---
    def _create_display_box(self, name, value):
        frame = QFrame()
        frame.setFrameShape(QFrame.Shape.StyledPanel)
        layout = QVBoxLayout(frame)
        name_label = QLabel(name)
        name_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        name_label.setStyleSheet("color: #AAAAAA; font-weight: normal;")
        value_label = QLabel(value)
        value_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        value_label.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        layout.addWidget(name_label)
        layout.addWidget(value_label)
        setattr(self, f"{name.lower()}_value_label", value_label)
        return frame

    def get_local_ip(self):
        try:
            import socket;
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM);
            s.settimeout(0.1);
            s.connect(("8.8.8.8", 80));
            ip = s.getsockname()[0];
            s.close();
            return ip
        except Exception:
            return "N/A"

    def update_dashboard(self):
        self.cpu_graph.add_data_point(psutil.cpu_percent());
        self.ram_graph.add_data_point(psutil.virtual_memory().percent)

    def run_graph_speed_test(self):
        self.button_stack.setCurrentWidget(self.test_again_button);
        self.test_again_button.setEnabled(False)
        self.reset_speed_test_ui(reset_button=False);
        self.speed_test_thread = SpeedTestThread()
        self.speed_test_thread.status_update.connect(self.network_status_label.setText);
        self.speed_test_thread.progress_update.connect(self.speed_graph.add_data_point)
        self.speed_test_thread.result_ready.connect(self.display_speed_results);
        self.speed_test_thread.error.connect(self.display_speed_error)
        self.speed_test_thread.finished.connect(lambda: self.test_again_button.setEnabled(True));
        self.speed_test_thread.start()

    def display_speed_results(self, results):
        self.ping_value_label.setText(f"{results.get('ping', 0):.2f} ms");
        self.download_value_label.setText(f"{results.get('download', 0) / 1e6:.2f} Mbps");
        self.upload_value_label.setText(f"{results.get('upload', 0) / 1e6:.2f} Mbps")
        self.network_status_label.setText(f"Test Complete. Server: {results.get('server', {}).get('name', 'N/A')}")

    def display_speed_error(self, error_msg):
        self.network_status_label.setText(f"<font color='red'>{error_msg}</font>");
        self.test_again_button.setEnabled(True)

    def reset_speed_test_ui(self, reset_button=True):
        self.speed_graph.reset(max_val=50, unit=" Mbps");
        self.ping_value_label.setText("--- ms");
        self.download_value_label.setText("--- Mbps");
        self.upload_value_label.setText("--- Mbps")
        self.network_status_label.setText("IDLE")
        if reset_button: self.button_stack.setCurrentWidget(self.go_button)

    def populate_system_info(self):
        self.info_tree.clear()

        def add_category(name, data):
            parent = QTreeWidgetItem(self.info_tree, [name])
            for key, value in data.items(): parent.addChild(QTreeWidgetItem([key, str(value)]))

        add_category("Operating System",
                     {"System": platform.system(), "Release": platform.release(), "Version": platform.version(),
                      "Architecture": platform.machine()})
        add_category("CPU", {"Model": platform.processor(), "Physical Cores": psutil.cpu_count(logical=False),
                             "Total Cores": psutil.cpu_count(logical=True),
                             "Max Frequency": f"{psutil.cpu_freq().max:.2f} Mhz"})
        mem = psutil.virtual_memory();
        add_category("Memory (RAM)",
                     {"Total": f"{mem.total / 1e9:.2f} GB", "Available": f"{mem.available / 1e9:.2f} GB",
                      "Used": f"{mem.used / 1e9:.2f} GB ({mem.percent}%)"})
        disk_item = QTreeWidgetItem(self.info_tree, ["Disk Storage"])
        disk_health_data = self.get_disk_health()
        for p in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(p.mountpoint);
                health_status = disk_health_data.get(p.device.rstrip('0123456789'), "N/A")
                part_item = QTreeWidgetItem(disk_item, [f"Partition: {p.device} ({p.mountpoint})"])
                part_item.addChildren([QTreeWidgetItem(["File System", p.fstype]),
                                       QTreeWidgetItem(["Total", f"{usage.total / 1e9:.2f} GB"]),
                                       QTreeWidgetItem(["Used", f"{usage.used / 1e9:.2f} GB ({usage.percent}%)"]),
                                       QTreeWidgetItem(["S.M.A.R.T. Status", health_status])])
            except PermissionError:
                continue

    def get_disk_health(self):
        health_data = {};
        system = platform.system()
        try:
            if system == "Windows":
                cmd = 'wmic diskdrive get DeviceID, Status'
                output = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.DEVNULL,
                                                 creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                for line in output.strip().split('\n')[1:]:
                    parts = line.split();
                    if len(parts) >= 2: health_data[parts[0]] = " ".join(parts[1:])
        except Exception:
            return {"Error": "Could not retrieve disk health."}
        return health_data

    def refresh_processes(self):
        self.process_table.setRowCount(0);
        processes = []
        for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_info']):
            try:
                processes.append(
                    (p.info['name'], p.info['pid'], p.info['cpu_percent'], p.info['memory_info'].rss / 1e6))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self.process_table.setRowCount(len(processes))
        for row, (name, pid, cpu, mem) in enumerate(processes):
            self.process_table.setItem(row, 0, QTableWidgetItem(name));
            self.process_table.setItem(row, 1, QTableWidgetItem(str(pid)))
            self.process_table.setItem(row, 2, QTableWidgetItem(f"{cpu:.1f}"));
            self.process_table.setItem(row, 3, QTableWidgetItem(f"{mem:.2f}"))
        self.process_table.sortItems(2, Qt.SortOrder.DescendingOrder)

    def kill_selected_process(self):
        selected_rows = self.process_table.selectionModel().selectedRows()
        if not selected_rows: QMessageBox.warning(self, "No Process Selected",
                                                  "Please select a process from the table to kill."); return
        pid = int(self.process_table.item(selected_rows[0].row(), 1).text());
        name = self.process_table.item(selected_rows[0].row(), 0).text()
        reply = QMessageBox.question(self, "Confirm Kill Process",
                                     f"Are you sure you want to terminate '{name}' (PID: {pid})?",
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                     QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            try:
                psutil.Process(pid).terminate();
                QMessageBox.information(self, "Success", f"Process '{name}' terminated.");
                self.refresh_processes()
            except psutil.NoSuchProcess:
                QMessageBox.critical(self, "Error", "Process no longer exists."); self.refresh_processes()
            except psutil.AccessDenied:
                QMessageBox.critical(self, "Access Denied", "You do not have permission to terminate this process.")

    def gather_report_data(self):
        report_data = {'report_generated_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        report_data['system'] = {"hostname": platform.node(), "os": f"{platform.system()} {platform.release()}",
                                 "architecture": platform.machine(), "local_ip": self.get_local_ip()}
        report_data['cpu'] = {"model": platform.processor(), "cores_physical": psutil.cpu_count(logical=False),
                              "cores_logical": psutil.cpu_count(logical=True)}
        mem = psutil.virtual_memory();
        report_data['ram'] = {"total_gb": f"{mem.total / 1e9:.2f}", "percent_used": mem.percent}
        report_data['disks'] = []
        disk_health = self.get_disk_health()
        for p in psutil.disk_partitions():
            try:
                report_data['disks'].append({"device": p.device, "mountpoint": p.mountpoint, "fstype": p.fstype,
                                             "total_gb": f"{psutil.disk_usage(p.mountpoint).total / 1e9:.2f}",
                                             "used_percent": psutil.disk_usage(p.mountpoint).percent,
                                             "smart_status": disk_health.get(p.device.rstrip('0123456789'), "N/A")})
            except Exception:
                continue
        report_data['network_test'] = {"ping_ms": self.ping_value_label.text(),
                                       "download_mbps": self.download_value_label.text(),
                                       "upload_mbps": self.upload_value_label.text()}
        return report_data

    def save_report_as_pdf(self):
        report_data = self.gather_report_data()
        file_path, _ = QFileDialog.getSaveFileName(self, "Save PDF Report",
                                                   f"IT_Report_{platform.node()}_{datetime.now():%Y%m%d}.pdf",
                                                   "PDF Files (*.pdf)")
        if not file_path: return
        try:
            doc = SimpleDocTemplate(file_path, rightMargin=inch / 2, leftMargin=inch / 2, topMargin=inch / 2,
                                    bottomMargin=inch / 2)
            story = [];
            styles = getSampleStyleSheet()
            styles.add(ParagraphStyle(name='ReportTitle', fontName='Helvetica-Bold', fontSize=18, spaceAfter=14,
                                      alignment=TA_CENTER, textColor=colors.darkblue))
            styles.add(ParagraphStyle(name='ReportSubTitle', fontName='Helvetica', fontSize=10, spaceAfter=20,
                                      alignment=TA_CENTER, textColor=colors.grey))
            styles.add(ParagraphStyle(name='SectionHeader', fontName='Helvetica-Bold', fontSize=12, spaceBefore=12,
                                      spaceAfter=6, textColor=colors.darkblue))
            styles.add(ParagraphStyle(name='Body', fontName='Helvetica', fontSize=10, leading=12))
            story.append(Paragraph("IT System Diagnostic Report", styles['ReportTitle']))
            story.append(Paragraph(
                f"Report for {report_data['system']['hostname']} generated on {report_data['report_generated_at']}",
                styles['ReportSubTitle']))
            story.append(Paragraph("System Overview", styles['SectionHeader']))
            story.append(Paragraph(f"<b>Operating System:</b> {report_data['system']['os']}", styles['Body']));
            story.append(Paragraph(f"<b>Architecture:</b> {report_data['system']['architecture']}", styles['Body']));
            story.append(Paragraph(f"<b>Local IP Address:</b> {report_data['system']['local_ip']}", styles['Body']))
            story.append(Spacer(1, 0.2 * inch))
            story.append(Paragraph("CPU & Memory", styles['SectionHeader']))
            story.append(Paragraph(f"<b>CPU Model:</b> {report_data['cpu']['model']}", styles['Body']));
            story.append(Paragraph(
                f"<b>Cores (Physical/Logical):</b> {report_data['cpu']['cores_physical']} / {report_data['cpu']['cores_logical']}",
                styles['Body']));
            story.append(Paragraph(f"<b>Total RAM:</b> {report_data['ram']['total_gb']} GB", styles['Body']))
            story.append(Spacer(1, 0.2 * inch))
            story.append(Paragraph("Network Test Results", styles['SectionHeader']))
            story.append(Paragraph(f"<b>Ping:</b> {report_data['network_test']['ping_ms']}", styles['Body']));
            story.append(
                Paragraph(f"<b>Download Speed:</b> {report_data['network_test']['download_mbps']}", styles['Body']));
            story.append(
                Paragraph(f"<b>Upload Speed:</b> {report_data['network_test']['upload_mbps']}", styles['Body']))
            story.append(Spacer(1, 0.2 * inch))
            story.append(Paragraph("Disk Storage & Health", styles['SectionHeader']))
            disk_data = [['Device', 'Mount', 'Total GB', 'Used %', 'S.M.A.R.T.']]
            for disk in report_data['disks']: disk_data.append(
                [disk['device'], disk['mountpoint'], disk['total_gb'], str(disk['used_percent']), disk['smart_status']])
            disk_table = Table(disk_data, colWidths=[1.5 * inch, 1.5 * inch, 1.0 * inch, 1.0 * inch, 1.5 * inch])
            disk_table.setStyle(TableStyle(
                [('BACKGROUND', (0, 0), (-1, 0), colors.lightblue), ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                 ('ALIGN', (0, 0), (-1, -1), 'CENTER'), ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                 ('BOTTOMPADDING', (0, 0), (-1, 0), 12), ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                 ('GRID', (0, 0), (-1, -1), 1, colors.black)]))
            story.append(disk_table)
            doc.build(story)
            QMessageBox.information(self, "Report Saved", f"PDF report successfully saved to:\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "PDF Creation Error", f"Could not generate or save the PDF report.\nError: {e}")

    def load_installed_software(self):
        self.load_sw_button.setEnabled(False);
        self.load_sw_button.setText("Loading...")
        found = self.info_tree.findItems("Installed Software", Qt.MatchFlag.MatchExactly | Qt.MatchFlag.MatchRecursive)
        if found: (found[0].parent() or self.info_tree.invisibleRootItem()).removeChild(found[0])
        self.sw_thread = SoftwareListThread();
        self.sw_thread.result_ready.connect(self.on_software_list_ready)
        self.sw_thread.finished.connect(lambda: (
        self.load_sw_button.setEnabled(True), self.load_sw_button.setText("Load Installed Software (can be slow)")));
        self.sw_thread.start()

    def on_software_list_ready(self, sw_list):
        sw_item = QTreeWidgetItem(self.info_tree, ["Installed Software"])
        if sw_list:
            for name, version in sorted(sw_list):
                QTreeWidgetItem(sw_item, [name, version])
        else:
            QTreeWidgetItem(sw_item, ["No software found or an error occurred."])
        self.info_tree.expandItem(sw_item)

    def keyPressEvent(self, event: QKeyEvent):
        if not event.isAutoRepeat(): self.update_key_style(event,
                                                           "background-color: #3F51B5; color: white;"); super().keyPressEvent(
            event)

    def keyReleaseEvent(self, event: QKeyEvent):
        if not event.isAutoRepeat(): self.update_key_style(event,
                                                           "background-color: #404040; color: white;"); super().keyReleaseEvent(
            event)

    def update_key_style(self, event, style):
        key_map = {Qt.Key.Key_Control: 'CTRL', Qt.Key.Key_Shift: 'SHIFT', Qt.Key.Key_Alt: 'ALT', Qt.Key.Key_Meta: 'WIN',
                   Qt.Key.Key_Space: 'SPACE', Qt.Key.Key_Return: 'ENTER', Qt.Key.Key_Enter: 'ENTER',
                   Qt.Key.Key_Backspace: 'BACKSPACE', Qt.Key.Key_Tab: 'TAB', Qt.Key.Key_CapsLock: 'CAPS LOCK',
                   Qt.Key.Key_AltGr: 'ALTGR', Qt.Key.Key_Menu: 'MENU'}
        key_name = key_map.get(event.key(), event.text().upper());
        if event.key() == Qt.Key.Key_Shift and event.nativeScanCode() == 54: key_name = "SHIFT_R"
        if event.key() == Qt.Key.Key_Control and (
                event.modifiers() & Qt.KeyboardModifier.ControlModifier and event.nativeScanCode() > 100): key_name = "CTRL_R"
        if key_name in self.key_widgets: self.key_widgets[key_name].setStyleSheet(style)

    def mouseMoveEvent(self, event):
        self.mouse_pos_label.setText(f"{int(event.position().x())}, {int(event.position().y())}")

    def mousePressEvent(self, event):
        style = "background-color: #3F51B5; padding: 5px; border-radius: 3px;"
        if event.button() == Qt.MouseButton.LeftButton:
            self.left_click_label.setStyleSheet(style)
        elif event.button() == Qt.MouseButton.RightButton:
            self.right_click_label.setStyleSheet(style)
        elif event.button() == Qt.MouseButton.MiddleButton:
            self.middle_click_label.setStyleSheet(style)

    def mouseReleaseEvent(self, event):
        style = "background-color: #383838; padding: 5px; border-radius: 3px;"
        for label in [self.left_click_label, self.right_click_label, self.middle_click_label]: label.setStyleSheet(
            style)

    def wheelEvent(self, event):
        self.scroll_label.setText("Scrolled UP" if event.angleDelta().y() > 0 else "Scrolled DOWN")

    def create_status_label(self, text):
        label = QLabel(text);
        label.setAlignment(Qt.AlignmentFlag.AlignCenter);
        label.setStyleSheet("background-color: #383838; padding: 5px; border-radius: 3px; border: 1px solid #505050;");
        return label

    def show_color_screen(self, color_code):
        self.color_test_window = QWidget();
        setattr(self.color_test_window, '_ignore_initial_click', True)
        self.color_test_window.setStyleSheet(f"background-color: {color_code};")
        self.color_test_window.setCursor(Qt.CursorShape.BlankCursor);
        self.color_test_window.setWindowState(Qt.WindowState.WindowFullScreen)
        self.color_test_window.mousePressEvent = self._handle_color_screen_click;
        self.color_test_window.keyPressEvent = lambda event: self.color_test_window.close()
        self.color_test_window.show()

    def _handle_color_screen_click(self, event):
        if getattr(self.color_test_window, '_ignore_initial_click', False):
            setattr(self.color_test_window, '_ignore_initial_click', False)
        else:
            self.color_test_window.close()


# --- Helper Functions ---
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def load_config():
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        default_config = {
            "password_hash": hash_password("admin"),
            "startup_state": STATE_DISABLED,
            "whitelist": []
        }
        save_config(default_config)
        return default_config


def save_config(config_data):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config_data, f, indent=4)


def setup_logging(gui_handler):
    logger = logging.getLogger()
    if logger.hasHandlers():
        logger.handlers.clear()
    logger.setLevel(logging.INFO)
    file_handler = logging.FileHandler(LOG_FILE, mode='a', encoding='utf-8')
    file_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)
    gui_handler.setFormatter(logging.Formatter('%(asctime)s: %(message)s'))
    logger.addHandler(gui_handler)
    return logger


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def center_and_maximize_window(window):
    """Maximizes the window and ensures it's on the primary screen."""
    try:
        screen = window.screen()
        if not screen:
            screen = QApplication.primaryScreen()

        screen_geometry = screen.availableGeometry()
        window.setGeometry(screen_geometry)
        window.showMaximized()
    except Exception as e:
        print(f"Could not center/maximize window: {e}")
        window.showMaximized()  # Fallback


# --- Main Application Entry Point ---
if __name__ == '__main__':
    if not is_admin():
        temp_app = QApplication(sys.argv)
        QMessageBox.critical(None, "Administrator Privileges Required",
                             "This application requires administrator privileges to function correctly.\n"
                             "Please right-click the executable and select 'Run as administrator'.")
        sys.exit(1)

    # Patch for collections.deque if needed
    try:
        import collections.abc

        collections.deque = collections.abc.deque
    except (ImportError, AttributeError):
        pass

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(STYLESHEET)

    # No login here. Just create the main window object.
    # The window is not shown by default.
    main_window = CombinedAppMainWindow()

    # Inform the user that the application has started in the background.
    main_window.tray_icon.showMessage(
        "Application Started",
        f"{APP_NAME} is running in the background.",
        QSystemTrayIcon.MessageIcon.Information,
        3000  # milliseconds
    )

    # Start the application event loop
    sys.exit(app.exec())