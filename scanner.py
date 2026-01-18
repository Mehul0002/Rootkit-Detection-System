#!/usr/bin/env python3
"""
Rootkit Detection Scanner - User Space Component
Reads kernel module results and performs additional scans
"""

import os
import json
import hashlib
import subprocess
import psutil
from pathlib import Path
from datetime import datetime
from integrity_check import IntegrityChecker

class RootkitScanner:
    def __init__(self):
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "kernel_detections": {},
            "user_space_detections": {},
            "integrity_checks": {},
            "status": "Safe"
        }
        self.integrity_checker = IntegrityChecker()

    def read_kernel_results(self):
        """Read detection results from kernel module via /proc"""
        try:
            with open('/proc/rootkit_scan', 'r') as f:
                content = f.read()
                # Parse the kernel output (simplified parsing)
                self.results["kernel_detections"] = {
                    "raw_output": content,
                    "hidden_processes": self._parse_hidden_processes(content),
                    "syscall_hooks": self._parse_syscall_hooks(content),
                    "hidden_modules": self._parse_hidden_modules(content)
                }
        except FileNotFoundError:
            self.results["kernel_detections"] = {"error": "Kernel module not loaded"}
        except Exception as e:
            self.results["kernel_detections"] = {"error": str(e)}

    def _parse_hidden_processes(self, content):
        """Parse hidden processes from kernel output"""
        lines = content.split('\n')
        processes = []
        in_section = False
        for line in lines:
            if "Hidden Processes:" in line:
                in_section = True
                continue
            if in_section and line.strip() and not line.startswith("None") and not line.startswith("Scan"):
                if "PID:" in line:
                    processes.append(line.strip())
        return processes

    def _parse_syscall_hooks(self, content):
        """Parse syscall hooks from kernel output"""
        lines = content.split('\n')
        hooks = []
        in_section = False
        for line in lines:
            if "Syscall Table Hooks:" in line:
                in_section = True
                continue
            if in_section and "syscall hooked" in line:
                hooks.append(line.strip())
        return hooks

    def _parse_hidden_modules(self, content):
        """Parse hidden modules from kernel output"""
        lines = content.split('\n')
        modules = []
        in_section = False
        for line in lines:
            if "Hidden Kernel Modules:" in line:
                in_section = True
                continue
            if in_section and "Suspicious module:" in line:
                modules.append(line.strip())
        return modules

    def scan_hidden_files(self):
        """Scan for hidden files by comparing ls vs os.walk"""
        hidden_files = []
        try:
            # Get files via ls command
            result = subprocess.run(['ls', '-la', '/'], capture_output=True, text=True)
            ls_files = set()
            for line in result.stdout.split('\n'):
                if line.startswith('-') or line.startswith('d'):
                    parts = line.split()
                    if len(parts) >= 9:
                        filename = ' '.join(parts[8:])
                        if filename.startswith('.'):
                            ls_files.add(filename)

            # Get files via os.walk (limited to root for safety)
            walk_files = set()
            for root, dirs, files in os.walk('/'):
                for file in files + dirs:
                    if file.startswith('.'):
                        walk_files.add(file)
                break  # Only check root directory

            # Find discrepancies (simplified)
            hidden_files = list(walk_files - ls_files)

        except Exception as e:
            hidden_files = [f"Error scanning files: {str(e)}"]

        self.results["user_space_detections"]["hidden_files"] = hidden_files

    def compare_processes(self):
        """Compare kernel process list with ps aux"""
        kernel_processes = set()
        ps_processes = set()

        # Get processes from ps aux
        try:
            result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
            for line in result.stdout.split('\n')[1:]:  # Skip header
                parts = line.split()
                if len(parts) >= 2:
                    ps_processes.add(int(parts[1]))  # PID
        except Exception as e:
            ps_processes = set()

        # Get processes from kernel (simplified - would need to parse kernel output)
        # For now, just compare with psutil
        psutil_processes = set([p.pid for p in psutil.process_iter()])

        discrepancies = list(psutil_processes.symmetric_difference(ps_processes))
        self.results["user_space_detections"]["process_discrepancies"] = discrepancies

    def check_integrity(self):
        """Perform file integrity checks"""
        critical_files = [
            '/bin/ls',
            '/bin/ps',
            '/bin/netstat',
            '/etc/passwd',
            '/etc/shadow'
        ]

        integrity_results = {}
        for file_path in critical_files:
            if os.path.exists(file_path):
                result = self.integrity_checker.check_file(file_path)
                integrity_results[file_path] = result
            else:
                integrity_results[file_path] = "File not found"

        self.results["integrity_checks"] = integrity_results

    def determine_status(self):
        """Determine overall system status"""
        threats = 0

        # Check kernel detections
        kernel = self.results.get("kernel_detections", {})
        if kernel.get("hidden_processes"):
            threats += len(kernel["hidden_processes"])
        if kernel.get("syscall_hooks"):
            threats += len(kernel["syscall_hooks"])
        if kernel.get("hidden_modules"):
            threats += len(kernel["hidden_modules"])

        # Check user space detections
        user = self.results.get("user_space_detections", {})
        if user.get("hidden_files"):
            threats += len(user["hidden_files"])
        if user.get("process_discrepancies"):
            threats += len(user["process_discrepancies"])

        # Check integrity
        integrity = self.results.get("integrity_checks", {})
        for result in integrity.values():
            if result != "OK" and result != "File not found":
                threats += 1

        if threats == 0:
            self.results["status"] = "Safe"
        elif threats < 3:
            self.results["status"] = "Warning"
        else:
            self.results["status"] = "Infected"

    def scan(self):
        """Perform complete scan"""
        print("Starting rootkit scan...")

        self.read_kernel_results()
        print("Kernel results read")

        self.scan_hidden_files()
        print("Hidden files scan completed")

        self.compare_processes()
        print("Process comparison completed")

        self.check_integrity()
        print("Integrity check completed")

        self.determine_status()
        print(f"Scan completed. Status: {self.results['status']}")

        return self.results

    def to_json(self):
        """Return results as JSON string"""
        return json.dumps(self.results, indent=2)

if __name__ == "__main__":
    scanner = RootkitScanner()
    results = scanner.scan()
    print(scanner.to_json())
