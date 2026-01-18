#!/usr/bin/env python3
"""
File Integrity Checker - SHA256 hashing for critical system files
"""

import hashlib
import os
from pathlib import Path

class IntegrityChecker:
    def __init__(self):
        self.known_hashes = {
            # These would be populated with known good hashes
            # In a real system, these would be stored securely
            '/bin/ls': 'placeholder_hash',
            '/bin/ps': 'placeholder_hash',
            '/bin/netstat': 'placeholder_hash',
            '/etc/passwd': 'placeholder_hash',
            '/etc/shadow': 'placeholder_hash'
        }

    def calculate_sha256(self, file_path):
        """Calculate SHA256 hash of a file"""
        try:
            with open(file_path, 'rb') as f:
                hash_sha256 = hashlib.sha256()
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_sha256.update(chunk)
                return hash_sha256.hexdigest()
        except Exception as e:
            return f"Error calculating hash: {str(e)}"

    def check_file(self, file_path):
        """Check integrity of a single file"""
        if not os.path.exists(file_path):
            return "File not found"

        current_hash = self.calculate_sha256(file_path)
        known_hash = self.known_hashes.get(file_path, "unknown")

        if known_hash == "unknown":
            return f"Unknown file - current hash: {current_hash}"

        if current_hash == known_hash:
            return "OK"
        else:
            return f"Modified - expected: {known_hash}, got: {current_hash}"

    def update_known_hash(self, file_path):
        """Update the known hash for a file (for baseline creation)"""
        if os.path.exists(file_path):
            current_hash = self.calculate_sha256(file_path)
            self.known_hashes[file_path] = current_hash
            return f"Updated hash for {file_path}: {current_hash}"
        else:
            return f"File {file_path} does not exist"

    def scan_directory(self, directory, recursive=False):
        """Scan all files in a directory for integrity"""
        results = {}
        path = Path(directory)

        if recursive:
            files = path.rglob('*')
        else:
            files = path.iterdir()

        for file_path in files:
            if file_path.is_file():
                results[str(file_path)] = self.check_file(str(file_path))

        return results

    def create_baseline(self, files_list):
        """Create baseline hashes for a list of files"""
        baseline = {}
        for file_path in files_list:
            if os.path.exists(file_path):
                baseline[file_path] = self.calculate_sha256(file_path)
            else:
                baseline[file_path] = "File not found"

        return baseline

if __name__ == "__main__":
    checker = IntegrityChecker()

    # Example usage
    test_files = ['/bin/ls', '/etc/passwd']
    for file_path in test_files:
        result = checker.check_file(file_path)
        print(f"{file_path}: {result}")
