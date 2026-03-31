#!/usr/bin/env python3
"""
Interactive Log Analyzer - By Abenezer Allene

Features:
- Prompt user to provide log file paths in a loop
- Analyze each uploaded log file immediately
- Detect failed login attempts
- Identify suspicious keywords
- Count IP addresses and highlight the most suspicious IP
- Provide security advice
- Exit when user types 'quit'
- Handles invalid or malicious user input securely
"""

import re
from collections import Counter
from typing import List
from pathlib import Path


class LogAnalyzer:
    def __init__(self, filepath: str):
    
        self.filepath = filepath
        self.failed_logins: List[str] = []
        self.suspicious_entries: List[str] = []
        self.ip_counter: Counter = Counter()

        #  words used for detect failure in the log
        self.failed_keywords = [
            "failed password",
            "failed login",
            "authentication failure",
            "invalid user",
            "login incorrect",
            "access denied",
            "permission denied"
        ]
        self.failed_keywords = [k.lower() for k in self.failed_keywords]
    
     #  words used for detect malicious activity in the log
        self.suspicious_keywords = [
            "error",
            "failed",
            "denied",
            "unauthorized",
            "refused",
            "timeout",
            "exploit",
            "attack",
            "malicious",
            "segmentation fault"
        ]
       
   # makes all the log file in lower case letter to compare with the keyword above 
        self.suspicious_keywords = [k.lower() for k in self.suspicious_keywords]
   # used for ip adress analysis
        self.ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

    def analyze(self) -> bool:
        """Read and analyze log file"""
        try:
            # Use Path to ensure proper path resolution (strict=True → throws error if file doesn't exist)
            path_obj = Path(self.filepath).resolve(strict=True)

            if not path_obj.is_file():
                print(f"[ERROR] Path is not a valid file: {self.filepath}")
                return False

            # Limit file size for safety and efficiency (e.g., max 50MB)
            if path_obj.stat().st_size > 50 * 1024 * 1024:
                print("[ERROR] File too large to analyze safely (>50MB)")
                return False

            with path_obj.open("r", encoding="utf-8", errors="ignore") as file:
                for line in file:
                    self.process_line(line.strip())
        # the next 11 lines of code used for handling exceptional in different ways 
        except FileNotFoundError:
            print(f"[ERROR] File not found: {self.filepath}")
            return False
        except PermissionError:
            print(f"[ERROR] Permission denied: {self.filepath}")
            return False
        except OSError as e:
            print(f"[ERROR] OS error: {e}")
            return False
        except Exception as e:
            print(f"[ERROR] Unexpected error: {e}")
            return False

        return True

    def process_line(self, line: str) -> None:
        """Analyze a single log line"""
        lower_line = line.lower()

        # Failed login detection
        if any(k in lower_line for k in self.failed_keywords):
            self.failed_logins.append(line)

        # Suspicious keyword detection
        if any(k in lower_line for k in self.suspicious_keywords):
            self.suspicious_entries.append(line)

        # Extract IPs
        ips = re.findall(self.ip_pattern, line)
        for ip in ips:
            self.ip_counter[ip] += 1

    def report(self) -> None:
        """Generate analysis report"""
        print("\n========== LOG ANALYSIS REPORT ==========\n")

        print(f"[+] Failed Login Attempts: {len(self.failed_logins)}")
        for entry in self.failed_logins[:5]:
            print(f"  - {entry}")

        print(f"\n[+] Suspicious Entries: {len(self.suspicious_entries)}")
        for entry in self.suspicious_entries[:5]:
            print(f"  - {entry}")

        print("\n[+] Top IP Addresses:")
        for ip, count in self.ip_counter.most_common(5):
            print(f"  - {ip}: {count} times")

        if self.ip_counter:
            ip, count = self.ip_counter.most_common(1)[0]
            print(f"\n[!] Most Suspicious IP: {ip} ({count} hits)")

        print("\n=========================================\n")

    def give_advice(self) -> None:
        """Provide security advice based on findings"""
        print("\n========== SECURITY ADVICE ==========\n")

        if len(self.failed_logins) > 10:
            print("[!] High number of failed logins → Possible brute-force attack.")
            print("    Recommendation: Enable account lockout & fail2ban.")

        if self.ip_counter:
            ip, count = self.ip_counter.most_common(1)[0]
            if count > 10:
                print(f"[!] IP {ip} is very active → Potential attacker.")
                print("    Recommendation: Block IP using firewall (iptables / ufw).")

        if len(self.suspicious_entries) > 20:
            print("[!] Many suspicious logs found → System may be under attack or misconfigured.")
            print("    Recommendation: Review logs & running services.")

        if not self.failed_logins and not self.suspicious_entries:
            print("[+] No major threats detected. Logs look clean.")

        print("\n=====================================\n")


def main():
    print("=== LOG ANALYZER ===")
    print("Type 'quit' at any time to exit.\n")

    while True:
        log_path = input("Enter log file path to analyze: ").strip()
        if not log_path:
            print("[ERROR] Empty input. Please enter a valid file path or 'quit'.")
            continue

        if log_path.lower() == "quit":
            print("Exiting Log Analyzer...")
            break

        # Prevent suspicious characters (basic sanitization to prevent our analyzer from hackers)
        if any(c in log_path for c in [';', '&', '|', '$', '`' , '"']):
            print("[ERROR] Invalid characters detected in input path.")
            continue

        analyzer = LogAnalyzer(log_path)
        if analyzer.analyze():
            analyzer.report()
            analyzer.give_advice()
        else:
            print("[ERROR] Could not analyze the file. Try again.")

        print("\n---------------------------------\n")


if __name__ == "__main__":
    main()