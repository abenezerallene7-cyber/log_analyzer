🛡️ Interactive Log Analyzer

Author: Abenezer Allene
Language: Python 3
Type: CLI Security Tool

📌 Overview

The Interactive Log Analyzer is a command-line tool designed to analyze system and application log files for potential security threats. It scans logs to identify failed authentication attempts, suspicious activity, and abnormal IP behavior, providing a quick and practical way to gain security insights.

This tool is built with a focus on simplicity, efficiency, and secure input handling, making it suitable for learning, basic threat detection, and log analysis practice.

🚀 Features
-Interactive CLI (continuous input until quit)
-Detection of failed login attempts using keyword patterns
-Identification of suspicious or abnormal log entries
-IP address extraction and frequency analysis
-Highlights the most active (potentially suspicious) IP
-Generates a structured analysis report
-Provides basic security recommendations
-Handles invalid input and file errors safely

▶️ Usage
Run the program:
   python3 log_analyzer.py


Then provide a log file path when prompted:
   /var/log/auth.log

Type "quit" to exit the program.

📊 Output

The analyzer generates a summarized report including:

-Total failed login attempts
-Suspicious log entries
-Top IP addresses by frequency
-Most active (suspicious) IP

🔍 Detection Logic
-Failed Logins
-Detected using keywords such as:
-failed password
-authentication failure
-access denied
-Suspicious Activity
-Identified using indicators like:
-error, attack, timeout, exploit, malicious
-IP Analysis
-Extracts IPv4 addresses using regex
-Counts occurrences using Counter
-Flags the most frequent IP as potentially suspicious

🔒 Security Considerations
-Input sanitization prevents unsafe characters (; & | $ \ "`)
-File size is limited (max 50MB) to avoid resource exhaustion
-Robust error handling:
-File not found
-Permission issues
-OS-level errors
-Safe file reading with encoding fallback (errors="ignore")

⚡ Performance
-Time Complexity: O(n) (single pass through the file)
-Memory Efficient: Processes logs line-by-line (streaming)

💡 Use Cases
-Cybersecurity learning and practice
-Log analysis training
-Basic intrusion detection scenarios
-CTF and blue team exercises

🛠️ Future Improvements
-Export reports (JSON / CSV)
-Real-time log monitoring
-IP validation using ipaddress
-Integration with threat intelligence APIs
-Configurable detection rules

📜 License

-This project is open-source and available for educational and personal use.
