from collections import defaultdict, deque
from datetime import datetime, timedelta
import math
from typing import Dict, Any, List, Optional

class ThreatDetector:
    def __init__(self):
        self.auth_attempts = defaultdict(list)
        self.firewall_blocks = defaultdict(list)
        self.port_scans = defaultdict(lambda: defaultdict(set))
        self.traffic_windows = defaultdict(lambda: deque())
        self.blacklisted_ips = set()

    def set_blacklisted_ips(self, ips: List[str]):
        self.blacklisted_ips = set(ips)

    def calculate_score_and_severity(self, matches: List[Dict[str, Any]]) -> tuple[int, str]:
        score = sum(match["points"] for match in matches)
        score = min(score, 100)

        if score <= 30:
            severity = "Low"
        elif score <= 60:
            severity = "Medium"
        elif score <= 80:
            severity = "High"
        else:
            severity = "Critical"

        return score, severity

    def analyze_log(self, parsed_log: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        src_ip = parsed_log.get("source_ip")
        if not src_ip:
            return None

        timestamp = parsed_log.get("timestamp", datetime.utcnow())
        event_type = parsed_log.get("event_type")
        parsed_data = parsed_log.get("parsed_data", {})
        matches = []

        if src_ip in self.blacklisted_ips:
            matches.append({
                "rule": "Blacklisted IP",
                "points": 50,
                "description": f"Connection detected from blacklisted IP {src_ip}"
            })

        if event_type == "failed_login":
            self.auth_attempts[src_ip].append(timestamp)
            self.auth_attempts[src_ip] = [
                t for t in self.auth_attempts[src_ip] if timestamp - t <= timedelta(minutes=1)
            ]
            if len(self.auth_attempts[src_ip]) >= 5:
                matches.append({
                    "rule": "Multiple Failed Logins",
                    "points": 30,
                    "description": f"Detected {len(self.auth_attempts[src_ip])} failed logins in 1 minute from {src_ip}"
                })

        if event_type == "firewall_block":
            self.firewall_blocks[src_ip].append(timestamp)
            self.firewall_blocks[src_ip] = [
                t for t in self.firewall_blocks[src_ip] if timestamp - t <= timedelta(minutes=5)
            ]
            if len(self.firewall_blocks[src_ip]) >= 3:
                matches.append({
                    "rule": "Repeated Firewall Blocks",
                    "points": 20,
                    "description": f"Multiple firewall blocks triggered from {src_ip}"
                })

        dst_port = parsed_data.get("dst_port")
        if dst_port:
            self.port_scans[src_ip][timestamp.minute].add(dst_port)
            if len(self.port_scans[src_ip][timestamp.minute]) >= 10:
                matches.append({
                    "rule": "Port Scanning Pattern",
                    "points": 40,
                    "description": f"Port scan detected from {src_ip} targeting {len(self.port_scans[src_ip][timestamp.minute])} unique ports"
                })

        if self._check_statistical_anomaly(src_ip, timestamp):
            matches.append({
                "rule": "Traffic Anomaly Detected",
                "points": 35,
                "description": f"Traffic volume spike for {src_ip} exceeds 3 standard deviations from baseline"
            })

        if not matches:
            return None

        score, severity = self.calculate_score_and_severity(matches)
        descriptions = " | ".join([m["description"] for m in matches])
        threat_type = matches[0]["rule"]

        return {
            "threat_type": threat_type,
            "threat_score": score,
            "severity": severity,
            "description": descriptions
        }

    def _check_statistical_anomaly(self, src_ip: str, timestamp: datetime) -> bool:
        window = self.traffic_windows[src_ip]
        window.append(timestamp)
        
        cutoff = timestamp - timedelta(minutes=10)
        while window and window[0] < cutoff:
            window.popleft()

        intervals = [10, 30, 60]
        now = timestamp
        bucket_counts = []
        
        for i in range(len(intervals) - 1):
            t_start = now - timedelta(seconds=intervals[i+1])
            t_end = now - timedelta(seconds=intervals[i])
            count = sum(1 for t in window if t_start <= t < t_end)
            bucket_counts.append(count)

        if len(bucket_counts) < 2:
            return False

        mean = sum(bucket_counts) / len(bucket_counts)
        variance = sum((x - mean) ** 2 for x in bucket_counts) / len(bucket_counts)
        std_dev = math.sqrt(variance)

        current_count = sum(1 for t in window if t >= now - timedelta(seconds=10))

        if std_dev > 0 and (current_count - mean) > (3 * std_dev):
            return True
        return False

detector = ThreatDetector()