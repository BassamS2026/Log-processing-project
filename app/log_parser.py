import re
from datetime import datetime
from typing import Dict, Any

class LogParser:
    PFSENSE_PATTERN = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+filterlog\[\d+\]:\s+.*?,(?P<action>block|pass),.*?,(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3}),(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3}),(?P<src_port>\d+),(?P<dst_port>\d+)'
    )
    
    AUTH_PATTERN = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<status>Failed|Accepted)\s+password\s+for\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})'
    )
    
    NETWORK_PATTERN = re.compile(
        r'^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+SRC=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+DST=(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\s+DPT=(?P<dst_port>\d+)\s+EVENT=(?P<event_type>\S+)'
    )

    @classmethod
    def parse(cls, raw_log: str, log_format: str = "auto") -> Dict[str, Any]:
        if log_format == "pfsense" or "filterlog" in raw_log:
            return cls._parse_pfsense(raw_log)
        elif log_format == "auth" or "sshd" in raw_log:
            return cls._parse_auth(raw_log)
        elif log_format == "network" or "SRC=" in raw_log:
            return cls._parse_network(raw_log)
        else:
            return cls._parse_custom(raw_log)

    @classmethod
    def _parse_pfsense(cls, log: str) -> Dict[str, Any]:
        match = cls.PFSENSE_PATTERN.search(log)
        if match:
            data = match.groupdict()
            return {
                "timestamp": cls._parse_date(data["timestamp"]),
                "source_ip": data["src_ip"],
                "destination_ip": data["dst_ip"],
                "event_type": "firewall_block" if data["action"] == "block" else "firewall_pass",
                "severity": "Medium" if data["action"] == "block" else "Low",
                "raw_message": log,
                "parsed_data": {"action": data["action"], "src_port": data["src_port"], "dst_port": data["dst_port"], "rule_number": "100"}
            }
        return cls._fallback_parse(log, "pfsense")

    @classmethod
    def _parse_auth(cls, log: str) -> Dict[str, Any]:
        match = cls.AUTH_PATTERN.search(log)
        if match:
            data = match.groupdict()
            is_failed = data["status"] == "Failed"
            return {
                "timestamp": cls._parse_date(data["timestamp"]),
                "source_ip": data["src_ip"],
                "destination_ip": None,
                "event_type": "failed_login" if is_failed else "successful_login",
                "severity": "High" if is_failed else "Low",
                "raw_message": log,
                "parsed_data": {"user": data["user"], "status": data["status"]}
            }
        return cls._fallback_parse(log, "auth")

    @classmethod
    def _parse_network(cls, log: str) -> Dict[str, Any]:
        match = cls.NETWORK_PATTERN.search(log)
        if match:
            data = match.groupdict()
            return {
                "timestamp": cls._parse_iso_date(data["timestamp"]),
                "source_ip": data["src_ip"],
                "destination_ip": data["dst_ip"],
                "event_type": data["event_type"].lower(),
                "severity": "Low",
                "raw_message": log,
                "parsed_data": {"dst_port": data["dst_port"]}
            }
        return cls._fallback_parse(log, "network")

    @classmethod
    def _parse_custom(cls, log: str) -> Dict[str, Any]:
        parts = log.split("|")
        if len(parts) >= 5:
            return {
                "timestamp": cls._parse_iso_date(parts[0].strip()),
                "source_ip": parts[1].strip(),
                "destination_ip": parts[2].strip(),
                "event_type": parts[3].strip().lower(),
                "severity": parts[4].strip(),
                "raw_message": log,
                "parsed_data": {}
            }
        return cls._fallback_parse(log, "custom")

    @staticmethod
    def _parse_date(date_str: str) -> datetime:
        try:
            dt = datetime.strptime(date_str, "%b %d %H:%M:%S")
            return dt.replace(year=datetime.utcnow().year)
        except ValueError:
            return datetime.utcnow()

    @staticmethod
    def _parse_iso_date(date_str: str) -> datetime:
        try:
            return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        except ValueError:
            return datetime.utcnow()

    @staticmethod
    def _fallback_parse(log: str, format_type: str) -> Dict[str, Any]:
        return {
            "timestamp": datetime.utcnow(),
            "source_ip": None,
            "destination_ip": None,
            "event_type": f"unknown_{format_type}",
            "severity": "Low",
            "raw_message": log,
            "parsed_data": {}
        }