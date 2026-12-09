# Author: Gabriel Santos | FAU ID: santosg2022 (santosg2022@fau.edu)
"""LogSentinel MCP server.

A Model Context Protocol (MCP) server exposing defensive threat-intelligence
tools. An LLM agent connects to this server and calls these tools to triage
SSH authentication logs, assess the reputation of attacking IP addresses, and
recommend firewall rules to block them.

API keys are loaded from a local .env file and are never hard-coded here.
"""

import json
import os
import re
from collections import Counter

import requests
from dotenv import load_dotenv
from fastmcp import FastMCP

# Load API keys from the .env file that sits next to this script.
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

# The MCP server instance; its name is shown to the connecting agent.
mcp = FastMCP("LogSentinel")

# AbuseIPDB "check" endpoint and API key (loaded from .env, never hard-coded).
_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Matches the source IPv4 address in an OpenSSH "Failed password" log line.
_FAILED_LOGIN = re.compile(
    r"Failed password.*?from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_failed_logins(log_text: str) -> Counter:
    """Count failed SSH login attempts per source IP in raw log text.

    Args:
        log_text: The full contents of an OpenSSH auth log.

    Returns:
        A Counter mapping each source IP address to its number of failed
        login attempts.
    """
    counts: Counter = Counter()
    for line in log_text.splitlines():
        match = _FAILED_LOGIN.search(line)
        if match:
            counts[match.group("ip")] += 1
    return counts


def query_abuseipdb(ip_address: str) -> dict:
    """Query AbuseIPDB for an IP address and return a summary dictionary.

    Args:
        ip_address: The IP address to look up.

    Returns:
        A dictionary summarizing the IP's reputation (abuse confidence score,
        report count, country, ISP, etc.), or a dict with an "error" key if
        the API key is missing or the request fails.
    """
    if not ABUSEIPDB_API_KEY:
        return {"error": "ABUSEIPDB_API_KEY is not set in .env"}

    try:
        response = requests.get(
            _ABUSEIPDB_URL,
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip_address, "maxAgeInDays": 365},
            timeout=30,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return {"error": f"AbuseIPDB request failed: {exc}"}

    data = response.json().get("data", {})
    return {
        "ip_address": data.get("ipAddress"),
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usage_type": data.get("usageType"),
        "last_reported_at": data.get("lastReportedAt"),
    }


def build_firewall_rules(ip_addresses: list) -> list:
    """Build iptables DROP rule records for a list of IP addresses.

    Args:
        ip_addresses: The IP addresses to block.

    Returns:
        A list of dicts, each pairing an IP with its recommended iptables
        command to drop all inbound traffic from that address.
    """
    return [
        {"ip": ip, "iptables_rule": f"sudo iptables -A INPUT -s {ip} -j DROP"}
        for ip in ip_addresses
    ]


@mcp.tool()
def analyze_auth_log(log_path: str) -> str:
    """Scan an SSH auth log and rank the IPs with the most failed logins.

    Identifies potential brute-force activity by reading the log file at
    log_path and counting failed authentication attempts per source IP.

    Args:
        log_path: Path to an OpenSSH authentication log file.

    Returns:
        A JSON string with the total number of failed attempts and a list of
        offending IPs sorted from most to fewest attempts. On error, a JSON
        object with an "error" field is returned instead.
    """
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as handle:
            log_text = handle.read()
    except OSError as exc:
        return json.dumps({"error": f"Could not read log file: {exc}"})

    counts = parse_failed_logins(log_text)
    offenders = [
        {"ip": ip, "failed_attempts": attempts}
        for ip, attempts in counts.most_common()
    ]
    return json.dumps(
        {
            "total_failed_attempts": sum(counts.values()),
            "unique_source_ips": len(counts),
            "offenders": offenders,
        },
        indent=2,
    )


@mcp.tool()
def check_ip_reputation(ip_address: str) -> str:
    """Look up an IP address in AbuseIPDB and return its reputation as JSON.

    Helps decide whether an attacking IP seen in the logs is a known bad
    actor by reporting its community abuse score and related metadata.

    Args:
        ip_address: The IPv4 or IPv6 address to look up.

    Returns:
        A JSON string with the IP's abuse confidence score (0-100), total
        reports, country, ISP, domain, usage type, and last-reported time.
    """
    return json.dumps(query_abuseipdb(ip_address), indent=2)


@mcp.tool()
def recommend_firewall_rules(ip_addresses: list[str]) -> str:
    """Generate iptables DROP rules to block a list of malicious IPs.

    Produces, but does not execute, firewall commands that a defender can
    review and apply to block the given source IPs at the network layer.

    Args:
        ip_addresses: A list of IPv4 addresses to block.

    Returns:
        A JSON string with a recommended iptables DROP command for each IP.
        The rules are advisory only and are never run by this tool.
    """
    return json.dumps(
        {
            "note": "Recommended rules only - review before applying. Not executed.",
            "rules": build_firewall_rules(ip_addresses),
        },
        indent=2,
    )


if __name__ == "__main__":
    # Run as an MCP server over stdio so an MCP client can launch and call it.
    mcp.run(transport="stdio")
