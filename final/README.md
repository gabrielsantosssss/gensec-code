# LogSentinel

LogSentinel is a defensive Security Operations Center (SOC) agent. It uses a
custom Model Context Protocol (MCP) server together with a fast-agent MCP
client and a Gemini LLM to triage SSH authentication logs, assess the
reputation of attacking IP addresses, and recommend firewall rules to block
brute-force sources.

This project was built for the course final project to demonstrate building
custom MCP servers, MCP clients, and agentic orchestration for a defensive
threat-intelligence task.

## Architecture

- `logsentinel_server.py` - an MCP server exposing three defensive tools.
- `app.py` - a fast-agent MCP client that connects to the server and lets an
  LLM orchestrate the tools through natural-language requests.
- `fastagent.config.yaml` - fast-agent configuration (MCP server + Vertex AI).
- `sample_auth.log` - a sample OpenSSH auth log used for demonstration.

## Tools

1. **analyze_auth_log** - parses an OpenSSH auth log, counts failed SSH login
   attempts per source IP, and ranks the most active attackers.
2. **check_ip_reputation** - looks an IP up in AbuseIPDB and returns its abuse
   confidence score, report count, country, ISP, and other metadata.
3. **recommend_firewall_rules** - generates (but never executes) iptables DROP
   rules to block a list of malicious IPs.

The LLM agent chains these together: analyze the log, check the top offenders'
reputation, and recommend blocks.

## Setup

1. Create and activate a virtual environment, then install dependencies:

2. Create a `.env` file in this directory with your AbuseIPDB key (it is
   gitignored and never committed):

3. Authenticate to Google Cloud for Vertex AI (used for the Gemini model):

The project and location are configured in `fastagent.config.yaml`.

## Usage

Then enter a request such as:

## Capabilities

- Detects SSH brute-force activity from raw auth logs.
- Enriches attacker IPs with live AbuseIPDB threat intelligence.
- Produces reviewable firewall remediation and hardening advice.
- Orchestrates all three tools automatically from one natural-language request.

## Limitations

- AbuseIPDB confidence scores decay over time, so a historically notorious IP
  with no recent reports can show a low current score.
- The free AbuseIPDB tier is rate limited (1,000 checks/day).
- Firewall rules are recommendations only; the agent never modifies the system.
- The log parser targets the OpenSSH "Failed password" format and would need
  extension for other services or log formats.

## Security

- API keys are loaded from a local `.env` file and are never hard-coded in the
  source. `.env` and the virtual environment are excluded via `.gitignore`.
