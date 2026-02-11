#!/usr/bin/env python3
"""Disk encryption agent verify with CLI/API/scrape collectors and daily scheduling."""

import argparse
import base64
import copy
import datetime
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

try:
    import paramiko
except ImportError:  # pragma: no cover - runtime dependency check.
    paramiko = None

try:
    import yaml
except ImportError:  # pragma: no cover - runtime dependency check.
    yaml = None

DEFAULT_CONFIG_PATH = "cluster_config.yaml"
DEFAULT_REPORT_DIR = "/opt/logs"
DEFAULT_DEVICE_SCAN_COMMAND = "lsblk -J -b -o NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,UUID,MODEL,SERIAL"
DEVICE_STATE_FILE = "device_state.json"
ENV_PATTERN = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")


def utc_iso_now() -> str:
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def truncate_text(value: str, limit: int = 4000) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "\n...<truncated>"


def resolve_env(value: Any) -> Any:
    if isinstance(value, str):
        match = ENV_PATTERN.match(value.strip())
        if match:
            return os.getenv(match.group(1), "")
        return value
    if isinstance(value, list):
        return [resolve_env(item) for item in value]
    if isinstance(value, dict):
        return {key: resolve_env(item) for key, item in value.items()}
    return value


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def safe_json_loads(raw: str) -> Optional[Any]:
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None


def json_path_get(data: Any, path: str) -> Optional[Any]:
    if not path:
        return None

    token_pattern = re.compile(r"^([^\[\]]+)(?:\[(\d+)\])?$")
    current = data
    for token in path.split("."):
        match = token_pattern.match(token)
        if not match:
            return None

        key = match.group(1)
        index = match.group(2)

        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]

        if index is not None:
            if not isinstance(current, list):
                return None
            idx = int(index)
            if idx >= len(current):
                return None
            current = current[idx]

    return current


def evaluate_status(
    output: str,
    expect_match: Optional[str] = None,
    fail_match: Optional[str] = None,
    expect_regex: Optional[str] = None,
    fail_regex: Optional[str] = None,
) -> str:
    normalized = output or ""

    if fail_regex and re.search(fail_regex, normalized, flags=re.IGNORECASE | re.MULTILINE):
        return "fail"
    if fail_match and fail_match.lower() in normalized.lower():
        return "fail"

    if expect_regex:
        return "ok" if re.search(expect_regex, normalized, flags=re.IGNORECASE | re.MULTILINE) else "unknown"
    if expect_match:
        return "ok" if expect_match.lower() in normalized.lower() else "unknown"

    return "unknown"


def expand_ip_range(ip_range: str) -> List[str]:
    if "-" in ip_range:
        start_str, end_str = [part.strip() for part in ip_range.split("-", 1)]
        start_ip = ipaddress.ip_address(start_str)
        end_ip = ipaddress.ip_address(end_str)

        if start_ip.version != end_ip.version:
            raise ValueError("IP range start and end must be same IP version")
        if int(end_ip) < int(start_ip):
            raise ValueError("IP range end must be >= start")

        return [str(ipaddress.ip_address(value)) for value in range(int(start_ip), int(end_ip) + 1)]

    network = ipaddress.ip_network(ip_range, strict=False)
    if network.num_addresses == 1:
        return [str(network.network_address)]
    return [str(ip) for ip in network.hosts()]


class SSHClientRunner:
    def __init__(self, node: Dict[str, Any], connection_timeout: int = 20):
        self.node = node
        self.connection_timeout = connection_timeout
        self.client: Optional[paramiko.SSHClient] = None

    def connect(self) -> None:
        if paramiko is None:
            raise RuntimeError("paramiko is required for SSH checks. Install with: pip install paramiko")

        key = None
        identity_file = self.node.get("identity_file")
        if identity_file:
            key = paramiko.RSAKey.from_private_key_file(identity_file)

        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(
            hostname=self.node["host"],
            port=int(self.node.get("port", 22)),
            username=self.node.get("user"),
            password=self.node.get("password") or None,
            pkey=key,
            timeout=self.connection_timeout,
            banner_timeout=self.connection_timeout,
            auth_timeout=self.connection_timeout,
            look_for_keys=False,
            allow_agent=False,
        )

    def run_command(self, command: str, timeout: int = 60) -> Tuple[str, str]:
        if not self.client:
            raise RuntimeError("SSH client not connected")

        stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
        del stdin
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        return out, err

    def close(self) -> None:
        if self.client:
            self.client.close()


class HTTPCollectorClient:
    def __init__(self, verify_ssl: bool = True):
        self.verify_ssl = verify_ssl
        self.cookies = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if not self.verify_ssl:
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))  # nosec B323
        self.opener = urllib.request.build_opener(*handlers)
        self.auth_headers: Dict[str, str] = {}

    def _build_auth_headers(self, auth_cfg: Dict[str, Any]) -> Dict[str, str]:
        auth_type = str(auth_cfg.get("type", "")).lower()
        if auth_type == "basic":
            username = str(auth_cfg.get("username", ""))
            password = str(auth_cfg.get("password", ""))
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
            return {"Authorization": f"Basic {token}"}
        if auth_type == "bearer":
            token = str(auth_cfg.get("token", ""))
            return {"Authorization": f"Bearer {token}"} if token else {}
        return {}

    def request(self, request_cfg: Dict[str, Any]) -> Dict[str, Any]:
        method = str(request_cfg.get("method", "GET")).upper()
        url = request_cfg.get("url")
        if not url:
            raise ValueError("Request config must include 'url'")

        params = request_cfg.get("params")
        if params:
            encoded = urllib.parse.urlencode(params, doseq=True)
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{encoded}"

        headers = {}
        headers.update(request_cfg.get("headers", {}))
        headers.update(self.auth_headers)

        auth_cfg = request_cfg.get("auth")
        if isinstance(auth_cfg, dict):
            headers.update(self._build_auth_headers(auth_cfg))

        payload = request_cfg.get("payload")
        data = None
        if payload is not None and method in {"POST", "PUT", "PATCH", "DELETE"}:
            if isinstance(payload, (dict, list)):
                data = json.dumps(payload).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
            elif isinstance(payload, str):
                data = payload.encode("utf-8")
            elif isinstance(payload, bytes):
                data = payload

        timeout = int(request_cfg.get("timeout", 20))
        req = urllib.request.Request(url=url, method=method, headers=headers, data=data)

        try:
            with self.opener.open(req, timeout=timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
                status_code = response.getcode()
        except urllib.error.HTTPError as http_err:
            body = http_err.read().decode("utf-8", errors="replace")
            status_code = http_err.code
        except Exception as exc:
            return {
                "status_code": 0,
                "body": "",
                "json": None,
                "error": str(exc),
                "url": url,
                "method": method,
            }

        return {
            "status_code": status_code,
            "body": body,
            "json": safe_json_loads(body),
            "error": "",
            "url": url,
            "method": method,
        }

    def apply_login(self, login_cfg: Dict[str, Any]) -> Optional[str]:
        result = self.request(login_cfg)
        if result["error"]:
            return result["error"]

        if result["status_code"] >= 400:
            return f"Login failed with HTTP {result['status_code']}"

        token_path = login_cfg.get("token_json_path")
        token_regex = login_cfg.get("token_regex")

        token = None
        if token_path and result["json"] is not None:
            token = json_path_get(result["json"], token_path)
        elif token_regex:
            match = re.search(token_regex, result["body"], flags=re.MULTILINE)
            if match:
                token = match.group(1) if match.groups() else match.group(0)

        if token:
            header_name = str(login_cfg.get("token_header", "Authorization"))
            token_prefix = str(login_cfg.get("token_prefix", "Bearer "))
            self.auth_headers[header_name] = f"{token_prefix}{token}"

        return None


def load_config(path: str) -> Dict[str, Any]:
    if yaml is None:
        raise RuntimeError("PyYAML is required to read config files. Install with: pip install pyyaml")

    with open(path, "r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    return resolve_env(raw)


def normalize_node(
    node: Dict[str, Any],
    defaults: Dict[str, Any],
    system_types: Dict[str, Any],
    cluster_name: Optional[str] = None,
    index: int = 0,
) -> Dict[str, Any]:
    working = deep_merge(defaults, node)

    system_type = str(working.get("system_type") or working.get("os") or "").lower().strip()
    if system_type and system_type in system_types:
        working = deep_merge(deep_merge(defaults, system_types[system_type]), node)
        working["system_type"] = system_type
    elif system_type:
        working["system_type"] = system_type

    if not working.get("name"):
        host = working.get("host", f"node-{index}")
        working["name"] = f"{working.get('system_type', 'system')}-{host}"

    if cluster_name:
        working["cluster"] = cluster_name

    if "collectors" not in working:
        working["collectors"] = {}

    if "checks" in working and "cli" not in working["collectors"]:
        commands = []
        for category, checks in (working.get("checks") or {}).items():
            for check in checks or []:
                cmd_check = copy.deepcopy(check)
                cmd_check.setdefault("category", category)
                commands.append(cmd_check)
        if commands:
            working["collectors"]["cli"] = {"enabled": True, "commands": commands}

    if "device_scan" not in working:
        working["device_scan"] = {"enabled": True, "command": DEFAULT_DEVICE_SCAN_COMMAND}

    return working


def build_nodes(conf: Dict[str, Any], ip_range: Optional[str], system_type: Optional[str]) -> List[Dict[str, Any]]:
    defaults = conf.get("defaults", {})
    system_types = conf.get("system_types", {})

    if ip_range:
        if not system_type:
            raise ValueError("--system-type is required when using --ip-range")
        if system_type not in system_types:
            raise ValueError(f"Unsupported system_type '{system_type}'")

        template = deep_merge(defaults, system_types[system_type])
        nodes = []
        for ip in expand_ip_range(ip_range):
            node_cfg = deep_merge(template, {"host": ip, "system_type": system_type, "name": f"{system_type}-{ip}"})
            nodes.append(normalize_node(node_cfg, defaults, system_types))
        return nodes

    nodes: List[Dict[str, Any]] = []

    for idx, node in enumerate(conf.get("nodes", [])):
        nodes.append(normalize_node(node, defaults, system_types, index=idx))

    for cluster in conf.get("clusters", []):
        cluster_name = cluster.get("name", "cluster")
        cluster_defaults = deep_merge(defaults, cluster.get("defaults", {}))
        for idx, node in enumerate(cluster.get("systems", [])):
            node_cfg = normalize_node(node, cluster_defaults, system_types, cluster_name=cluster_name, index=idx)
            nodes.append(node_cfg)

    return nodes


def flatten_lsblk_devices(blockdevices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    flattened: List[Dict[str, Any]] = []

    def _walk(device: Dict[str, Any], parent: Optional[str] = None) -> None:
        entry = {
            "name": device.get("name"),
            "kname": device.get("kname") or device.get("name"),
            "type": device.get("type"),
            "size": device.get("size"),
            "fstype": device.get("fstype"),
            "mountpoint": device.get("mountpoint"),
            "uuid": device.get("uuid"),
            "model": device.get("model"),
            "serial": device.get("serial"),
            "parent": parent,
        }
        flattened.append(entry)

        for child in device.get("children", []) or []:
            _walk(child, parent=entry["kname"])

    for device in blockdevices:
        _walk(device)

    return flattened


def device_fingerprint(devices: List[Dict[str, Any]]) -> str:
    payload = json.dumps(devices, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compare_devices(previous: Optional[List[Dict[str, Any]]], current: List[Dict[str, Any]]) -> Dict[str, Any]:
    if previous is None:
        return {
            "status": "baseline",
            "new": current,
            "removed": [],
            "changed": [],
        }

    prev_map = {(d.get("kname") or d.get("name")): d for d in previous}
    curr_map = {(d.get("kname") or d.get("name")): d for d in current}

    prev_keys = set(prev_map.keys())
    curr_keys = set(curr_map.keys())

    new_devices = [curr_map[key] for key in sorted(curr_keys - prev_keys)]
    removed_devices = [prev_map[key] for key in sorted(prev_keys - curr_keys)]

    changed_devices = []
    for key in sorted(prev_keys & curr_keys):
        if prev_map[key] != curr_map[key]:
            changed_devices.append(
                {
                    "device": key,
                    "before": prev_map[key],
                    "after": curr_map[key],
                }
            )

    if new_devices or removed_devices or changed_devices:
        status = "changed"
    else:
        status = "unchanged"

    return {
        "status": status,
        "new": new_devices,
        "removed": removed_devices,
        "changed": changed_devices,
    }


def run_cli_collector(
    node: Dict[str, Any],
    runner: SSHClientRunner,
    command_timeout: int,
) -> List[Dict[str, Any]]:
    cli_cfg = node.get("collectors", {}).get("cli", {})
    if not cli_cfg or not cli_cfg.get("enabled", True):
        return []

    commands = cli_cfg.get("commands", [])
    results = []
    for check in commands:
        name = check.get("name", "unnamed")
        command = check.get("command")
        if not command:
            results.append(
                {
                    "source": "cli",
                    "name": name,
                    "status": "error",
                    "error": "Missing command",
                }
            )
            continue

        try:
            out, err = runner.run_command(command, timeout=int(check.get("timeout", command_timeout)))
            merged = "\n".join(part for part in [out, err] if part)
            status = evaluate_status(
                merged,
                expect_match=check.get("expect_match"),
                fail_match=check.get("fail_match"),
                expect_regex=check.get("expect_regex"),
                fail_regex=check.get("fail_regex"),
            )
            results.append(
                {
                    "source": "cli",
                    "category": check.get("category", "cli"),
                    "name": name,
                    "command": command,
                    "status": status,
                    "output": truncate_text(out),
                    "error": truncate_text(err),
                }
            )
        except Exception as exc:
            results.append(
                {
                    "source": "cli",
                    "category": check.get("category", "cli"),
                    "name": name,
                    "command": command,
                    "status": "error",
                    "output": "",
                    "error": str(exc),
                }
            )

    return results


def run_api_collector(node: Dict[str, Any]) -> List[Dict[str, Any]]:
    api_cfg = node.get("collectors", {}).get("api", {})
    if not api_cfg or not api_cfg.get("enabled", False):
        return []

    client = HTTPCollectorClient(verify_ssl=bool(api_cfg.get("verify_ssl", True)))

    login_cfg = api_cfg.get("login")
    if isinstance(login_cfg, dict):
        login_error = client.apply_login(login_cfg)
        if login_error:
            return [
                {
                    "source": "api",
                    "name": "api_login",
                    "status": "error",
                    "error": login_error,
                }
            ]

    results = []
    for endpoint in api_cfg.get("endpoints", []):
        endpoint_name = endpoint.get("name", endpoint.get("url", "api_endpoint"))
        response = client.request(endpoint)

        body = response.get("body", "")
        status = "error" if response.get("error") else evaluate_status(
            body,
            expect_match=endpoint.get("expect_match"),
            fail_match=endpoint.get("fail_match"),
            expect_regex=endpoint.get("expect_regex"),
            fail_regex=endpoint.get("fail_regex"),
        )

        expected_status = endpoint.get("status_codes")
        if expected_status and response.get("status_code") not in expected_status:
            status = "fail"

        results.append(
            {
                "source": "api",
                "name": endpoint_name,
                "method": response.get("method"),
                "url": response.get("url"),
                "http_status": response.get("status_code"),
                "status": status,
                "output": truncate_text(body),
                "error": response.get("error", ""),
            }
        )

    return results


def run_scrape_collector(node: Dict[str, Any]) -> List[Dict[str, Any]]:
    scrape_cfg = node.get("collectors", {}).get("scrape", {})
    if not scrape_cfg or not scrape_cfg.get("enabled", False):
        return []

    client = HTTPCollectorClient(verify_ssl=bool(scrape_cfg.get("verify_ssl", True)))

    login_cfg = scrape_cfg.get("login")
    if isinstance(login_cfg, dict):
        login_error = client.apply_login(login_cfg)
        if login_error:
            return [
                {
                    "source": "scrape",
                    "name": "scrape_login",
                    "status": "error",
                    "error": login_error,
                }
            ]

    results = []
    for page in scrape_cfg.get("pages", []):
        page_name = page.get("name", page.get("url", "scrape_page"))
        response = client.request(page)

        body = response.get("body", "")
        extraction = None
        extract_regex = page.get("extract_regex")
        if extract_regex:
            match = re.search(extract_regex, body, flags=re.IGNORECASE | re.MULTILINE)
            if match:
                extraction = match.group(1) if match.groups() else match.group(0)

        status = "error" if response.get("error") else evaluate_status(
            body,
            expect_match=page.get("expect_match"),
            fail_match=page.get("fail_match"),
            expect_regex=page.get("expect_regex"),
            fail_regex=page.get("fail_regex"),
        )

        expected_status = page.get("status_codes")
        if expected_status and response.get("status_code") not in expected_status:
            status = "fail"

        results.append(
            {
                "source": "scrape",
                "name": page_name,
                "method": response.get("method"),
                "url": response.get("url"),
                "http_status": response.get("status_code"),
                "status": status,
                "output": truncate_text(body),
                "extracted": extraction,
                "error": response.get("error", ""),
            }
        )

    return results


def scan_devices(
    node: Dict[str, Any],
    runner: SSHClientRunner,
    previous_state: Dict[str, Any],
    command_timeout: int,
) -> Dict[str, Any]:
    scan_cfg = node.get("device_scan", {})
    if not scan_cfg.get("enabled", True):
        return {
            "enabled": False,
            "status": "disabled",
            "new": [],
            "removed": [],
            "changed": [],
        }

    command = scan_cfg.get("command", DEFAULT_DEVICE_SCAN_COMMAND)
    out, err = runner.run_command(command, timeout=int(scan_cfg.get("timeout", command_timeout)))

    parsed = safe_json_loads(out)
    devices = []
    if isinstance(parsed, dict) and isinstance(parsed.get("blockdevices"), list):
        devices = flatten_lsblk_devices(parsed["blockdevices"])
    else:
        # If JSON output isn't available, track raw text as a single pseudo-device snapshot.
        devices = [{"name": "raw_lsblk", "raw": truncate_text(out, limit=16000)}]

    previous_devices = previous_state.get(node["host"], {}).get("devices")
    changes = compare_devices(previous_devices, devices)

    return {
        "enabled": True,
        "command": command,
        "stderr": truncate_text(err),
        "status": changes["status"],
        "new": changes["new"],
        "removed": changes["removed"],
        "changed": changes["changed"],
        "device_count": len(devices),
        "fingerprint": device_fingerprint(devices),
        "devices": devices,
    }


def load_device_state(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
            if isinstance(payload, dict):
                return payload.get("hosts", {})
    except (OSError, json.JSONDecodeError):
        return {}
    return {}


def save_device_state(path: str, state: Dict[str, Any]) -> None:
    payload = {
        "updated_at": utc_iso_now(),
        "hosts": state,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def ensure_report_dir(path: str) -> Tuple[str, Optional[str]]:
    try:
        os.makedirs(path, exist_ok=True)
        return path, None
    except PermissionError:
        fallback = os.path.join(os.getcwd(), "logs")
        os.makedirs(fallback, exist_ok=True)
        return fallback, f"Permission denied for '{path}'. Falling back to '{fallback}'."


def summarize_system(result: Dict[str, Any]) -> Dict[str, int]:
    counters = {
        "ok": 0,
        "fail": 0,
        "unknown": 0,
        "error": 0,
    }
    for check in result.get("checks", []):
        status = check.get("status", "unknown")
        counters[status] = counters.get(status, 0) + 1
    return counters


def run_checks_for_node(
    node: Dict[str, Any],
    previous_state: Dict[str, Any],
    connection_timeout: int,
    command_timeout: int,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    result = {
        "name": node.get("name"),
        "host": node.get("host"),
        "cluster": node.get("cluster"),
        "system_type": node.get("system_type") or node.get("os"),
        "checks": [],
        "device_scan": {},
        "errors": [],
    }

    if not node.get("host"):
        result["errors"].append("Missing host in node config")
        return result, None

    runner = SSHClientRunner(node=node, connection_timeout=connection_timeout)
    state_update = None

    try:
        runner.connect()

        result["checks"].extend(run_cli_collector(node, runner, command_timeout=command_timeout))

        device_result = scan_devices(node, runner, previous_state=previous_state, command_timeout=command_timeout)
        result["device_scan"] = device_result

        if device_result.get("enabled"):
            state_update = {
                "devices": device_result.get("devices", []),
                "fingerprint": device_result.get("fingerprint", ""),
                "updated_at": utc_iso_now(),
            }

    except Exception as exc:
        result["errors"].append(str(exc))

    finally:
        runner.close()

    # API and scrape checks may target management services instead of SSH host.
    result["checks"].extend(run_api_collector(node))
    result["checks"].extend(run_scrape_collector(node))

    return result, state_update


def compute_report_summary(systems: List[Dict[str, Any]]) -> Dict[str, Any]:
    summary = {
        "systems_total": len(systems),
        "systems_with_failures": 0,
        "checks_total": 0,
        "checks_ok": 0,
        "checks_fail": 0,
        "checks_unknown": 0,
        "checks_error": 0,
        "device_baseline": 0,
        "device_unchanged": 0,
        "device_changed": 0,
    }

    for system in systems:
        counters = summarize_system(system)
        summary["checks_ok"] += counters.get("ok", 0)
        summary["checks_fail"] += counters.get("fail", 0)
        summary["checks_unknown"] += counters.get("unknown", 0)
        summary["checks_error"] += counters.get("error", 0)
        summary["checks_total"] += sum(counters.values())

        has_failure = counters.get("fail", 0) > 0 or counters.get("error", 0) > 0 or bool(system.get("errors"))
        if has_failure:
            summary["systems_with_failures"] += 1

        device_status = system.get("device_scan", {}).get("status")
        if device_status == "baseline":
            summary["device_baseline"] += 1
        elif device_status == "unchanged":
            summary["device_unchanged"] += 1
        elif device_status == "changed":
            summary["device_changed"] += 1

    return summary


def write_text_summary(report: Dict[str, Any], path: str) -> None:
    summary = report.get("summary", {})
    lines = [
        f"run_id={report.get('run_id')}",
        f"checked_at={report.get('checked_at')}",
        f"systems_total={summary.get('systems_total', 0)}",
        f"systems_with_failures={summary.get('systems_with_failures', 0)}",
        f"checks_total={summary.get('checks_total', 0)}",
        f"checks_ok={summary.get('checks_ok', 0)}",
        f"checks_fail={summary.get('checks_fail', 0)}",
        f"checks_unknown={summary.get('checks_unknown', 0)}",
        f"checks_error={summary.get('checks_error', 0)}",
        f"device_changed={summary.get('device_changed', 0)}",
    ]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def run_scan(args: argparse.Namespace) -> Dict[str, Any]:
    conf = load_config(args.config)
    nodes = build_nodes(conf, args.ip_range, args.system_type)
    if not nodes:
        raise RuntimeError("No nodes found. Provide --ip-range + --system-type or define nodes/clusters in config.")

    report_dir, warning = ensure_report_dir(args.report_dir)
    state_file = args.state_file or os.path.join(report_dir, DEVICE_STATE_FILE)
    previous_state = load_device_state(state_file)

    report = {
        "run_id": datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ"),
        "checked_at": utc_iso_now(),
        "input": {
            "ip_range": args.ip_range,
            "system_type": args.system_type,
            "config": args.config,
            "report_dir": report_dir,
        },
        "warnings": [warning] if warning else [],
        "systems": [],
    }

    next_state = copy.deepcopy(previous_state)

    for node in nodes:
        result, state_update = run_checks_for_node(
            node,
            previous_state=previous_state,
            connection_timeout=args.connection_timeout,
            command_timeout=args.command_timeout,
        )
        report["systems"].append(result)
        if state_update:
            next_state[node["host"]] = state_update

    report["summary"] = compute_report_summary(report["systems"])

    report_json = json.dumps(report, indent=2)

    if args.report:
        report_path = args.report
    else:
        timestamp = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        report_path = os.path.join(report_dir, f"encryption_report_{timestamp}.json")

    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(report_json + "\n")

    summary_path = os.path.splitext(report_path)[0] + ".log"
    write_text_summary(report, summary_path)
    save_device_state(state_file, next_state)

    print(report_json)
    print(f"\nReport: {report_path}")
    print(f"Summary: {summary_path}")
    print(f"Device state: {state_file}")

    return report


def parse_daily_time(value: str) -> Tuple[int, int]:
    match = re.match(r"^(\d{1,2}):(\d{2})$", value.strip())
    if not match:
        raise ValueError("Time must be in HH:MM 24-hour format")

    hour = int(match.group(1))
    minute = int(match.group(2))

    if hour < 0 or hour > 23 or minute < 0 or minute > 59:
        raise ValueError("Invalid hour/minute value")

    return hour, minute


def next_run_epoch(hour: int, minute: int) -> float:
    now = datetime.datetime.now()
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target = target + datetime.timedelta(days=1)
    return target.timestamp()


def run_daemon(args: argparse.Namespace) -> None:
    hour, minute = parse_daily_time(args.daily_time)

    if args.run_immediately:
        run_scan(args)

    while True:
        target = next_run_epoch(hour, minute)
        wait_seconds = int(max(target - time.time(), 0))

        while wait_seconds > 0:
            sleep_chunk = min(wait_seconds, 60)
            time.sleep(sleep_chunk)
            wait_seconds -= sleep_chunk

        run_scan(args)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Disk encryption scanner agent")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to YAML config file")
    parser.add_argument("--ip-range", help="Scan dynamic IP range (CIDR or start-end)")
    parser.add_argument(
        "--system-type",
        choices=["ubuntu", "rhel"],
        type=lambda item: item.lower(),
        help="System template to use with --ip-range",
    )
    parser.add_argument("--report", help="Write report to a specific JSON path")
    parser.add_argument("--report-dir", default=DEFAULT_REPORT_DIR, help="Directory for report output")
    parser.add_argument("--state-file", help="Device state cache path (default: <report-dir>/device_state.json)")
    parser.add_argument("--connection-timeout", type=int, default=20, help="SSH connect timeout in seconds")
    parser.add_argument("--command-timeout", type=int, default=60, help="Remote command timeout in seconds")
    parser.add_argument("--daemon", action="store_true", help="Run every day at --daily-time")
    parser.add_argument("--daily-time", help="Daily run time in HH:MM (24-hour, local time)")
    parser.add_argument(
        "--run-immediately",
        action="store_true",
        help="In --daemon mode, run one scan immediately before waiting for the scheduled time",
    )
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.ip_range and not args.system_type:
        parser.error("--system-type is required when using --ip-range")

    if args.daemon and not args.daily_time:
        parser.error("--daily-time is required with --daemon")

    if not args.daemon and args.run_immediately:
        parser.error("--run-immediately can only be used with --daemon")

    try:
        if args.daemon:
            run_daemon(args)
        else:
            run_scan(args)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
